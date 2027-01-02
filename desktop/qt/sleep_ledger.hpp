// Nonsecret volatile ledger. Caller MUST hold the existing stable root
// keyring.lock for every load/change/save. No kernel key access in this type.
#pragma once
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>
#include <fcntl.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>
namespace mp::sleepgate {
using Id=std::array<uint8_t,16>;
inline constexpr size_t MaxKeys=256,MaxOwners=64;
inline constexpr char File[]="boot-sleep-index-v1";
struct Key{
 uint32_t uid=0;Id creation{};
 bool operator==(const Key&o)const{return uid==o.uid&&creation==o.creation;}
 bool operator<(const Key&o)const{return uid<o.uid||(uid==o.uid&&creation<o.creation);}
 bool valid()const{return uid&&creation!=Id{};}
};
enum class Mode:uint8_t{Gui=1,Connector,Actor,NativeHost,Sync,Import};
struct Owner{
 uint32_t uid=0,pid=0;uint64_t start=0;Mode mode=Mode::Gui;Id token{};bool retiring=false;
 bool operator==(const Owner&o)const{return uid==o.uid&&pid==o.pid&&start==o.start&&mode==o.mode&&token==o.token&&retiring==o.retiring;}
 bool operator<(const Owner&o)const{
   if(uid!=o.uid)return uid<o.uid;if(pid!=o.pid)return pid<o.pid;if(start!=o.start)return start<o.start;return token<o.token;
 }
 bool valid()const{return uid&&pid>1&&start&&uint8_t(mode)>=1&&uint8_t(mode)<=uint8_t(Mode::Import)&&token!=Id{};}
};
enum class Phase:uint8_t{Normal=0,Blocked=1,Prepared=2,Failed=3};
struct Ledger{
 Id boot{},fence{};Phase phase=Phase::Normal;
 std::vector<Key> keys;std::vector<Owner> owners;
 bool valid()const{
  if(boot==Id{}||keys.size()>MaxKeys||owners.size()>MaxOwners||uint8_t(phase)>3||
    ((phase==Phase::Normal)!=(fence==Id{}))||(phase==Phase::Prepared&&(!keys.empty()||!owners.empty())))return false;
  for(size_t i=0;i<keys.size();++i)if(!keys[i].valid()||(i&&!(keys[i-1]<keys[i])))return false;
  for(size_t i=0;i<owners.size();++i){
   if(!owners[i].valid()||(i&&!(owners[i-1]<owners[i])))return false;
   for(size_t j=0;j<i;++j)if(owners[i].token==owners[j].token||
      (owners[i].uid==owners[j].uid&&owners[i].pid==owners[j].pid&&owners[i].start==owners[j].start))return false;
  }return true;
 }
 bool admits()const{return phase==Phase::Normal&&fence==Id{};}
 bool addKey(const Key& k){
  if(!admits()||!k.valid())return false;
  auto at=std::lower_bound(keys.begin(),keys.end(),k);
  if(at!=keys.end()&&*at==k)return true;
  if(keys.size()>=MaxKeys)return false;keys.insert(at,k);return true;
 }
 bool hasKey(const Key&k)const{return std::binary_search(keys.begin(),keys.end(),k);}
 // Only caller after actual successful revoke + exact absence may use.
 bool retireKey(const Key&k){
  auto at=std::lower_bound(keys.begin(),keys.end(),k);
  if(at!=keys.end()&&*at==k)keys.erase(at);return true;
 }
 bool addOwner(const Owner&o){
  if(!admits()||!o.valid()||o.retiring)return false;
  for(const auto&old:owners){
   if(old==o)return true;
   if(old.token==o.token||(old.uid==o.uid&&old.pid==o.pid&&old.start==o.start))return false;
  }
  if(owners.size()>=MaxOwners)return false;
  owners.insert(std::lower_bound(owners.begin(),owners.end(),o),o);return true;
 }
 // Caller proves exact original owner terminal/zeroized and actual exit or
 // authenticated unregister. Never retire merely from a PID number.
 bool markRetiring(const Owner&o){
  auto at=std::lower_bound(owners.begin(),owners.end(),o);
  if(at==owners.end()||!(*at==o)||at->retiring)return false;
  at->retiring=true;return true; // retains exact identity until actual exit
 }
 bool retireOwner(const Owner&o){
  auto at=std::lower_bound(owners.begin(),owners.end(),o);
  if(at==owners.end()||!(*at==o))return false;owners.erase(at);return true;
 }
 bool begin(const Id&invocation){
  if(invocation==Id{}||!admits())return false;fence=invocation;phase=Phase::Blocked;return true;
 }
 // Only exact authenticated newer systemd prepare after prior terminal
 // failed pre-start may recover the still-blocked fence.
 bool retryFailed(const Id&invocation){
  if(phase!=Phase::Failed||invocation==Id{}||invocation==fence)return false;
  fence=invocation;phase=Phase::Blocked;return true;
 }
 bool prepared(const Id&invocation){
  if(phase!=Phase::Blocked||fence!=invocation||!keys.empty()||!owners.empty())return false;
  phase=Phase::Prepared;return true;
 }
 // Exact same systemd hibernate service invocation after it has terminated.
 // A failed pre-start may clear Blocked only if no snapshot ran; a prepared
 // invocation may clear on resume or service failure. No other owner can.
 bool finish(const Id&invocation,bool preStartFailed){
  if(phase==Phase::Normal)return fence==Id{};
  if(fence!=invocation||phase==Phase::Failed||(phase==Phase::Blocked&&!preStartFailed))return false;
  if(!keys.empty()||!owners.empty()){phase=Phase::Failed;return true;}
  fence={};phase=Phase::Normal;return true;
 }
};
inline void integer(std::vector<uint8_t>&v,uint64_t value,size_t n){for(size_t i=0;i<n;++i)v.push_back(uint8_t(value>>(8*i)));}
inline uint64_t integer(const uint8_t*p,size_t n){uint64_t value=0;for(size_t i=0;i<n;++i)value|=uint64_t(p[i])<<(8*i);return value;}
inline void append(std::vector<uint8_t>&v,const Id&id){v.insert(v.end(),id.begin(),id.end());}
inline Id identity(const uint8_t*p){Id r{};std::memcpy(r.data(),p,16);return r;}
inline constexpr size_t Header=52,KeyBytes=20,OwnerBytes=34,MaxBytes=Header+MaxKeys*KeyBytes+MaxOwners*OwnerBytes;
inline bool encode(const Ledger&l,std::vector<uint8_t>&v){
 if(!l.valid())return false;v.clear();v.reserve(Header+l.keys.size()*KeyBytes+l.owners.size()*OwnerBytes);
 constexpr char magic[]="MPBSLP01";v.insert(v.end(),magic,magic+8);append(v,l.boot);append(v,l.fence);
 v.push_back(uint8_t(l.phase));integer(v,0,3);integer(v,l.keys.size(),4);integer(v,l.owners.size(),4);
 for(const auto&k:l.keys){integer(v,k.uid,4);append(v,k.creation);}
 for(const auto&o:l.owners){integer(v,o.uid,4);integer(v,o.pid,4);integer(v,o.start,8);v.push_back(uint8_t(o.mode));append(v,o.token);v.push_back(o.retiring?1:0);}
 return true;
}
inline bool decode(const std::vector<uint8_t>&v,const Id&boot,Ledger&out){
 if(v.size()<Header||v.size()>MaxBytes||std::memcmp(v.data(),"MPBSLP01",8)||identity(v.data()+8)!=boot||integer(v.data()+41,3))return false;
 const auto keys=integer(v.data()+44,4),owners=integer(v.data()+48,4);
 if(keys>MaxKeys||owners>MaxOwners||v.size()!=Header+keys*KeyBytes+owners*OwnerBytes)return false;
 Ledger l;l.boot=boot;l.fence=identity(v.data()+24);l.phase=Phase(v[40]);size_t pos=Header;
 for(size_t i=0;i<keys;++i,pos+=KeyBytes)l.keys.push_back({uint32_t(integer(v.data()+pos,4)),identity(v.data()+pos+4)});
 for(size_t i=0;i<owners;++i,pos+=OwnerBytes){if(v[pos+33]>1)return false;l.owners.push_back({uint32_t(integer(v.data()+pos,4)),uint32_t(integer(v.data()+pos+4,4)),integer(v.data()+pos+8,8),Mode(v[pos+16]),identity(v.data()+pos+17),v[pos+33]!=0});}
 if(!l.valid())return false;out=std::move(l);return true;
}
enum class Load{Okay,Missing,Invalid};
class Store final{
 int dir;Id boot;struct stat original{};
 bool current()const{struct stat d{};return !fstat(dir,&d)&&S_ISDIR(d.st_mode)&&d.st_uid==0&&d.st_gid==0&&(d.st_mode&0777)==0700&&d.st_dev==original.st_dev&&d.st_ino==original.st_ino;}
 static bool file(const struct stat&s){return S_ISREG(s.st_mode)&&s.st_uid==0&&s.st_gid==0&&(s.st_mode&0777)==0600&&s.st_nlink==1&&s.st_size>=off_t(Header)&&s.st_size<=off_t(MaxBytes);}
 static bool same(const struct stat&a,const struct stat&b){return a.st_dev==b.st_dev&&a.st_ino==b.st_ino&&a.st_size==b.st_size&&a.st_mtim.tv_sec==b.st_mtim.tv_sec&&a.st_mtim.tv_nsec==b.st_mtim.tv_nsec&&a.st_ctim.tv_sec==b.st_ctim.tv_sec&&a.st_ctim.tv_nsec==b.st_ctim.tv_nsec;}
public:
 Store(int fd,const Id&b):dir(fd),boot(b){fstat(dir,&original);}
 Load load(Ledger&out)const{
  if(boot==Id{}||!current())return Load::Invalid;
  const int fd=openat(dir,File,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
  if(fd<0)return errno==ENOENT?Load::Missing:Load::Invalid;
  struct stat a{},b{},named{};
  if(fstat(fd,&a)||!file(a)){close(fd);return Load::Invalid;}
  std::vector<uint8_t> data(size_t(a.st_size));size_t pos=0;
  while(pos<data.size()){const auto n=read(fd,data.data()+pos,data.size()-pos);if(n<0&&errno==EINTR)continue;if(n<=0){close(fd);return Load::Invalid;}pos+=size_t(n);}
  uint8_t extra=0;const bool exact=read(fd,&extra,1)==0&&!fstat(fd,&b)&&file(b)&&same(a,b)&&
    !fstatat(dir,File,&named,AT_SYMLINK_NOFOLLOW)&&file(named)&&same(a,named)&&current();close(fd);
  return exact&&decode(data,boot,out)?Load::Okay:Load::Invalid;
 }
 bool save(const Ledger&l)const{
  if(l.boot!=boot||!current())return false;
  std::vector<uint8_t> data;if(!encode(l,data))return false;
  // Root-only original directory and stable outer flock, not caller path.
  // Existing invalid file must never be silently overwritten.
  Ledger prior;const auto state=load(prior);if(state==Load::Invalid)return false;
  uint64_t nonce=0;if(getrandom(&nonce,sizeof(nonce),0)!=ssize_t(sizeof(nonce)))return false;
  char tmp[64];std::snprintf(tmp,sizeof(tmp),".boot-index-%016llx",static_cast<unsigned long long>(nonce));
  const int fd=openat(dir,tmp,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
  if(fd<0)return false;
  size_t pos=0;bool ok=true;
  while(pos<data.size()){const auto n=write(fd,data.data()+pos,data.size()-pos);if(n<0&&errno==EINTR)continue;if(n<=0){ok=false;break;}pos+=size_t(n);}
  struct stat held{},named{};
  ok=ok&&!fsync(fd)&&!fstat(fd,&held)&&file(held)&&!fstatat(dir,tmp,&named,AT_SYMLINK_NOFOLLOW)&&same(held,named)&&current();
  if(close(fd))ok=false;
  if(ok)ok=!renameat(dir,tmp,dir,File)&&!fsync(dir);
  if(!ok){unlinkat(dir,tmp,0);return false;}
  Ledger check;std::vector<uint8_t> actual;
  return load(check)==Load::Okay&&encode(check,actual)&&actual==data;
 }
};
}
