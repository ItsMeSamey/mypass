// Original root keyring owner and nonsecret boot/sleep ledger. No device key.
#pragma once
#include "sleep_ledger.hpp"
#include <linux/keyctl.h>
#include <sys/syscall.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <poll.h>
#include <signal.h>
#include <cstring>
#include <string>
#include <sstream>
#include <fstream>
namespace mp::sleepgate {
inline constexpr char Directory[]="/run/mypass-resume";
inline constexpr char Sentinel[]="mypass:boot-index-v1";
struct Fd{int n=-1;Fd()=default;explicit Fd(int fd):n(fd){}Fd(const Fd&)=delete;Fd&operator=(const Fd&)=delete;~Fd(){if(n>=0)close(n);}};
inline bool absent(){return errno==ENOKEY||errno==EKEYREVOKED||errno==EKEYEXPIRED;}
inline long findKey(const char*name){return syscall(SYS_keyctl,KEYCTL_SEARCH,KEY_SPEC_USER_KEYRING,"user",name,0);}
// Caller holds the exact root lock. Verify logical kernel revocation without
// reading material; remove only the known serial from the original user ring.
inline bool revokeExact(const char*name){
 const auto key=findKey(name);if(key<0)return errno==ENOKEY;
 if(syscall(SYS_keyctl,KEYCTL_REVOKE,key)&&!absent())return false;
 if(syscall(SYS_keyctl,KEYCTL_READ,key,nullptr,0)>=0||!absent())return false;
 if(syscall(SYS_keyctl,KEYCTL_UNLINK,key,KEY_SPEC_USER_KEYRING)&&errno!=ENOKEY)return false;
 return findKey(name)<0&&errno==ENOKEY;
}
inline std::string keyName(const Key&key,bool generation){
 constexpr char hex[]="0123456789abcdef";std::string name="mypass:boot-v2:"+std::to_string(key.uid)+":";
 for(auto b:key.creation){name.push_back(hex[b>>4]);name.push_back(hex[b&15]);}
 if(generation)name+=":g";return name;
}
inline bool retireKey(const Key&key){
 const auto g=keyName(key,true),m=keyName(key,false);const bool first=revokeExact(g.c_str()),second=revokeExact(m.c_str());return first&&second;
}
inline bool parseHex(const std::string&text,Id&out){
 if(text.size()!=32)return false;
 auto nib=[](char c){return c>='0'&&c<='9'?c-'0':c>='a'&&c<='f'?c-'a'+10:-1;};
 for(size_t i=0;i<16;++i){const int a=nib(text[2*i]),b=nib(text[2*i+1]);if(a<0||b<0)return false;out[i]=uint8_t(a*16+b);}
 return out!=Id{};
}
inline bool bootIdentity(Id&out){
 Fd fd(open("/proc/sys/kernel/random/boot_id",O_RDONLY|O_CLOEXEC|O_NOFOLLOW));if(fd.n<0)return false;
 char b[40]{};const auto n=read(fd.n,b,sizeof(b));if(n!=37||b[36]!='\n')return false;
 std::string raw;for(int i=0;i<36;++i){if(i==8||i==13||i==18||i==23){if(b[i]!='-')return false;}else raw.push_back(b[i]);}
 return parseHex(raw,out);
}
inline bool sentinelMatches(const Id&boot,bool&missing){
 missing=false;const auto key=findKey(Sentinel);
 if(key<0){missing=absent();return false;}
 Id actual{};return syscall(SYS_keyctl,KEYCTL_READ,key,actual.data(),actual.size())==ssize_t(actual.size())&&actual==boot;
}
inline bool createSentinel(const Id&boot){
 const auto key=syscall(SYS_add_key,"user",Sentinel,boot.data(),boot.size(),KEY_SPEC_THREAD_KEYRING);
 if(key<0)return false;
 const bool okay=!syscall(SYS_keyctl,KEYCTL_SETPERM,key,0x003f0000U)&&
  !syscall(SYS_keyctl,KEYCTL_SET_TIMEOUT,key,0)&&!syscall(SYS_keyctl,KEYCTL_LINK,key,KEY_SPEC_USER_KEYRING);
 if(!okay)syscall(SYS_keyctl,KEYCTL_REVOKE,key);
 return okay;
}
// Caller holds the existing exact root global flock. A root-only boot
// sentinel means Missing ledger after any admission is never reinitialized.
inline bool indexed(int directory,Ledger&ledger){
 Id boot{};if(!bootIdentity(boot))return false;
 Store store(directory,boot);const auto status=store.load(ledger);
 if(status==Load::Invalid)return false;
 bool missing=false;if(sentinelMatches(boot,missing))return status==Load::Okay;
 if(!missing)return false;
 if(status==Load::Missing){ledger={};ledger.boot=boot;if(!store.save(ledger))return false;}
 else if(!ledger.admits()||!ledger.keys.empty()||!ledger.owners.empty())return false;
 // Crash before initial sentinel contained no admitted capability.
 return createSentinel(boot)&&sentinelMatches(boot,missing);
}
inline bool saveIndexed(int directory,const Ledger&ledger){Store store(directory,ledger.boot);return store.save(ledger);}
class RootLock final{
 Fd directory,lock;struct stat dir{},held{};
public:
 int fd()const{return directory.n;}
 bool openExact(){
  if(getuid()!=0||geteuid()!=0)return false;
  if(mkdir(Directory,0700)&&errno!=EEXIST)return false;
  directory.n=open(Directory,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
  if(directory.n<0||fstat(directory.n,&dir)||dir.st_uid||dir.st_gid||!S_ISDIR(dir.st_mode)||(dir.st_mode&0777)!=0700)return false;
  lock.n=openat(directory.n,"keyring.lock",O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK,0600);
  if(lock.n<0||fstat(lock.n,&held)||held.st_uid||held.st_gid||!S_ISREG(held.st_mode)||(held.st_mode&0777)!=0600||held.st_nlink!=1)return false;
  bool got=false;for(int i=0;i<300;++i){if(!flock(lock.n,LOCK_EX|LOCK_NB)){got=true;break;}
   if(errno!=EWOULDBLOCK&&errno!=EAGAIN&&errno!=EINTR)return false;usleep(10000);}
  struct stat named{},parent{};
  return got&&!lstat(Directory,&parent)&&parent.st_dev==dir.st_dev&&parent.st_ino==dir.st_ino&&
   !fstatat(directory.n,"keyring.lock",&named,AT_SYMLINK_NOFOLLOW)&&named.st_dev==held.st_dev&&named.st_ino==held.st_ino&&named.st_nlink==1;
 }
};
inline bool installed(pid_t pid){
 char path[64];std::snprintf(path,sizeof(path),"/proc/%d/exe",pid);
 struct stat app{},actual{};
 return !lstat("/usr/bin/mypass",&app)&&S_ISREG(app.st_mode)&&app.st_uid==0&&!(app.st_mode&022)&&
  !stat(path,&actual)&&actual.st_dev==app.st_dev&&actual.st_ino==app.st_ino;
}
inline bool processIdentity(pid_t pid,uint32_t&uid,uint64_t&start,pid_t&parent){
 char path[64];std::snprintf(path,sizeof(path),"/proc/%d/stat",pid);
 Fd file(open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW));if(file.n<0)return false;
 char bytes[4096]{};const auto n=read(file.n,bytes,sizeof(bytes));if(n<=0||n>=ssize_t(sizeof(bytes)))return false;
 std::string line(bytes,size_t(n));const auto end=line.rfind(')');if(end==std::string::npos||end+2>=line.size())return false;
 std::istringstream fields(line.substr(end+2));std::string state,ignored;unsigned long ppid=0;
 if(!(fields>>state>>ppid)||ppid>INT32_MAX)return false;
 for(int f=5;f<22;++f)if(!(fields>>ignored))return false;
 if(!(fields>>start)||!start)return false;parent=pid_t(ppid);
 // /proc directory ownership can be root for a nondumpable user
 // process. Use kernel actual real/effective/saved/fs UID fields instead.
 std::snprintf(path,sizeof(path),"/proc/%d/status",pid);Fd status(open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW));if(status.n<0)return false;
 char sb[16384]{};const auto sn=read(status.n,sb,sizeof(sb));if(sn<=0||sn>=ssize_t(sizeof(sb)))return false;
 std::istringstream statusLines{std::string(sb,size_t(sn))};std::string row;
 while(std::getline(statusLines,row))if(row.rfind("Uid:",0)==0){
  unsigned long r=0,e=0,saved=0,fs=0;std::istringstream values(row.substr(4));
  if(!(values>>r>>e>>saved>>fs)||!r||r!=e||r!=saved||r!=fs||r>UINT32_MAX)return false;
  uid=uint32_t(r);return true;
 }return false;
}
inline bool processMode(pid_t pid,Mode&mode){
 char path[64],args[4096];std::snprintf(path,sizeof(path),"/proc/%d/cmdline",pid);
 Fd fd(open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW));if(fd.n<0)return false;
 const auto n=read(fd.n,args,sizeof(args));if(n<=1||n>=ssize_t(sizeof(args))||args[n-1]!='\0')return false;
 const auto*first=static_cast<const char*>(memchr(args,'\0',size_t(n)));if(!first||first==args)return false;
 const size_t length=size_t(n-(first-args)-1);const char*rest=first+1;
 auto exact=[&](const char*s,size_t count){return length==count&&!memcmp(rest,s,count);};
 if(!length){mode=Mode::Gui;return true;}
 constexpr char connector[]="--connector",actor[]="--vault-actor",browser[]="chrome-extension://oheopgkmpamjmcmembcoineijcmpblhc/",import[]="import\0bitwarden",sync[]="sync",deposit[]="sync\0deposit",discover[]="sync\0--discover",verify[]="sync\0--verify\0";
 if(exact(connector,sizeof(connector))){mode=Mode::Connector;return true;}
 if(exact(actor,sizeof(actor))){mode=Mode::Actor;return true;}
 if(exact(browser,sizeof(browser))){mode=Mode::NativeHost;return true;}
 if(exact(import,sizeof(import))){mode=Mode::Import;return true;}
 if(exact(sync,sizeof(sync))||exact(deposit,sizeof(deposit))||exact(discover,sizeof(discover))){mode=Mode::Sync;return true;}
 if(length==sizeof(verify)-1+65&&!memcmp(rest,verify,sizeof(verify)-1)){
  for(size_t i=sizeof(verify)-1;i<length-1;++i)if(!((rest[i]>='0'&&rest[i]<='9')||(rest[i]>='a'&&rest[i]<='f')))return false;
  mode=Mode::Sync;return true;
 }return false;
}
inline bool bootCaller(Mode mode){return mode==Mode::Gui||mode==Mode::Connector||mode==Mode::Actor;}
// Original socket peer pidfd is already retained and checked by helper.
inline bool ownerFor(pid_t pid,uid_t expected,const Id&token,Owner&owner){
 uint32_t uid=0;uint64_t start=0;pid_t parent=0;Mode mode{};
 if(!installed(pid)||!processIdentity(pid,uid,start,parent)||uid!=expected||!processMode(pid,mode))return false;
 if(mode==Mode::Actor){Mode parentMode;uint32_t puid=0;uint64_t pstart=0;pid_t pp=0;
  if(!installed(parent)||!processMode(parent,parentMode)||!processIdentity(parent,puid,pstart,pp)||puid!=uid||
    (parentMode!=Mode::Gui&&parentMode!=Mode::Connector&&parentMode!=Mode::Import))return false;}
 owner={uid,uint32_t(pid),start,mode,token,false};return owner.valid();
}
// Exact PID birth + installed executable under a fresh pidfd. Missing or
// replaced PID means original process is no longer alive; malformed or
// inaccessible identity fails closed. Never signal a numeric PID.
enum class OwnerState{Alive,Dead,Unknown};
inline OwnerState inspectOwner(const Owner&o,Fd&fd){
 fd.n=int(syscall(SYS_pidfd_open,pid_t(o.pid),0));
 if(fd.n<0)return errno==ESRCH?OwnerState::Dead:OwnerState::Unknown;
 pollfd p{fd.n,POLLIN,0};int rc;do{rc=poll(&p,1,0);}while(rc<0&&errno==EINTR);
 if(rc==1&&(p.revents&POLLIN))return OwnerState::Dead;
 if(rc!=0)return OwnerState::Unknown;
 uint32_t uid=0;uint64_t start=0;pid_t parent=0;Mode mode{};
 if(!processIdentity(pid_t(o.pid),uid,start,parent)){
  rc=poll(&p,1,0);return rc==1&&(p.revents&POLLIN)?OwnerState::Dead:OwnerState::Unknown;}
 if(uid!=o.uid||start!=o.start)return OwnerState::Dead;
 if(!installed(pid_t(o.pid))||!processMode(pid_t(o.pid),mode)||mode!=o.mode)return OwnerState::Unknown;
 rc=poll(&p,1,0);if(rc==1&&(p.revents&POLLIN))return OwnerState::Dead;
 return rc==0?OwnerState::Alive:OwnerState::Unknown;
}
inline bool registered(const Ledger&ledger,const Owner&owner){
 return std::any_of(ledger.owners.begin(),ledger.owners.end(),[&](const Owner&old){return old.uid==owner.uid&&old.pid==owner.pid&&old.start==owner.start&&old.mode==owner.mode&&!old.retiring;});
}
}
