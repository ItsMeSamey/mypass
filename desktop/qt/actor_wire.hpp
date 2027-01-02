// Private inherited actor control channel. No secret payload on the socket.
// Existing v2 ABI remains the sole vault operation/parser implementation.
#pragma once
#include "locked_memory.hpp"
#include <array>
#include <climits>
#include <cstdint>
#include <cstring>
#include <sys/socket.h>
#include <sys/wait.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <mypass_local_v2.h>
#include "session_key.hpp"
#include <sys/random.h>
namespace mp::secure {
using Id=std::array<uint8_t,16>;
constexpr uint32_t Magic=0x4d504143U;
constexpr uint16_t Version=1;
constexpr size_t Metadata=4096,Payload=MYPASS_LOCAL_FILE_FRAME,Arena=Metadata+Payload;
static_assert(Arena==MaxFrame);
enum class Call:uint16_t{Ready=0,Open=1,Submit,Cancel,Poll,Copy,Free,Lock,Close,ImportReplay,ImportBegin,ImportReview,ImportDefault,ImportCancel,ImportCommit,BootSubmit,BootSave};
struct Control{uint32_t magic=Magic;uint16_t version=Version;Call call=Call::Ready;uint64_t sequence=0;uint32_t length=0;int32_t status=0;};
static_assert(sizeof(Control)==24);
inline bool valid(const Control& c){return c.magic==Magic&&c.version==Version&&c.length<=Payload&&uint16_t(c.call)<=uint16_t(Call::BootSave);}
struct Rights{
  int fds[2]{-1,-1};size_t count=0;
  Rights()=default;Rights(const Rights&)=delete;Rights&operator=(const Rights&)=delete;
  ~Rights(){for(int fd:fds)if(fd>=0)close(fd);}
};
inline bool sendControl(int fd,const Control& c,const int*rights=nullptr,size_t n=0){
  if(n>2||(!rights&&n))return false;
  iovec iov{const_cast<Control*>(&c),sizeof(c)};msghdr msg{};msg.msg_iov=&iov;msg.msg_iovlen=1;
  alignas(cmsghdr) unsigned char control[CMSG_SPACE(2*sizeof(int))]{};
  if(n){msg.msg_control=control;msg.msg_controllen=CMSG_SPACE(n*sizeof(int));auto*h=CMSG_FIRSTHDR(&msg);h->cmsg_level=SOL_SOCKET;h->cmsg_type=SCM_RIGHTS;h->cmsg_len=CMSG_LEN(n*sizeof(int));std::memcpy(CMSG_DATA(h),rights,n*sizeof(int));}
  ssize_t got;do{got=sendmsg(fd,&msg,MSG_NOSIGNAL);}while(got<0&&errno==EINTR);
  return got==ssize_t(sizeof(c));
}
inline bool receiveControl(int fd,Control& c,Rights& rights){
  iovec iov{&c,sizeof(c)};msghdr msg{};msg.msg_iov=&iov;msg.msg_iovlen=1;
  alignas(cmsghdr) unsigned char control[CMSG_SPACE(8*sizeof(int))]{};
  msg.msg_control=control;msg.msg_controllen=sizeof(control);
  ssize_t got;do{got=recvmsg(fd,&msg,MSG_CMSG_CLOEXEC|MSG_TRUNC);}while(got<0&&errno==EINTR);
  bool ancillary=true;
  for(auto*h=CMSG_FIRSTHDR(&msg);h;h=CMSG_NXTHDR(&msg,h)){
    if(h->cmsg_level!=SOL_SOCKET||h->cmsg_type!=SCM_RIGHTS||h->cmsg_len<CMSG_LEN(0)){ancillary=false;continue;}
    size_t n=(h->cmsg_len-CMSG_LEN(0))/sizeof(int);
    if((h->cmsg_len-CMSG_LEN(0))%sizeof(int))ancillary=false;
    for(size_t i=0;i<n;++i){int received=-1;std::memcpy(&received,CMSG_DATA(h)+i*sizeof(int),sizeof(int));
      if(rights.count<2)rights.fds[rights.count++]=received;
      else{if(received>=0)close(received);ancillary=false;}}
  }
  return got==ssize_t(sizeof(c))&&!(msg.msg_flags&(MSG_TRUNC|MSG_CTRUNC))&&ancillary&&valid(c);
}
inline bool peerParent(int fd,pid_t parent){
  if(parent<=1||getuid()==0||getuid()!=geteuid()||getgid()!=getegid())return false;
  int type=0;socklen_t tl=sizeof(type);ucred peer{};socklen_t pl=sizeof(peer);
  return !getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&tl)&&tl==sizeof(type)&&type==SOCK_SEQPACKET&&
    !getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&pl)&&pl==sizeof(peer)&&peer.pid==parent&&peer.uid==getuid()&&peer.gid==getgid();
}
// Every metadata scalar uses memcpy, not alignment-sensitive casts. Both
// peers are the same executable/ABI on the same host, never network data.
inline Id id(const uint8_t*p){Id v{};std::memcpy(v.data(),p,16);return v;}
inline void put(uint8_t*p,const Id& v){std::memcpy(p,v.data(),16);}
template<class T> T scalar(const uint8_t*p){T v{};std::memcpy(&v,p,sizeof(v));return v;}
template<class T> void putScalar(uint8_t*p,T v){std::memcpy(p,&v,sizeof(v));}
class Server final{
  int fd;
  LockedMapping memory;
  Id owner{},bootAdmission{},bootLease{};
  mp::SessionKey bootCache;
  mp::BootBuffer bootGrant;
  bool bootLinked=false,opened=false;
  void clearBoot(){bootAdmission={};bootLease={};bootLinked=false;if(!bootGrant.bytes.isEmpty()&&bootGrant.bytes.isDetached())explicit_bzero(bootGrant.bytes.data(),size_t(bootGrant.bytes.size()));bootGrant.bytes.clear();}
  static bool randId(Id&out){return getrandom(out.data(),out.size(),0)==ssize_t(out.size())&&out!=Id{};}
  int bootSubmit(const uint8_t*p,uint32_t n){
    if((n!=75&&n!=139)||p[42]!=MYPASS_UNLOCK_BOOT||bootAdmission!=Id{})return MYPASS_INVALID;
    const Id creation=id(p+59);if(creation==Id{})return MYPASS_INVALID;
    bootCache.bind(creation);
    mp::BootBuffer derived;
    if(!bootCache.restore(derived.bytes,bootGrant.bytes)){clearBoot();return MYPASS_UNAVAILABLE;}
    if((derived.bytes.size()!=48&&derived.bytes.size()!=160)||bootGrant.bytes.size()!=16){clearBoot();return MYPASS_INVALID;}
    std::array<uint8_t,59+16+160> frame{};
    struct Clean{decltype(frame)&f;~Clean(){explicit_bzero(f.data(),f.size());}} clean{frame};
    std::memcpy(frame.data(),p,75);std::memcpy(frame.data()+75,derived.bytes.constData(),48);
    bootLinked=n==139&&derived.bytes.size()==160&&!std::memcmp(p+75,derived.bytes.constData()+48,64);
    if(bootLinked)std::memcpy(frame.data()+123,derived.bytes.constData()+48,112);
    const int rc=mypass_local_v2_submit(owner.data(),frame.data(),bootLinked?235:123);
    if(rc==MYPASS_OK)bootAdmission=id(p+2);else clearBoot();
    return rc;
  }
  int bootSave(const uint8_t*m,const uint8_t*p,uint32_t n){
    const auto creation=id(m+32),expected=id(m+16);if(n!=32||creation==Id{}||expected==Id{})return MYPASS_INVALID;
    Id admission{};if(!randId(admission))return MYPASS_RANDOM;
    std::array<uint8_t,59> frame{};frame[0]=2;put(frame.data()+2,admission);put(frame.data()+18,expected);
    const uint64_t deadline=mypass_local_v2_now_ms()+60000;putScalar<uint64_t>(frame.data()+34,deadline);frame[42]=MYPASS_BOOT_MATERIAL;
    const int submitted=mypass_local_v2_submit(owner.data(),frame.data(),frame.size());if(submitted!=MYPASS_OK)return submitted;
    Id lease{};size_t length=0;int rc=MYPASS_PENDING;
    while(rc==MYPASS_PENDING&&mypass_local_v2_now_ms()<deadline){rc=mypass_local_v2_poll(owner.data(),expected.data(),admission.data(),lease.data(),&length);if(rc==MYPASS_PENDING)usleep(1000);}
    if(rc!=MYPASS_OK){mypass_local_v2_cancel(owner.data(),expected.data(),admission.data());return MYPASS_UNAVAILABLE;}
    std::array<uint8_t,196> reply{};struct Clean{decltype(reply)&v;~Clean(){explicit_bzero(v.data(),v.size());}} clean{reply};
    const bool shape=length==84||length==196;
    const auto copied=shape?mypass_local_v2_reply_copy(lease.data(),reply.data(),length):MYPASS_INVALID;
    const auto freed=mypass_local_v2_reply_free(lease.data());
    if(copied!=MYPASS_OK||freed!=MYPASS_OK||id(reply.data())!=admission||scalar<int32_t>(reply.data()+16)!=MYPASS_OK||id(reply.data()+20)!=Id{}||mypass_local_v2_now_ms()>=deadline)return MYPASS_UNAVAILABLE;
    mp::BootBuffer material,grant;material.bytes=QByteArray(reinterpret_cast<const char*>(reply.data()+36),qsizetype(length-36));grant.bytes=QByteArray(reinterpret_cast<const char*>(p),32);
    mp::SessionKey cache;cache.bind(creation);return cache.save(material.bytes,grant.bytes)?MYPASS_OK:MYPASS_UNAVAILABLE;
  }
  uint64_t sequence=0;
  uint8_t* meta(){return memory.data();}
  uint8_t* data(){return memory.data()+Metadata;}
  int32_t dispatch(const Control& request,Rights& rights,uint32_t& output){
    output=0;const auto op=request.call;const auto n=request.length;
    auto*m=meta();auto*p=data();
    // No arbitrary client/handle routing. This one child owns exactly one
    // original local actor. Original ABI still checks all session/receipt IDs.
    if(op==Call::Open){
      if(opened||rights.count||!n||n>4096)return MYPASS_INVALID;
      Id session{};const auto rc=mypass_local_v2_open(p,n,owner.data(),session.data());
      if(rc==MYPASS_OK){opened=true;put(m,owner);put(m+16,session);}return rc;
    }
    if(!opened||id(m)!=owner)return MYPASS_CLOSED;
    if(op!=Call::ImportBegin&&rights.count)return MYPASS_INVALID;
    const auto*c=owner.data();const auto*expected=m+16;const auto*requestId=m+32;
    switch(op){
      case Call::Submit:
        if(n>=59&&(p[42]==MYPASS_UNLOCK_BOOT||p[42]==MYPASS_BOOT_MATERIAL))return MYPASS_INVALID;
        return mypass_local_v2_submit(c,p,n);
      case Call::BootSubmit:return bootSubmit(p,n);
      case Call::BootSave:return bootSave(m,p,n);
      case Call::Cancel:if(n)return MYPASS_INVALID;return mypass_local_v2_cancel(c,expected,requestId);
      case Call::Poll:{if(n)return MYPASS_INVALID;Id lease{};size_t length=0;const auto rc=mypass_local_v2_poll(c,expected,requestId,lease.data(),&length);
        if(rc==MYPASS_OK){if(length>Payload)return MYPASS_INVALID;put(m+48,lease);putScalar<uint64_t>(m+64,length);if(bootAdmission!=Id{}&&id(requestId)==bootAdmission)bootLease=lease;}return rc;}
      case Call::Copy:{
        if(n<36||n>Payload)return MYPASS_INVALID;const auto rc=mypass_local_v2_reply_copy(m+48,p,n);
        if(bootLease!=Id{}&&id(m+48)==bootLease){
          if(rc==MYPASS_OK&&n==36&&scalar<int32_t>(p+16)==MYPASS_OK){
            const Id promoted=id(p+20);
            if(promoted==Id{}||!bootCache.current(bootGrant.bytes)){
              Id next{};if(promoted==Id{}||mypass_local_v2_lock_exact(c,promoted.data(),next.data())!=MYPASS_OK){
                mypass_local_v2_close_join(c);opened=false;owner={};
              }
              clearBoot();explicit_bzero(p,n);return MYPASS_CANCELED;
            }
            m[96]=bootLinked?1:0;
          }
          clearBoot();
        }
        if(rc==MYPASS_OK)output=n;return rc;}
      case Call::Free:if(n)return MYPASS_INVALID;if(bootLease!=Id{}&&id(m+48)==bootLease)clearBoot();return mypass_local_v2_reply_free(m+48);
      case Call::Lock:{if(n)return MYPASS_INVALID;clearBoot();Id next{};const auto rc=mypass_local_v2_lock_exact(c,expected,next.data());if(rc==MYPASS_OK)put(m+16,next);return rc;}
      case Call::Close:{if(n)return MYPASS_INVALID;clearBoot();const auto rc=mypass_local_v2_close_join(c);opened=false;owner={};return rc;}
      case Call::ImportReplay:{if(n)return MYPASS_INVALID;Id job{};const auto rc=mypass_local_v2_import_replay(c,expected,job.data());if(rc==MYPASS_OK)put(m+32,job);return rc;}
      case Call::ImportBegin:{
        const uint32_t cli=scalar<uint32_t>(m+96),runtime=scalar<uint32_t>(m+100);
        if(rights.count!=2||!cli||!runtime||cli>4096||runtime>4096||n!=cli+runtime)return MYPASS_INVALID;
        Id job{};const auto rc=mypass_local_v2_import_begin(c,expected,p,cli,m+64,p+cli,runtime,rights.fds[0],rights.fds[1],job.data());if(rc==MYPASS_OK)put(m+32,job);return rc;}
      case Call::ImportReview:{if(n)return MYPASS_INVALID;std::array<uint64_t,15> counts{};const auto rc=mypass_local_v2_import_review(c,expected,requestId,counts.data());if(rc==MYPASS_OK){std::memcpy(p,counts.data(),sizeof(counts));output=sizeof(counts);}return rc;}
      case Call::ImportDefault:if(n||m[64]>5)return MYPASS_INVALID;return mypass_local_v2_import_default(c,expected,requestId,m[64]);
      case Call::ImportCancel:if(n)return MYPASS_INVALID;return mypass_local_v2_import_cancel(c,expected,requestId);
      case Call::ImportCommit:if(n)return MYPASS_INVALID;return mypass_local_v2_import_commit(c,expected,requestId,m+48,scalar<uint64_t>(m+64));
      default:return MYPASS_INVALID;
    }
  }
public:
  Server(int socket,LockedMapping&& map):fd(socket),memory(std::move(map)){}
  ~Server(){clearBoot();if(opened){mypass_local_v2_close_join(owner.data());opened=false;}memory.clear();}
  int run(){
    // The exact child itself opens its own pidfd and returns it over the
    // inherited private socket. No parent PID lookup/reuse window.
    const int self=int(syscall(SYS_pidfd_open,getpid(),0));
    if(self<0)return 1;
    const bool ready=sendControl(fd,Control{},&self,1);close(self);
    if(!ready)return 1;
    for(;;){
      Control request;Rights rights;
      if(!receiveControl(fd,request,rights)||request.call==Call::Ready||request.status||sequence==UINT64_MAX||request.sequence!=sequence+1)return 1;
      sequence=request.sequence;uint32_t output=0;
      const auto rc=dispatch(request,rights,output);
#ifdef MYPASS_TEST_ACTOR_DROP_ACK
      // Actual ABI admitted INSERT; lose the control acknowledgement only.
      // The ordinary server teardown still joins the original real worker.
      if(request.call==Call::Submit&&request.length>=59&&data()[42]==MYPASS_INSERT&&
         rc==MYPASS_OK&&getenv("MYPASS_TEST_ACTOR_DROP_SUBMIT"))return 1;
#endif
      // Wipe exactly the used non-output extent before acknowledgement;
      // parent retires the exact response extent before the next request.
      // No 1.5MiB wipe per zero-length poll/control operation.
      if(output<request.length)explicit_bzero(data()+output,request.length-output);
      Control response;response.call=request.call;response.sequence=sequence;response.length=output;response.status=rc;
      if(!sendControl(fd,response))return 1;
      if(request.call==Call::Close)return rc==MYPASS_OK?0:1;
    }
  }
};
inline int secureActorMain(bool (*admit)()=nullptr){
  struct stat executable{},self{};
  if(fstat(5,&executable)||stat("/proc/self/exe",&self)||executable.st_dev!=self.st_dev||executable.st_ino!=self.st_ino)return 2;
  // No inherited ambient descriptors survive into the vault actor.
  if(syscall(SYS_close_range,5U,UINT_MAX,0U)){
    if(errno!=ENOSYS&&errno!=EINVAL)return 2;
    rlimit lim{};
    if(getrlimit(RLIMIT_NOFILE,&lim)||lim.rlim_cur==RLIM_INFINITY||lim.rlim_cur>1048576)return 2;
    for(unsigned long fd=5;fd<lim.rlim_cur;++fd)close(int(fd));
  }
  const pid_t parent=getppid();
  if(!peerParent(3,parent)||prctl(PR_SET_PDEATHSIG,SIGKILL)||getppid()!=parent||
     fcntl(3,F_SETFD,FD_CLOEXEC)||!lockActorProcess())return 2;
  // Standard inherited fd4 is the only anonymous mapping. It must be
  // exact locked on both sides before READY allows any secret write.
  auto map=LockedMapping::inherit(4,Arena);close(4);
  if(!map||(admit&&!admit()))return 2;
  Server server(3,std::move(map));return server.run();
}
}
