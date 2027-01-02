#pragma once
#include "actor_wire.hpp"
#include <string>
#include <vector>
#include <cstdlib>
#include <cstdio>
extern char **environ;
namespace mp::secure {
inline pid_t waitOwned(pid_t pid,int*status,int flags,unsigned* interruptions=nullptr) noexcept{
  pid_t got;do{got=waitpid(pid,status,flags);if(got<0&&errno==EINTR&&interruptions)++*interruptions;}while(got<0&&errno==EINTR);
  return got;
}
class ActorClient final{
  LockedMapping memory;
  int socket=-1,pidfd=-1;
  pid_t pid=-1;
  uint64_t sequence=0;
  size_t used=0;
  bool live=false;
  static int duplicate(int fd){return fcntl(fd,F_DUPFD_CLOEXEC,10);}
  static bool exactPidfd(int fd,pid_t expected){
    char name[64],value[1024];std::snprintf(name,sizeof(name),"/proc/self/fdinfo/%d",fd);
    const int info=open(name,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);if(info<0)return false;
    const auto n=read(info,value,sizeof(value)-1);close(info);if(n<=0||n>=ssize_t(sizeof(value)-1))return false;
    value[n]=0;const char*line=std::strstr(value,"\nPid:");
    if(!line)return false;char*end=nullptr;errno=0;const auto pid=std::strtol(line+5,&end,10);
    return !errno&&pid==expected&&end!=line+5&&*end=='\n';
  }
  static bool readyRead(int fd,int ms){
    pollfd p{fd,POLLIN,0};
    int rc;do{rc=poll(&p,1,ms);}while(rc<0&&errno==EINTR);
    return rc==1&&(p.revents&POLLIN);
  }
  bool retirement() noexcept{
    bool natural=false;live=false;if(socket>=0){close(socket);socket=-1;}
    if(pid>0){
      int status=0;pid_t got=0;
      auto exitedWithoutStatus=[&]{
        if(got>=0||errno!=ECHILD)return false;
        if(pidfd<0)return true; // exact unreaped own child not admitted
        pollfd p{pidfd,POLLIN,0};int rc;
        do{rc=poll(&p,1,0);}while(rc<0&&errno==EINTR);
        return rc==1&&(p.revents&POLLIN);
      };
      for(int i=0;i<100;++i){got=waitOwned(pid,&status,WNOHANG);if(got!=0)break;usleep(10000);}
      if(got==0){
        bool sent=false;
        if(pidfd>=0)sent=!syscall(SYS_pidfd_send_signal,pidfd,SIGKILL,nullptr,0)||errno==ESRCH;
        // No numeric-PID signal fallback. Before READY no credential was
        // admitted; closing/parent death retires the original exact child.
        if(sent)for(int i=0;i<200;++i){got=waitOwned(pid,&status,WNOHANG);if(got!=0)break;usleep(10000);}
      }
      const bool reaped=got==pid||exitedWithoutStatus();
      // Never release mapping/identity or admit a successor while the
      // original process may still live. Process exit triggers its PDEATHSIG.
      if(!reaped)_exit(125);
      natural=got==pid&&WIFEXITED(status)&&WEXITSTATUS(status)==0;
    }
    if(pidfd>=0)close(pidfd);
    pidfd=-1;pid=-1;sequence=0;memory=LockedMapping{};used=0;return natural;
  }
  bool spawn(const char* executable){
    if(!executable||executable[0]!='/')return false;
    const int executableFd=open(executable,O_PATH|O_CLOEXEC|O_NOFOLLOW);
    struct stat identity{},self{};
    if(executableFd<0||fstat(executableFd,&identity)||!S_ISREG(identity.st_mode)){
      if(executableFd>=0)close(executableFd);return false;}
#if defined(MYPASS_PEER_APPROVED)&&!defined(MYPASS_TEST_ACTOR)
    if(stat("/proc/self/exe",&self)||identity.st_uid||(identity.st_mode&022)||
       identity.st_dev!=self.st_dev||identity.st_ino!=self.st_ino){close(executableFd);return false;}
#endif
    const int binary=duplicate(executableFd);close(executableFd);if(binary<0)return false;
    memory=LockedMapping::create(Arena);if(!memory){close(binary);return false;}
    int ends[2];if(socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,ends)){close(binary);return false;}
    const int child=duplicate(ends[1]),shared=duplicate(memory.fd());
    close(ends[1]);socket=ends[0];
    if(child<0||shared<0){if(child>=0)close(child);if(shared>=0)close(shared);close(binary);retirement();return false;}
    posix_spawn_file_actions_t actions;
    if(posix_spawn_file_actions_init(&actions)){close(child);close(shared);close(binary);retirement();return false;}
    bool okay=!posix_spawn_file_actions_adddup2(&actions,child,3)&&!posix_spawn_file_actions_adddup2(&actions,shared,4)&&!posix_spawn_file_actions_adddup2(&actions,binary,5);
#if defined(__GLIBC__) && __GLIBC_PREREQ(2,34)
    okay=okay&&!posix_spawn_file_actions_addclosefrom_np(&actions,6);
#else
    okay=okay&&!posix_spawn_file_actions_addclose(&actions,child)&&!posix_spawn_file_actions_addclose(&actions,shared)&&!posix_spawn_file_actions_addclose(&actions,binary);
#endif
    // Child rechecks exact socket parent and closes all remaining descriptors
    // before initialization; no arbitrary shell or executable search.
    char mode[]="--vault-actor";char*args[]={const_cast<char*>(executable),mode,nullptr};
    std::vector<std::string> values;
    const char* names[]={"HOME","XDG_DATA_HOME","XDG_CONFIG_HOME","XDG_RUNTIME_DIR","LANG","LC_ALL","LC_CTYPE","TZ"
#ifdef MYPASS_TEST_HARNESS
      ,"MYPASS_TEST_ACTOR_DROP_SUBMIT","MYPASS_TEST_SSH_UI"
#endif
    };
    for(const char*name:names)if(const char*value=getenv(name)){if(std::strlen(value)>4096){okay=false;break;}values.emplace_back(std::string(name)+"="+value);}
    std::vector<char*> env;for(auto&value:values)env.push_back(value.data());env.push_back(nullptr);
    if(okay)okay=!posix_spawn(&pid,"/proc/self/fd/5",&actions,nullptr,args,env.data());
    posix_spawn_file_actions_destroy(&actions);close(child);close(shared);close(binary);
    if(!okay||pid<=1){retirement();return false;}
    Control response;Rights rights;
    if(!readyRead(socket,5000)||!receiveControl(socket,response,rights)||rights.count!=1||response.call!=Call::Ready||response.sequence||response.status||response.length){retirement();return false;}
    pidfd=rights.fds[0];rights.fds[0]=-1;
    pollfd exact{pidfd,POLLIN,0};int rc;do{rc=poll(&exact,1,0);}while(rc<0&&errno==EINTR);
    if(rc!=0||!exactPidfd(pidfd,pid)){close(pidfd);pidfd=-1;retirement();return false;}
    live=true;return true;
  }
public:
  ActorClient()=default;ActorClient(const ActorClient&)=delete;ActorClient&operator=(const ActorClient&)=delete;
  ~ActorClient(){retirement();}
  // Production caller selects only same root-owned installed executable.
  // The isolated native fixture may supply its own exact absolute ELF.
  bool start(const char* executable){return !live&&pid<0&&spawn(executable);}
  bool active()const noexcept{return live;}
  bool retired()const noexcept{return !live&&pid<0;}
  uint8_t* meta()noexcept{return live?memory.data():nullptr;}
  uint8_t* data()noexcept{return live?memory.data()+Metadata:nullptr;}
  const uint8_t* data()const noexcept{return live?memory.data()+Metadata:nullptr;}
  void clear()noexcept{
    if(live){explicit_bzero(meta(),Metadata);if(used)explicit_bzero(data(),used);}
    used=0;
  }
  // Callers write directly into this locked arena, not a temporary wire
  // QByteArray. The owning Session thread parses reply in place, then clear.
  bool begin(size_t n){if(!live||n>Payload)return false;clear();used=n;return true;}
  // Only CoreBridge exact reply-free path uses this after a successful
  // Copy. Preserve the locked response until original lease release ACK.
  bool preserveReplyMetadata(){if(!live||!used)return false;explicit_bzero(meta(),Metadata);return true;}
  int32_t call(Call op,uint32_t n,uint32_t& output,const int*rights=nullptr,size_t count=0){
    output=0;if(!live||op==Call::Ready||n>used||n>Payload||sequence==UINT64_MAX)return MYPASS_INVALID;
    Control request;request.call=op;request.sequence=++sequence;request.length=n;
    Control response;Rights received;
    if(!sendControl(socket,request,rights,count)||!readyRead(socket,65000)||!receiveControl(socket,response,received)||
       received.count||response.call!=op||response.sequence!=sequence||response.length>Payload||
       (response.status!=MYPASS_OK&&response.length)){
      retirement();return MYPASS_UNCERTAIN;
    }
    used=used>response.length?used:response.length;output=response.length;
    return response.status;
  }
  bool finish(){return retirement();}
};
}
