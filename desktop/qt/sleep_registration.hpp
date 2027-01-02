// Nonsecret exact process-lifetime registration before any sensitive admission.
#pragma once
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/random.h>
#include <sys/eventfd.h>
#include <poll.h>
#include <signal.h>
#include <unistd.h>
#include <array>
#include <cerrno>
#include <cstring>
namespace mp::sleepgate {
inline int wakeFd=-1;
inline void rootWake(int,siginfo_t* info,void*) noexcept{
  if(info&&info->si_uid==0&&wakeFd>=0){const uint64_t one=1;const auto ignored=write(wakeFd,&one,sizeof(one));(void)ignored;}
}
inline bool prepareWake(){
  if(wakeFd>=0)return false;
  wakeFd=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC);if(wakeFd<0)return false;
  struct sigaction action{};action.sa_sigaction=rootWake;action.sa_flags=SA_SIGINFO|SA_RESTART;sigemptyset(&action.sa_mask);
  return sigaction(SIGUSR1,&action,nullptr)==0;
}
class Registration final{
  std::array<unsigned char,17> packet{};
  bool active=false;
  bool exchange(char op){
    packet[0]=op;
    sockaddr_un address{AF_UNIX,"/run/mypass-resume.sock"};
    const int fd=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC|SOCK_NONBLOCK,0);if(fd<0)return false;
    ucred server{};socklen_t size=sizeof(server);bool ok=false;
    if(!connect(fd,reinterpret_cast<sockaddr*>(&address),sizeof(address))&&
       !getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&server,&size)&&size==sizeof(server)&&server.uid==0&&server.pid>0&&
       send(fd,packet.data(),packet.size(),MSG_NOSIGNAL)==ssize_t(packet.size())){
      pollfd ready{fd,POLLIN,0};int rc;do{rc=poll(&ready,1,1500);}while(rc<0&&errno==EINTR);
      char ack=0;ok=rc==1&&(ready.revents&POLLIN)&&recv(fd,&ack,1,MSG_TRUNC)==1&&ack=='+';
    }
    close(fd);return ok;
  }
public:
  Registration()=default;Registration(const Registration&)=delete;Registration&operator=(const Registration&)=delete;
  bool begin(){if(active||getrandom(packet.data()+1,16,0)!=16)return false;active=exchange('P');return active;}
  // U is only a retiring hint; the root ledger keeps the owner until exact
  // process death. A failed U must never permit hibernation while we live.
  ~Registration(){if(active)exchange('U');}
};
}
