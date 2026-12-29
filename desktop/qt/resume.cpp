// Single systemd-accepted request. No writable files or caller-supplied paths.
#include <linux/keyctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/mman.h>
#include <unistd.h>
#include <cstdio>
#include <cstring>
#include <poll.h>
#include <fcntl.h>
#include "resume.hpp"

namespace mp {
namespace {
bool guiCaller(pid_t pid) {
  char path[64],args[4096];
  snprintf(path,sizeof(path),"/proc/%d/cmdline",pid);
  const int fd=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
  if(fd<0)return false;
  const auto n=read(fd,args,sizeof(args));close(fd);
  // Executable identity is independently checked. Mode prevents the newly
  // unified browser/registry/sync modes acquiring the former GUI-only grant.
  return n>1&&n<ssize_t(sizeof(args))&&args[n-1]=='\0'&&
         memchr(args,'\0',size_t(n-1))==nullptr;
}
}
int resumeMain() {
  ucred peer{};
  socklen_t len=sizeof(peer);
  if (geteuid()!=0 || getsockopt(0,SOL_SOCKET,SO_PEERCRED,&peer,&len) ||
      len!=sizeof(peer) || !peer.uid || peer.pid<=0) return 1;
  pollfd live{int(syscall(SYS_pidfd_open,peer.pid,0)),POLLIN,0};
  if (live.fd<0) return 1;
  struct stat app{}, caller{};
  char path[64];
  snprintf(path,sizeof(path),"/proc/%d/exe",peer.pid);
  if (stat("/usr/bin/mypass",&app) || app.st_uid || (app.st_mode&022) ||
      stat(path,&caller) || caller.st_ino!=app.st_ino || caller.st_dev!=app.st_dev ||
      !guiCaller(peer.pid)||poll(&live,1,0)!=0) return 1;

  // Opcode, 32 random bytes from the login ring, optional random wrapping key.
  unsigned char data[33+32]{};
  if (mlock(data,sizeof(data))) return 1;
  const auto n=recv(0,data,sizeof(data),MSG_TRUNC);
  if (n<33 || n>ssize_t(sizeof(data))) return 1;
  char name[100];
  int off=snprintf(name,sizeof(name),"mypass:%u:",peer.uid);
  for(int i=1;i<=32;++i) off+=snprintf(name+off,3,"%02x",data[i]);
  constexpr int ring=KEY_SPEC_USER_KEYRING;
  auto id=syscall(SYS_keyctl,KEYCTL_SEARCH,ring,"user",name,0);
  const int op=data[0];
  bool ok=false;
  if ((op=='S'||op=='K') && n==65 && id<0) {
    id=syscall(SYS_add_key,"user",name,data+33,size_t(n-33),KEY_SPEC_THREAD_KEYRING);
    if (id>=0) {
      ok=!syscall(SYS_keyctl,KEYCTL_SETPERM,id,0x003f0000U) &&
         !syscall(SYS_keyctl,KEYCTL_SET_TIMEOUT,id,op=='S'?3600:0) &&
         !syscall(SYS_keyctl,KEYCTL_LINK,id,ring);
      if(!ok) syscall(SYS_keyctl,KEYCTL_REVOKE,id);
    }
  } else if(n==33 && id>=0) {
    if(op=='R') {
      auto size=syscall(SYS_keyctl,KEYCTL_READ,id,data,32);
      if(size==32) send(0,data,size,MSG_NOSIGNAL);
      explicit_bzero(data,sizeof(data));
      return 0;
    }
    if(op=='D') ok=!syscall(SYS_keyctl,KEYCTL_REVOKE,id);
    if(op=='T'||op=='I') ok=!syscall(SYS_keyctl,KEYCTL_SET_TIMEOUT,id,op=='T'?3600:0);
  }
  explicit_bzero(data,sizeof(data));
  if(ok) send(0,"+",1,MSG_NOSIGNAL);
  return 0;
}

} // namespace mp
