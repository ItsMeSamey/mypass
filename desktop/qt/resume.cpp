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
#include <cerrno>
#include <sys/file.h>
#include <sys/random.h>
#include <openssl/crypto.h>
#include "resume.hpp"
#include "sleep_state.hpp"

namespace mp {
int resumeMain() {
  ucred peer{};
  socklen_t len=sizeof(peer);
  if (geteuid()!=0 || getsockopt(0,SOL_SOCKET,SO_PEERCRED,&peer,&len) ||
      len!=sizeof(peer) || !peer.uid || peer.pid<=0) return 1;
  int original=-1;socklen_t originalSize=sizeof(original);
  if(getsockopt(0,SOL_SOCKET,SO_PEERPIDFD,&original,&originalSize)||originalSize!=sizeof(original)||original<0)return 1;
  struct Original {int fd;~Original(){close(fd);}} originalOwner{original};
  pollfd live{original,POLLIN,0};
  if(poll(&live,1,0)!=0)return 1;
  struct stat app{}, caller{};
  char path[64];
  snprintf(path,sizeof(path),"/proc/%d/exe",peer.pid);
  if (stat("/usr/bin/mypass",&app) || app.st_uid || (app.st_mode&022) ||
      stat(path,&caller) || caller.st_ino!=app.st_ino || caller.st_dev!=app.st_dev ||
      poll(&live,1,0)!=0) return 1;
  sleepgate::Mode firstMode{};if(!sleepgate::processMode(peer.pid,firstMode))return 1;

  // Root-only boot material and generation fence. A manual authenticated
  // caller acquires A, then S may commit only that exact one-use token.
  // Explicit D removes the token before revoking the material. The lock
  // spans all keyring operations, including the successful reply.
  constexpr size_t prefix=17,grant=16,local=48,linked=160;
  unsigned char data[prefix+grant+linked]{},generation[grant]{};
  struct Wipe {unsigned char *p;size_t n;~Wipe(){explicit_bzero(p,n);munlock(p,n);}} wipe{data,sizeof(data)},wipeGeneration{generation,sizeof(generation)};
  if(mlock(data,sizeof(data))||mlock(generation,sizeof(generation)))return 1;
  const auto connected=[&]{
    pollfd fds[]={{live.fd,POLLIN,0},{0,POLLIN|POLLRDHUP,0}};
    const int rc=poll(fds,2,0);
    return rc>=0&&!fds[0].revents&&!fds[1].revents;
  };
  // Read the single bounded packet before acquiring the global boot lock.
  const auto n=recv(0,data,sizeof(data),MSG_TRUNC);
  if(n<ssize_t(prefix)||n>ssize_t(sizeof(data))||!connected())return 1;
  unsigned char any=0;for(size_t i=1;i<prefix;++i)any|=data[i];
  if(!any)return 1;
  const int op=data[0];
  const bool storing=op=='S'&&(n==ssize_t(prefix+grant+local)||n==ssize_t(prefix+grant+linked));
  if(!storing&&!(n==ssize_t(prefix)&&(op=='A'||op=='R'||op=='D'||op=='P'||op=='U'))&&!(op=='V'&&n==ssize_t(prefix+grant)))return 1;
  if(storing&&n==ssize_t(prefix+grant+linked)){
    for(size_t i=prefix+grant+local;i<prefix+grant+local+64;++i)
      if(!((data[i]>='0'&&data[i]<='9')||(data[i]>='a'&&data[i]<='f')))return 1;
  }

  struct Fd {int n;~Fd(){if(n>=0)close(n);}};
  Fd parent{open("/run/mypass-resume",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)};
  struct stat dir{},named{},held{};
  if(parent.n<0||fstat(parent.n,&dir)||dir.st_uid!=0||!S_ISDIR(dir.st_mode)||(dir.st_mode&0777)!=0700)return 1;
  Fd lock{openat(parent.n,"keyring.lock",O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK,0600)};
  if(lock.n<0||fstat(lock.n,&held)||held.st_uid!=0||!S_ISREG(held.st_mode)||
     (held.st_mode&0777)!=0600||held.st_nlink!=1)return 1;
  bool acquired=false;
  for(int i=0;i<100&&connected();++i){
    if(!flock(lock.n,LOCK_EX|LOCK_NB)){acquired=true;break;}
    if(errno!=EWOULDBLOCK&&errno!=EAGAIN&&errno!=EINTR)return 1;
    pollfd paused{0,POLLIN|POLLRDHUP,0};if(poll(&paused,1,10)!=0)return 1;
  }
  struct stat currentDir{};
  if(!acquired||!connected()||lstat("/run/mypass-resume",&currentDir)||currentDir.st_dev!=dir.st_dev||
     currentDir.st_ino!=dir.st_ino||fstatat(parent.n,"keyring.lock",&named,AT_SYMLINK_NOFOLLOW)||
     named.st_dev!=held.st_dev||named.st_ino!=held.st_ino||named.st_nlink!=1)return 1;

  // Recheck exact original PID/executable/argv after caller-controlled wait
  // and again under the one stable owner, before accessing any key.
  struct stat callerNow{};
  if(stat(path,&callerNow)||callerNow.st_dev!=app.st_dev||callerNow.st_ino!=app.st_ino||!connected())return 1;
  sleepgate::Id identity{};memcpy(identity.data(),data+1,identity.size());
  sleepgate::Owner owner{};
  if(!sleepgate::ownerFor(peer.pid,peer.uid,identity,owner)||owner.mode!=firstMode||!connected())return 1;
  const sleepgate::Key indexedKey{uint32_t(peer.uid),identity};
  sleepgate::Ledger ledger;
  if(!sleepgate::indexed(parent.n,ledger)){
    if(op=='D'&&sleepgate::bootCaller(owner.mode))sleepgate::retireKey(indexedKey);
    return 1; // malformed/missing initialized metadata never authorizes access
  }
  if(op=='P'||op=='U'){
    bool okay=false;
    if(op=='P'){
      // Stale rows from killed processes are retired only by exact actual
      // absence, never by numeric PID or untrusted caller claim.
      if(!ledger.admits())return 1;
      const auto old=ledger.owners;
      for(const auto&entry:old){sleepgate::Fd process;const auto actual=sleepgate::inspectOwner(entry,process);
        if(actual==sleepgate::OwnerState::Dead&&!ledger.retireOwner(entry))return 1;}
      okay=ledger.addOwner(owner);
    }else{
      auto retiring=owner;retiring.retiring=true;
      okay=std::find(ledger.owners.begin(),ledger.owners.end(),retiring)!=ledger.owners.end()||ledger.markRetiring(owner);
    }
    return okay&&sleepgate::saveIndexed(parent.n,ledger)&&connected()&&send(0,"+",1,MSG_NOSIGNAL)==1?0:1;
  }
  if(!sleepgate::bootCaller(owner.mode))return 1;
  if(op!='D'&&(!ledger.admits()||!sleepgate::registered(ledger,owner)))return 1;
  // Register a key name durably BEFORE any generation/material issuance.
  if(op=='A'&&(!ledger.addKey(indexedKey)||!sleepgate::saveIndexed(parent.n,ledger)))return 1;
  if((op=='S'||op=='R'||op=='V')&&!ledger.hasKey(indexedKey))return 1;
  char name[100],generationName[116];
  int off=snprintf(name,sizeof(name),"mypass:boot-v2:%u:",peer.uid);
  for(size_t i=1;i<prefix;++i)off+=snprintf(name+off,3,"%02x",data[i]);
  snprintf(generationName,sizeof(generationName),"%s:g",name);
  constexpr int ring=KEY_SPEC_USER_KEYRING;
  const auto absent=[] {return errno==ENOKEY||errno==EKEYREVOKED||errno==EKEYEXPIRED;};
  const auto find=[&](const char *key){return syscall(SYS_keyctl,KEYCTL_SEARCH,ring,"user",key,0);};
  const auto revoke=[](const char *key){return sleepgate::revokeExact(key);};
  const auto replace=[&](const char *key,const unsigned char *bytes,size_t size){
    const auto old=find(key);if(old<0&&!absent())return false;
    const auto next=syscall(SYS_add_key,"user",key,bytes,size,KEY_SPEC_THREAD_KEYRING);
    if(next<0)return false;
    const bool ok=!syscall(SYS_keyctl,KEYCTL_SETPERM,next,0x003f0000U)&&
      !syscall(SYS_keyctl,KEYCTL_SET_TIMEOUT,next,0)&&connected()&&
      !syscall(SYS_keyctl,KEYCTL_LINK,next,ring);
    if(!ok)syscall(SYS_keyctl,KEYCTL_REVOKE,next);
    else if(old>=0&&old!=next)syscall(SYS_keyctl,KEYCTL_REVOKE,old);
    return ok;
  };
  bool ok=false;
  if(op=='A'){
    if(getrandom(generation,sizeof(generation),0)!=ssize_t(sizeof(generation))||
       !replace(generationName,generation,sizeof(generation)))return 1;
    return connected()&&send(0,generation,sizeof(generation),MSG_NOSIGNAL)==ssize_t(sizeof(generation))?0:1;
  }
  if(storing){
    const auto id=find(generationName);
    if(id<0||syscall(SYS_keyctl,KEYCTL_READ,id,generation,sizeof(generation))!=ssize_t(sizeof(generation))||
       CRYPTO_memcmp(generation,data+prefix,grant)!=0||!connected())return 1;
    // Consume before relinking. No duplicate or timed-out old S can restore
    // after D or after a subsequent genuine manual authentication.
    ok=revoke(generationName)&&replace(name,data+prefix,size_t(n)-prefix);
  }else if(op=='R'){
    const auto id=find(name);if(id<0||!connected())return 1;
    const auto length=syscall(SYS_keyctl,KEYCTL_READ,id,data,grant+linked);
    if((length==ssize_t(grant+local)||length==ssize_t(grant+linked))&&connected())
      return send(0,data,size_t(length),MSG_NOSIGNAL)==length?0:1;
    return 1;
  }else if(op=='V'){
    // A prior R does not authorize promotion after a completed explicit D
    // or a newer manual save. The exact committed token lives atomically
    // with the derived material in the same root-only key.
    const auto id=find(name);if(id<0||!connected())return 1;
    unsigned char current[grant+linked]{};
    Wipe wipeCurrent{current,sizeof(current)};
    if(mlock(current,sizeof(current)))return 1;
    const auto length=syscall(SYS_keyctl,KEYCTL_READ,id,current,sizeof(current));
    ok=(length==ssize_t(grant+local)||length==ssize_t(grant+linked))&&
       CRYPTO_memcmp(current,data+prefix,grant)==0;
  }else if(op=='D'){
    // Logical kernel revocation + exact absence, then retire only the
    // corresponding nonsecret index row. No physical kernel-memory claim.
    ok=sleepgate::retireKey(indexedKey)&&ledger.retireKey(indexedKey)&&sleepgate::saveIndexed(parent.n,ledger);
  }
  if(!ok||!connected()||send(0,"+",1,MSG_NOSIGNAL)!=1)return 1;
  return 0;
}

} // namespace mp
