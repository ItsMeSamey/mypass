// Private synthetic protocol fixture, never a production peer or user vault.
// Build two tiny executables from this one source; the driver mounts the
// actual candidate resume helper separately and uses exact /usr/bin/mypass
// root-owned peer only inside the approved synthetic namespace.
#include <array>
#include <vector>
#include <string>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cerrno>
#include <chrono>
#include <algorithm>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/random.h>
#include <poll.h>
#include <grp.h>
#include <signal.h>
#include <unistd.h>

namespace {
constexpr const char *socketPath="/run/mypass-resume.sock";
constexpr size_t prefix=17,token=16,material=48;
using Bytes=std::vector<unsigned char>;
using Id=std::array<unsigned char,16>;
[[noreturn]] void fail(const char *label){std::fprintf(stderr,"Synthetic boot fixture failed: %s\n",label);std::exit(1);}
void require(bool ok,const char *label){if(!ok)fail(label);}
struct Fd{int fd=-1;Fd()=default;explicit Fd(int n):fd(n){}~Fd(){if(fd>=0)close(fd);}Fd(const Fd&)=delete;Fd&operator=(const Fd&)=delete;};
sockaddr_un address(){sockaddr_un addr{};addr.sun_family=AF_UNIX;std::strcpy(addr.sun_path,socketPath);return addr;}
std::string hex(const Id &id){static constexpr char digits[]="0123456789abcdef";std::string out;for(auto b:id){out+=digits[b>>4];out+=digits[b&15];}return out;}
Id decode(const char *text){
  require(text&&std::strlen(text)==32,"synthetic creation length");Id id{};
  for(size_t at=0;at<16;++at){auto nibble=[](char c)->int{return c>='0'&&c<='9'?c-'0':c>='a'&&c<='f'?c-'a'+10:-1;};
    const int first=nibble(text[2*at]),second=nibble(text[2*at+1]);require(first>=0&&second>=0,"synthetic creation hex");id[at]=unsigned(first*16+second);}
  return id;
}
Bytes packet(char op,const Id&id,const Bytes&grant={},const Bytes&data={}){
  Bytes p;p.reserve(prefix+grant.size()+data.size());p.push_back(op);p.insert(p.end(),id.begin(),id.end());p.insert(p.end(),grant.begin(),grant.end());p.insert(p.end(),data.begin(),data.end());return p;
}
int connectPeer(){
  int fd=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0);require(fd>=0,"peer socket");
  auto addr=address();require(connect(fd,reinterpret_cast<sockaddr*>(&addr),sizeof(addr))==0,"peer connect");return fd;
}
void sendPacket(int fd,const Bytes&p){require(send(fd,p.data(),p.size(),MSG_NOSIGNAL)==ssize_t(p.size()),"peer send");}
Bytes readReply(int fd){
  pollfd p{fd,POLLIN,0};require(poll(&p,1,3500)>0,"bounded helper reply");
  unsigned char data[192]{};const auto n=recv(fd,data,sizeof(data),MSG_TRUNC);
  if(n<0&&errno==ECONNRESET)return {};
  require(n>=0&&n<=ssize_t(sizeof(data)),"reply bounds");return Bytes(data,data+n);
}
Bytes ask(char op,const Id&id,const Bytes&grant={},const Bytes&data={}){
  Fd fd(connectPeer());sendPacket(fd.fd,packet(op,id,grant,data));return readReply(fd.fd);
}
Bytes synthetic(unsigned seed){Bytes b(material);for(size_t i=0;i<b.size();++i)b[i]=static_cast<unsigned char>(seed+i*7);return b;}
Bytes begin(const Id&id){auto g=ask('A',id);require(g.size()==token,"manual A grant");return g;}
void save(const Id&id,const Bytes&g,const Bytes&m){require(ask('S',id,g,m)==Bytes{'+'},"exact one-use S");}
void revoke(const Id&id){require(ask('D',id)==Bytes{'+'},"explicit D");}
void absent(const Id&id){require(ask('R',id).empty(),"no capability");}
void current(const Id&id,const Bytes&g,const Bytes&m){auto r=ask('R',id);auto expected=g;expected.insert(expected.end(),m.begin(),m.end());require(r==expected,"exact R material");require(ask('V',id,g)==Bytes{'+'},"exact V");}
#ifdef MYPASS_BOOT_PEER
int peer(){
  const char *role=std::getenv("MYPASS_BOOT_FIXTURE_ROLE");require(role&&geteuid()!=0,"synthetic nonroot peer");
  const Id id=decode(std::getenv("MYPASS_BOOT_FIXTURE_CREATION"));const auto first=synthetic(13),second=synthetic(51);
  if(!std::strcmp(role,"seed")){
    absent(id);
    auto g=begin(id);save(id,g,first);current(id,g,first);
    require(ask('S',id,g,second).empty(),"one use S denied");
    auto old=begin(id);
    // Keep the original S socket connected to its own real helper while a
    // different connection completes D. Only then submit stale S.
    Fd held(connectPeer());revoke(id);sendPacket(held.fd,packet('S',id,old,second));
    require(readReply(held.fd).empty(),"still-connected stale S after D");
    absent(id);require(ask('V',id,g).empty(),"stale R token after D");
    auto disconnected=begin(id);revoke(id);
    {Fd late(connectPeer());sendPacket(late.fd,packet('S',id,disconnected,second));}
    absent(id);
    auto fresh=begin(id);require(fresh!=g&&fresh!=old&&fresh!=disconnected,"fresh A token");
    save(id,fresh,second);current(id,fresh,second);
    require(ask('V',id,g).empty(),"old R token after new S");
    auto foreign=id;foreign[0]^=1;absent(foreign);
    // Exit without D: all real helper/peer processes retire. A later
    // independent exact same UID caller must recover the boot material.
    return 0;
  }
  if(!std::strcmp(role,"foreign")){absent(id);return 0;}
  if(!std::strcmp(role,"wrong-exe")||!std::strcmp(role,"wrong-mode")){
    // Authentic root helper rejects before reading packet.
    Fd fd(connectPeer());require(readReply(fd.fd).empty(),"wrong peer denied");return 0;
  }
  if(!std::strcmp(role,"resume")){
    auto r=ask('R',id);require(r.size()==token+material,"cold exact R");
    Bytes g(r.begin(),r.begin()+token),m(r.begin()+token,r.end());
    require(m==second,"cold derived material");require(ask('V',id,g)==Bytes{'+'},"cold V");
    revoke(id);absent(id);require(ask('V',id,g).empty(),"explicit Lock retirement");
    auto newGrant=begin(id);save(id,newGrant,first);current(id,newGrant,first);revoke(id);absent(id);
    return 0;
  }
  fail("unknown fixture role");
}
#else
using Clock=std::chrono::steady_clock;
pid_t launchPeer(const char *path,const char *role,const std::string &id,uid_t uid,const char *mode){
  auto pid=fork();require(pid>=0,"peer fork");
  if(!pid){
    if(setgroups(0,nullptr)||setgid(uid)||setuid(uid))_exit(125);
    if(setenv("MYPASS_BOOT_FIXTURE_ROLE",role,1)||setenv("MYPASS_BOOT_FIXTURE_CREATION",id.c_str(),1))_exit(125);
    if(mode)execl(path,path,mode,nullptr);else execl(path,path,nullptr);
    _exit(126);
  }
  return pid;
}
void phase(int listener,const char *helper,pid_t peer){
  std::vector<pid_t> children;auto end=Clock::now()+std::chrono::seconds(20);int peerStatus=0;bool peerDone=false;
  while(Clock::now()<end){
    pollfd p{listener,POLLIN,0};const auto ready=poll(&p,1,25);
    if(ready>0){
      Fd connection(accept4(listener,nullptr,nullptr,SOCK_CLOEXEC));require(connection.fd>=0,"accept");
      require(children.size()<128,"helper count");
      auto child=fork();require(child>=0,"helper fork");
      if(!child){if(dup2(connection.fd,0)<0)_exit(125);execl(helper,helper,"resume",nullptr);_exit(126);}
      children.push_back(child);
    }else if(ready<0&&errno!=EINTR)fail("listener poll");
    for(auto it=children.begin();it!=children.end();){
      int status=0;const auto done=waitpid(*it,&status,WNOHANG);
      if(done==*it){require(WIFEXITED(status)&&(WEXITSTATUS(status)==0||WEXITSTATUS(status)==1),"real helper exit");it=children.erase(it);}
      else{require(done==0,"helper wait");++it;}
    }
    if(!peerDone){const auto done=waitpid(peer,&peerStatus,WNOHANG);if(done==peer)peerDone=true;else require(done==0,"peer wait");}
    if(peerDone&&children.empty()){require(WIFEXITED(peerStatus)&&WEXITSTATUS(peerStatus)==0,"synthetic peer exact success");return;}
  }
  if(!peerDone){kill(peer,SIGKILL);waitpid(peer,nullptr,0);}
  for(auto child:children){kill(child,SIGKILL);waitpid(child,nullptr,0);}
  fail("fixture deadline");
}
int driver(int argc,char **argv){
  require(argc==3&&geteuid()==0&&std::getenv("MYPASS_BOOT_FIXTURE_PRIVATE")&&
    !std::strcmp(std::getenv("MYPASS_BOOT_FIXTURE_PRIVATE"),"1"),"private root driver only");
  struct stat root{},peer{},other{},helper{},st{};
  require(!lstat("/run",&root)&&S_ISDIR(root.st_mode)&&root.st_uid==0,"private run owner");
  require(!lstat("/usr/bin/mypass",&peer)&&S_ISREG(peer.st_mode)&&peer.st_uid==0&&!(peer.st_mode&022),"synthetic peer inode");
  require(!lstat(argv[1],&helper)&&S_ISREG(helper.st_mode)&&helper.st_uid==0&&!(helper.st_mode&022)&&
    (helper.st_dev!=peer.st_dev||helper.st_ino!=peer.st_ino),"separate actual root helper");
  require(!lstat(argv[2],&other)&&S_ISREG(other.st_mode)&&other.st_uid==0&&!(other.st_mode&022)&&
    (other.st_dev!=peer.st_dev||other.st_ino!=peer.st_ino),"wrong executable distinct");
  require(lstat(socketPath,&st)&&errno==ENOENT,"fresh private socket");
  require(mkdir("/run/mypass-resume",0700)==0,"fresh private lock directory");
  Fd server(socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0));require(server.fd>=0,"root listen");
  const auto addr=address();require(bind(server.fd,reinterpret_cast<const sockaddr*>(&addr),sizeof(addr))==0&&
    chmod(socketPath,0666)==0&&listen(server.fd,16)==0,"private socket bind");
  Id creation{};require(getrandom(creation.data(),creation.size(),0)==ssize_t(creation.size()),"synthetic creation random");
  const auto id=hex(creation);
  phase(server.fd,argv[1],launchPeer("/usr/bin/mypass","seed",id,700,nullptr));
  phase(server.fd,argv[1],launchPeer("/usr/bin/mypass","foreign",id,701,"--connector"));
  phase(server.fd,argv[1],launchPeer(argv[2],"wrong-exe",id,700,nullptr));
  phase(server.fd,argv[1],launchPeer("/usr/bin/mypass","wrong-mode",id,700,"--invalid"));
  phase(server.fd,argv[1],launchPeer("/usr/bin/mypass","resume",id,700,"--connector"));
  require(unlink(socketPath)==0,"private socket cleanup");
  std::puts("PASS actual root helper generation, held/disconnected stale S, exact R/V, wrong UID/executable/mode, helper/peer cold restart and explicit D");
  return 0;
}
#endif
}
int main(int argc,char **argv){
#ifdef MYPASS_BOOT_PEER
  (void)argc;(void)argv;return peer();
#else
  return driver(argc,argv);
#endif
}
