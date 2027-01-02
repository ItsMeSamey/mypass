// Private synthetic root driver. No production fixture install/key enumeration.
#include <array>
#include <vector>
#include <string>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cerrno>
#include <chrono>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <sys/syscall.h>
#include <sys/prctl.h>
#include <linux/keyctl.h>
#include <linux/magic.h>
#include <fcntl.h>
#include <poll.h>
#include <grp.h>
#include <unistd.h>
namespace {
using Id=std::array<unsigned char,16>;
constexpr char known[]="/qa/known";
[[noreturn]]void fail(const char*s){std::fprintf(stderr,"Boot-order root fixture failure: %s\n",s);std::exit(1);}
void require(bool ok,const char*s){if(!ok)fail(s);}
bool mapExact(const char*path){
 FILE*f=fopen(path,"re");if(!f)return false;unsigned a,b,c,d,e,g,h;
 const bool ok=fscanf(f,"%u%u%u%u%u%u",&a,&b,&c,&d,&e,&g)==6&&a==0&&b==61000&&c==1&&d==700&&e==61700&&g==1&&fscanf(f,"%u",&h)==EOF;
 fclose(f);return ok;
}
void privateRoot(){
 struct statfs fs{};struct stat home{},file{};
 require(getuid()==0&&geteuid()==0&&mapExact("/proc/self/uid_map")&&mapExact("/proc/self/gid_map")&&
   !statfs("/run",&fs)&&fs.f_type==TMPFS_MAGIC&&lstat("/home/a",&home)&&errno==ENOENT&&
   !lstat(known,&file)&&S_ISREG(file.st_mode)&&file.st_uid==0&&(file.st_mode&0777)==0600&&file.st_nlink==1,
   "exact mapped root and private known-ID file");
}
std::string hex(const Id&id){
 static constexpr char chars[]="0123456789abcdef";std::string out;
 for(auto c:id){out+=chars[c>>4];out+=chars[c&15];}return out;
}
bool validHex(const std::string&v){
 if(v.size()!=32||v==std::string(32,'0'))return false;
 for(char c:v)if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')))return false;
 return true;
}
std::string key(const std::string&id,bool generation){return "mypass:boot-v2:700:"+id+(generation?":g":"");}
long find(const std::string&name){return syscall(SYS_keyctl,KEYCTL_SEARCH,KEY_SPEC_USER_KEYRING,"user",name.c_str(),0);}
bool absentError(){return errno==ENOKEY||errno==EKEYREVOKED||errno==EKEYEXPIRED;}
bool absent(const std::string&n){return find(n)<0&&errno==ENOKEY;}
bool exists(const std::string&n){return find(n)>=0;}
void remember(const std::string&id){
 require(validHex(id),"actual creation syntax");const int fd=open(known,O_WRONLY|O_APPEND|O_NOFOLLOW|O_CLOEXEC);
 require(fd>=0,"open exact known file");const auto line=id+"\n";
 const bool written=write(fd,line.data(),line.size())==ssize_t(line.size())&&!fsync(fd);close(fd);require(written,"record original creation before A");
}
bool revoke(const std::string&name){
 const auto id=find(name);if(id<0)return absentError();
 return (!syscall(SYS_keyctl,KEYCTL_REVOKE,id)||absentError())&&
  (syscall(SYS_keyctl,KEYCTL_READ,id,nullptr,0)<0&&absentError())&&
  (!syscall(SYS_keyctl,KEYCTL_UNLINK,id,KEY_SPEC_USER_KEYRING)||errno==ENOKEY)&&absent(name);
}
void cleanup(){
 privateRoot();const int fd=open(known,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);require(fd>=0,"known cleanup open");
 char data[67]{};const auto n=read(fd,data,sizeof(data));close(fd);
 require(n>=0&&n<=66&&n%33==0,"exact at most two recorded origins");
 for(ssize_t off=0;off<n;off+=33){const std::string id(data+off,32);require(data[off+32]=='\n'&&validHex(id),"synthetic known cleanup origin");
  require(revoke(key(id,true))&&revoke(key(id,false)),"exact synthetic generation/material absent");}
 require(revoke("mypass:boot-index-v1"),"exact synthetic sentinel absent");
 std::puts("PASS boot-order isolated exact known key cleanup");
}
void driver(){
 privateRoot();struct stat file{};require(!stat(known,&file)&&file.st_size==0,"fresh known file");
 require(!lstat("/usr/bin/mypass",&file)&&S_ISREG(file.st_mode)&&file.st_uid==0&&(file.st_mode&0777)==0555,"synthetic root-owned actual GUI fixture");
 const int listener=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0);require(listener>=0,"root listener");
 sockaddr_un addr{};addr.sun_family=AF_UNIX;std::strcpy(addr.sun_path,"/run/mypass-resume.sock");
 require(!bind(listener,reinterpret_cast<sockaddr*>(&addr),sizeof(addr))&&!chmod(addr.sun_path,0666)&&!listen(listener,16),"private root helper socket");
 require(!mkdir("/run/mypass-resume",0700),"fresh root helper lock dir");
 int stagefd[2];require(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,stagefd),"private stage socket");
 const pid_t gui=fork();require(gui>=0,"GUI fork");
 if(!gui){
  close(stagefd[0]);if(dup2(stagefd[1],20)<0)_exit(125);
  for(int cap=0;cap<64;++cap)if(prctl(PR_CAPBSET_DROP,cap,0L,0L,0L)&&errno!=EINVAL)_exit(125);
  if(setgroups(0,nullptr)||setgid(700)||setuid(700)||prctl(PR_SET_NO_NEW_PRIVS,1L,0L,0L,0L))_exit(125);
  execl("/usr/bin/mypass","/usr/bin/mypass",nullptr);_exit(126);
 }
 close(stagefd[1]);std::vector<pid_t> helpers;std::vector<std::string> ids;long generationSerial=-1,materialSerial=-1;
 const char sequence[]={'O','A','D','N','O','F','L'};size_t step=0;int status=0;bool guiDone=false;
 const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(100);
 while(std::chrono::steady_clock::now()<deadline){
  pollfd p[]={{listener,POLLIN,0},{stagefd[0],POLLIN,0}};const int rc=poll(p,2,25);require(rc>=0||errno==EINTR,"stage poll");
  if(p[0].revents&POLLIN){
   int connection=accept4(listener,nullptr,nullptr,SOCK_CLOEXEC);require(connection>=0&&helpers.size()<32,"bounded actual helper");
   pid_t helper=fork();require(helper>=0,"helper fork");
   if(!helper){if(dup2(connection,0)<0)_exit(125);execl("/qa/helper","/qa/helper","resume",nullptr);_exit(126);}
   close(connection);helpers.push_back(helper);
  }
  if(p[1].revents&POLLIN){
   unsigned char msg[17]{};const auto n=recv(stagefd[0],msg,sizeof(msg),MSG_TRUNC);
   if(n>0){
    require(n==17&&step<sizeof(sequence)&&msg[0]==sequence[step],"exact ordered GUI stage");
    Id id{};memcpy(id.data(),msg+1,16);const auto text=hex(id);require(validHex(text),"exact actual creation");
    const char stage=sequence[step];
    if(stage=='O'){
      require((ids.empty()||ids.front()!=text)&&ids.size()<2,"fresh creation identity");remember(text);ids.push_back(text);
      require(absent(key(text,true))&&absent(key(text,false)),"no prior synthetic capability");
    }else{
      require(!ids.empty()&&ids.back()==text,"same actual GUI creation");
      require(exists("mypass:boot-index-v1"),"actual root sentinel still live");
      if(stage=='A'){
        generationSerial=find(key(text,true));
        require(generationSerial>0&&absent(key(text,false)),"A exists before queued worker");
      }else if(stage=='F'){
        materialSerial=find(key(text,false));
        require(absent(key(text,true))&&materialSerial>0,"actual S after fresh verified create");
      }else{
        require(absent(key(text,true))&&absent(key(text,false)),"D or retired worker cannot recreate A");
        const auto retired=stage=='L'?materialSerial:generationSerial;
        require(retired>0&&syscall(SYS_keyctl,KEYCTL_READ,retired,nullptr,0)<0&&absentError(),"exact prior serial unavailable without reading bytes");
      }
    }
    ++step;require(send(stagefd[0],"+",1,MSG_NOSIGNAL)==1,"stage ack");
    std::fprintf(stderr,"Actual queued GUI boot-order stage %c passed\n",stage);
   }
  }
  for(auto it=helpers.begin();it!=helpers.end();){
   int st=0;const pid_t got=waitpid(*it,&st,WNOHANG);
   if(got==*it){require(WIFEXITED(st)&&(WEXITSTATUS(st)==0||WEXITSTATUS(st)==1),"actual helper terminal");it=helpers.erase(it);}
   else{require(got==0,"helper owner wait");++it;}
  }
  if(!guiDone){auto got=waitpid(gui,&status,WNOHANG);if(got==gui)guiDone=true;else require(got==0,"actual GUI wait");}
  if(guiDone&&helpers.empty()){
   require(WIFEXITED(status)&&WEXITSTATUS(status)==0&&step==sizeof(sequence),"actual complete GUI sequence");
   close(stagefd[0]);close(listener);cleanup();
   std::puts("PASS real Window held queued auth D removes generation before and after worker, fresh create S final D");return;
  }
 }
 fail("bounded actual GUI deadline");
}
}
int main(int argc,char**argv){
 privateRoot();
 if(argc==2&&!std::strcmp(argv[1],"--cleanup")){cleanup();return 0;}
 if(argc!=1)return 2;driver();return 0;
}
