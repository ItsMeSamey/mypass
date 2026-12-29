// SPDX-License-Identifier: MIT
// A single installed executable. Root resume uses only libc; registry/sync
// load the Rust core; GUI/browser/import load the private Qt module lazily.
#include "native_host.hpp"
#include "resume.hpp"
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <climits>
#include <cstdint>
#include <dlfcn.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#if !defined(MYPASS_PEER_APPROVED) && !defined(MYPASS_SYNC_FIXTURE)
#error "Packaging requires explicit release approval"
#endif
namespace {
// Actual executable identity determines the sole allowed module owner. The
// installed root-owned executable cannot load a user-owned relative or PATH
// substitute. A private, user-owned build is testable without system install.
bool modulePath(const char *name,char (&out)[PATH_MAX]){
  struct stat exe{},module{};
  char path[PATH_MAX],canonical[PATH_MAX];
  if(::stat("/proc/self/exe",&exe)||!S_ISREG(exe.st_mode)||(exe.st_mode&0022)||
     (exe.st_uid!=0&&exe.st_uid!=geteuid()))return false;
  const auto n=readlink("/proc/self/exe",path,sizeof(path)-1);
  if(n<=0||n>=ssize_t(sizeof(path)-1))return false;
  path[n]='\0';char *slash=std::strrchr(path,'/');if(!slash)return false;*slash='\0';
  if(std::snprintf(out,sizeof(out),"%s/../lib/mypass/%s",path,name)>=int(sizeof(out))||!realpath(out,canonical))return false;
  if(lstat(canonical,&module)||!S_ISREG(module.st_mode)||module.st_uid!=exe.st_uid||(module.st_mode&0022))return false;
  // All resolved ancestors must be trusted by the executable owner; a
  // root-owned production module path is immutable to the calling user.
  char parent[PATH_MAX];std::strcpy(parent,canonical);
  for(char *last=std::strrchr(parent,'/');last&&last!=parent;last=std::strrchr(parent,'/')){
    *last='\0';struct stat directory{};
    if(stat(parent,&directory)||!S_ISDIR(directory.st_mode)||(directory.st_mode&0022)||
       (directory.st_uid!=0&&directory.st_uid!=exe.st_uid))return false;
  }
  std::strcpy(out,canonical);return true;
}
void *load(const char *library){
  char path[PATH_MAX];
  if(!modulePath(library,path)){std::fputs("MyPass installed module unavailable. Reinstall MyPass.\n",stderr);return nullptr;}
  // Deliberately retain the handle until process exit: Rust may own actor
  // threads or Qt static cleanup. No attempt to unload while they are live.
  void *handle=dlopen(path,RTLD_NOW|RTLD_LOCAL);
  if(!handle){std::fputs("MyPass installed module could not load. Check its installed dependencies.\n",stderr);return nullptr;}
  return handle;
}
void *symbol(void *handle,const char *entry){
  if(!handle)return nullptr;
  void *function=dlsym(handle,entry);
  if(!function)std::fputs("MyPass installed modules do not match. Reinstall MyPass.\n",stderr);
  return function;
}
}
int main(int argc,char **argv){
  const bool import=argc==3&&std::strcmp(argv[1],"import")==0&&std::strcmp(argv[2],"bitwarden")==0;
  const bool browserHost=argc==2&&std::strcmp(argv[1],mp::BrowserExtensionOrigin)==0;
  const bool command=argc>=2&&(std::strcmp(argv[1],"sync")==0||std::strcmp(argv[1],"registry")==0);
  const bool resume=argc==2&&std::strcmp(argv[1],"resume")==0;
  if(getuid()!=geteuid()||getgid()!=getegid()||(resume?geteuid()!=0:geteuid()==0)||
     (argc!=1&&!import&&!browserHost&&!command&&!resume))return 2;
  umask(0077);const rlimit limit{0,0};if(setrlimit(RLIMIT_CORE,&limit))return 2;
  if(resume)return mp::resumeMain();
  // Browser host stays inspectable for the installed-inode READY handshake;
  // the actual native host retires dumpability before any credential reply.
  if(!browserHost&&prctl(PR_SET_DUMPABLE,0))return 2;
  if(command){
    using Entry=int32_t(*)(int32_t,const char *const *);
    auto entry=reinterpret_cast<Entry>(symbol(load("libmypass_core.so"),"mypass_desktop_command"));
    return entry?entry(argc,argv):2;
  }
  // The core has the exact private SONAME, so the subsequent UI module
  // binds the already-loaded, verified inode instead of searching for it.
  if(!load("libmypass_core.so"))return 2;
  using Entry=int(*)(int,char **,int);
  auto entry=reinterpret_cast<Entry>(symbol(load("libmypass_ui.so"),"mypass_ui_entry"));
  return entry?entry(argc,argv,browserHost?1:import?2:0):2;
}
