// SPDX-License-Identifier: MIT
// The GUI, registry, native host, sync and resume share one executable.
#include "native_host.hpp"
#include "resume.hpp"
#include <csignal>
#include <cstring>
#include <cstdint>
#include <unistd.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#if !defined(MYPASS_PEER_APPROVED) && !defined(MYPASS_SYNC_FIXTURE)
#error "Packaging requires explicit release approval"
#endif
extern "C" int32_t mypass_desktop_command(int32_t, const char *const *);
extern "C" int mypass_ui_entry(int, char **, int);

int main(int argc,char **argv){
  const bool import=argc==3&&std::strcmp(argv[1],"import")==0&&std::strcmp(argv[2],"bitwarden")==0;
  const bool browserHost=argc==2&&std::strcmp(argv[1],mp::BrowserExtensionOrigin)==0;
  const bool command=argc>=2&&(std::strcmp(argv[1],"sync")==0||std::strcmp(argv[1],"registry")==0);
  const bool resume=argc==2&&std::strcmp(argv[1],"resume")==0;
  const bool connector=argc==2&&std::strcmp(argv[1],"--connector")==0;
  const bool activate=argc==2&&std::strcmp(argv[1],"--activate")==0;
  if(getuid()!=geteuid()||getgid()!=getegid()||(resume?geteuid()!=0:geteuid()==0)||
     (argc!=1&&!import&&!browserHost&&!command&&!resume&&!connector&&!activate))return 2;
  umask(0077);const rlimit limit{0,0};if(setrlimit(RLIMIT_CORE,&limit))return 2;
  if(resume)return mp::resumeMain();
  // Browser host stays inspectable for the installed-inode READY handshake;
  // the actual native host retires dumpability before any credential reply.
  if(!browserHost&&!activate&&prctl(PR_SET_DUMPABLE,0))return 2;
  // Rust is loaded as a library, so its normal SIGPIPE setup never runs.
  // A disconnected sync pipe must return EPIPE to the actor.
  if (std::signal(SIGPIPE, SIG_IGN) == SIG_ERR) return 2;
  if(command)return mypass_desktop_command(argc,argv);
  return mypass_ui_entry(argc,argv,browserHost?1:import?2:connector?3:activate?4:0);
}
