// SPDX-License-Identifier: MIT
// The GUI, registry, native host, sync and resume share one executable.
#include "native_host.hpp"
#include "resume.hpp"
#include "actor_wire.hpp"
#include "sleep_registration.hpp"
namespace mp {int hibernateGate(const char*);}
namespace {mp::sleepgate::Registration actorRegistration;bool admitActor(){return actorRegistration.begin();}}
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
  const bool hibernate=argc==3&&!std::strcmp(argv[1],"hibernate");
  const bool actor=argc==2&&std::strcmp(argv[1],"--vault-actor")==0;
  if(getuid()!=geteuid()||getgid()!=getegid()||((resume||hibernate)?geteuid()!=0:geteuid()==0)||
     (argc!=1&&!import&&!browserHost&&!command&&!resume&&!connector&&!activate&&!actor&&!hibernate))return 2;
  umask(0077);const rlimit limit{0,0};if(setrlimit(RLIMIT_CORE,&limit))return 2;
  if(std::signal(SIGPIPE,SIG_IGN)==SIG_ERR)return 2;
#ifdef MYPASS_TEST_ENDPOINT
  if(hibernate||resume||actor)return 2; // never a root helper or actor mode
#else
  if(hibernate)return mp::hibernateGate(argv[2]);
  if(actor)return mp::secure::secureActorMain(admitActor);
  if(resume){if(!mp::secure::lockActorProcess())return 2;return mp::resumeMain();}
#endif
  // Native messaging stays inspectable through READY, but its pages are
  // locked before it parses/receives credentials. GUI memory remains ordinary.
  if(browserHost&&!mp::secure::lockAllPages())return 2;
  if((import||(command&&std::strcmp(argv[1],"sync")==0))&&!mp::secure::lockActorProcess())return 2;
  // Browser host stays inspectable for the installed-inode READY handshake;
  // the actual native host retires dumpability before any credential reply.
  if(!browserHost&&!activate&&prctl(PR_SET_DUMPABLE,0))return 2;
  mp::sleepgate::Registration registration;
  const bool sensitive=!activate&&!browserHost&&(!command||!std::strcmp(argv[1],"sync"));
#ifdef MYPASS_TEST_ENDPOINT
  if(sensitive&&!browserHost&&!import&&!command&&!mp::sleepgate::prepareWake())return 2;
#else
  if(sensitive&&((!browserHost&&!import&&!command&&!mp::sleepgate::prepareWake())||!registration.begin()))return 2;
#endif
  if(command)return mypass_desktop_command(argc,argv);
  return mypass_ui_entry(argc,argv,browserHost?1:import?2:connector?3:activate?4:0);
}
