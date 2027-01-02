// Root-only systemd pre/post gate. Never invokes system sleep itself.
#include "sleep_state.hpp"
#include <cstdlib>
namespace mp {
namespace {
using namespace sleepgate;
bool invocation(Id& id){
 const char* value=getenv("INVOCATION_ID");
 return geteuid()==0&&getuid()==0&&getppid()==1&&value&&parseHex(value,id);
}
// Stale registrations persist across process death until exact observed
// absence. For active GUI/connector, request normal graceful retirement only.
// Never force-kill a pending editor, actor, native request or sync write.
bool sweepOwners(const Id&fence,bool requestExit){
 RootLock lock;if(!lock.openExact())return false;Ledger ledger;
 if(!indexed(lock.fd(),ledger)||ledger.phase!=Phase::Blocked||ledger.fence!=fence)return false;
 bool changed=false;auto owners=ledger.owners;
 for(const auto&owner:owners){Fd pid;const auto state=inspectOwner(owner,pid);
  if(state==OwnerState::Unknown)return false;
  if(state==OwnerState::Dead){if(!ledger.retireOwner(owner))return false;changed=true;continue;}
  if(requestExit&&(owner.mode==Mode::Gui||owner.mode==Mode::Connector)){
   if(syscall(SYS_pidfd_send_signal,pid.n,SIGUSR1,nullptr,0)&&errno!=ESRCH)return false;
  }
 }
 if(changed&&!saveIndexed(lock.fd(),ledger))return false;
 return true;
}
bool prepare(const Id&fence){
 {
  RootLock lock;if(!lock.openExact())return false;Ledger ledger;if(!indexed(lock.fd(),ledger))return false;
  if(!(ledger.admits()?ledger.begin(fence):ledger.retryFailed(fence))||!saveIndexed(lock.fd(),ledger))return false;
  // A/S/R/V/P now fail under this same stable fence. Revoke all exact
  // indexed names, never enumerate or read a key payload.
  auto keys=ledger.keys;
  for(const auto&key:keys){if(!retireKey(key))return false;ledger.retireKey(key);if(!saveIndexed(lock.fd(),ledger))return false;}
 }
 if(!sweepOwners(fence,true))return false;
 for(int i=0;i<150;++i){
  if(!sweepOwners(fence,false))return false;
  {
   RootLock lock;if(!lock.openExact())return false;Ledger ledger;
   if(!indexed(lock.fd(),ledger)||ledger.fence!=fence||ledger.phase!=Phase::Blocked)return false;
   if(ledger.keys.empty()&&ledger.owners.empty())return ledger.prepared(fence)&&saveIndexed(lock.fd(),ledger);
  }
  usleep(100000);
 }
 return false; // unresolved MyPass owner: systemd must cancel hibernation
}
bool finish(const Id&fence){
 RootLock lock;if(!lock.openExact())return false;Ledger ledger;
 if(!indexed(lock.fd(),ledger))return false;
 if(ledger.admits())return true; // prepare never established a fence
 if(ledger.fence!=fence)return false;
 const char* raw=getenv("SERVICE_RESULT");if(!raw)return false;
 const std::string result(raw);
 const bool known=result=="success"||result=="exit-code"||result=="signal"||result=="core-dump"||
  result=="timeout"||result=="resources"||result=="protocol"||result=="start-limit-hit"||result=="oom-kill";
 if(!known)return false;
 // If phase is still Blocked, ExecStartPre never returned success; only
 // observed failed service lifecycle can record Failed, not clear unresolved.
 if(!ledger.finish(fence,result!="success"))return false;
 return saveIndexed(lock.fd(),ledger);
}
}
int hibernateGate(const char* mode){
 Id fence{};if(!mode||!invocation(fence))return 2;
 if(!std::strcmp(mode,"prepare"))return prepare(fence)?0:1;
 if(!std::strcmp(mode,"finish"))return finish(fence)?0:1;
 return 2;
}
}
