#include "../session_policy.hpp"
#include <cstdlib>
#include <string>
struct Cache {
  bool timeoutOk, revokeOk, persistent=true;
  unsigned seconds=999, revocations=0;
  bool timeout(unsigned value) {
    seconds=value;
    if (timeoutOk) persistent=value==0;
    return timeoutOk;
  }
  bool forget() {
    ++revocations;
    if (revokeOk) persistent=false;
    return revokeOk;
  }
};
static void require(bool value) { if(!value) std::abort(); }
int main() {
  std::string calls;
  auto local=[&](unsigned v){calls+=v ? 't' : 'i';return true;};
  auto unavailableHelper=[&](char op){calls+=op;return false;};
  require(!mp::changeLifetime(3600,local,unavailableHelper) && calls=="tT");
  calls.clear();
  require(!mp::changeLifetime(0,local,unavailableHelper) && calls=="I");
  calls.clear();
  auto helper=[&](char op){calls+=op;return true;};
  require(mp::changeLifetime(0,local,helper) && calls=="Ii");
  calls.clear();
  require(mp::changeLifetime(3600,local,helper) && calls=="tT");
  calls.clear();
  auto failingLocal=[&](unsigned){calls+='!';return false;};
  require(!mp::changeLifetime(3600,failingLocal,helper) && calls=="!");
  Cache timed{true,true};
  auto t=mp::changeStay(timed,false,3600);
  require(t.resume && !t.keep && !timed.persistent && timed.seconds==3600 && timed.revocations==0);
  Cache indefinite{true,true,false};
  t=mp::changeStay(indefinite,true,3600);
  require(t.resume && t.keep && indefinite.persistent && indefinite.seconds==0 && indefinite.revocations==0);
  Cache unavailable{false,true};
  t=mp::changeStay(unavailable,false,3600);
  require(!t.resume && !t.keep && t.retired && !unavailable.persistent && unavailable.revocations==1);
  Cache failedRevoke{false,false};
  t=mp::changeStay(failedRevoke,false,3600);
  require(!t.resume && !t.keep && !t.retired && failedRevoke.persistent && failedRevoke.revocations==1);
  Cache failedEnable{false,true,false};
  t=mp::changeStay(failedEnable,true,3600);
  require(!t.resume && !t.keep && t.retired && !failedEnable.persistent && failedEnable.revocations==1);
}
