#pragma once
namespace mp {
// Shortening local lifetime must not depend on helper availability. Granting
// an indefinite local lifetime still requires prior helper approval.
template<class Local, class Helper>
bool changeLifetime(unsigned seconds, Local local, Helper helper) {
  if (seconds) return local(seconds) && helper('T');
  return helper('I') && local(0);
}
struct StayTransition {
  bool resume, keep, retired;
};
// No other session can be affected by the caller's bound cache. Both
// timeouts must succeed before claiming a saved-session policy change.
template<class Cache>
StayTransition changeStay(Cache &cache, bool on, unsigned timedSeconds) {
  if (cache.timeout(on ? 0 : timedSeconds)) return {true,on,false};
  return {false,false,cache.forget()};
}
}
