#include "../actor_wire.hpp"
#include <csignal>
int main(int argc,char**argv){
  if(argc!=2||std::strcmp(argv[1],"--vault-actor")||getuid()!=geteuid()||!geteuid())return 2;
  if(std::signal(SIGPIPE,SIG_IGN)==SIG_ERR)return 2;
  return mp::secure::secureActorMain();
}
