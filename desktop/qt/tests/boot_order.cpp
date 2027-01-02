// Noninstalled genuine Window queued-auth/explicit-Lock fixture.
// Must run only as the exact root-owned synthetic /usr/bin/mypass in a
// mapped UID700 private namespace beside the real candidate root helper.
#include "../window.hpp"
#include "../sleep_registration.hpp"
#include <QtTest/QTest>
#include <QSemaphore>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <csignal>
namespace {
mp::sleepgate::Registration actorRegistration;
bool admitActor(){return actorRegistration.begin();}
[[noreturn]] void fail(const char*label){std::fprintf(stderr,"Boot order fixture failed: %s\n",label);_exit(1);}
void require(bool ok,const char*label){if(!ok)fail(label);}
void stage(char name,mp::Id id){
  std::array<unsigned char,17> message{};message[0]=name;memcpy(message.data()+1,id.data(),16);
  require(send(20,message.data(),message.size(),MSG_NOSIGNAL)==ssize_t(message.size()),"send exact synthetic stage");
  pollfd p{20,POLLIN,0};require(poll(&p,1,10000)==1,"root stage receipt");
  char ack=0;require(recv(20,&ack,1,MSG_TRUNC)==1&&ack=='+',"root stage accepted");
}
bool wait(const std::function<bool()>&condition,int ms=30000){
 QElapsedTimer t;t.start();while(t.elapsed()<ms){QCoreApplication::processEvents();if(condition())return true;QThread::msleep(5);}
 return false;
}
}
extern "C" int32_t mypass_desktop_command(int32_t,const char*const*);
int main(int argc,char**argv){
 if(getuid()!=700||geteuid()!=700||getgid()!=700||std::signal(SIGPIPE,SIG_IGN)==SIG_ERR)return 2;
 if(argc==2&&!std::strcmp(argv[1],"--vault-actor"))return mp::secure::secureActorMain(admitActor);
 if(argc==3&&!std::strcmp(argv[1],"sync")&&!std::strcmp(argv[2],"--discover")){
   if(!mp::secure::lockActorProcess())return 2;
   mp::sleepgate::Registration own;if(!own.begin())return 2;
   return mypass_desktop_command(argc,argv);
 }
 if(argc!=1||qEnvironmentVariable("HOME")!="/fixture/home"||qEnvironmentVariable("XDG_DATA_HOME")!="/fixture/data"||
    !qEnvironmentVariableIsSet("MYPASS_BOOT_ORDER_PRIVATE"))return 2;
 if(fcntl(20,F_SETFD,FD_CLOEXEC)||prctl(PR_SET_DUMPABLE,0L))return 2;
 QFile status("/proc/self/status");require(status.open(QIODevice::ReadOnly),"actual synthetic privilege witness");
 const auto text=status.readAll();
 require(text.contains("CapEff:\t0000000000000000")&&text.contains("CapBnd:\t0000000000000000")&&
         text.contains("NoNewPrivs:\t1"),"no synthetic GUI capabilities");

 mp::sleepgate::Registration own;require(own.begin(),"actual GUI owner registration");
 QApplication app(argc,argv);require(app.platformName()=="offscreen","exact private offscreen");
 smallthingz::DesktopUi theme(app,mp::desktopThemeOptions());
 mp::Window::fixtureUseInstalledCommand();
 mp::Window w(std::make_unique<mp::VaultDir>("personal"),true);
 w.resize(900,520);w.show();QApplication::setActiveWindow(&w);QCoreApplication::processEvents();
 auto *password=w.findChild<QLineEdit*>("password"),*confirmation=w.findChild<QLineEdit*>("confirmation");
 auto *enter=w.findChild<QPushButton*>("enter"),*lock=w.findChild<QPushButton*>("lock");
 require(password&&confirmation&&enter&&lock,"actual gate controls");
 require(wait([&]{return w.settled()&&w.fixtureDiscoveryIdle()&&password->isVisible()&&confirmation->isVisible();}),"fresh exact synthetic create gate");
 w.fixtureBootObserver([](mp::Id id){require(id!=mp::Id{},"real prechosen creation");stage('O',id);});
 QSemaphore entered,release;
 require(w.fixtureHoldBootWorker(&entered,&release)&&entered.tryAcquire(1,3000),"hold exact original worker queue");
 auto type=[&]{
  require(mp::fixtureSetMaster(password,"synthetic-boot-order-password")&&mp::fixtureSetMaster(confirmation,"synthetic-boot-order-password"),"private locked master input");
  enter->click();require(w.fixtureAdmissionGrant(),"actual one-use A at GUI admission");
  return w.fixtureAdmissionOrigin();
 };
 const auto first=type();stage('A',first);
 // Real Ctrl+L while the actual authentication worker has not begun.
 QTest::keyClick(&w,Qt::Key_L,Qt::ControlModifier);stage('D',first);
 require(!w.settled(),"original worker still held during explicit Lock");
 release.release();
 require(wait([&]{return w.canSwitch()&&password->isVisible()&&confirmation->isVisible();}),"exact queued retirement");
 stage('N',first);
 const auto second=type();require(second!=first,"fresh deliberate creation identity");
 require(wait([&]{return w.settled()&&lock->isVisible();},60000),"actual fresh authenticated create");
 stage('F',second);
 QTest::keyClick(&w,Qt::Key_L,Qt::ControlModifier);
 require(wait([&]{return w.canSwitch()&&password->isVisible();}),"fresh explicit final Lock");
 stage('L',second);
 std::fputs("PASS actual queued Window admission explicit Lock stale A absent fresh authenticated save final Lock\n",stderr);
 return 0;
}
