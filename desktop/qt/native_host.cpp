// SPDX-License-Identifier: MIT
// Independent implementation of the documented native messaging + local
// approval protocol. Qt local socket, bounded framing, exact request receipt.
#include "native_host.hpp"
#include "native_endpoint.hpp"
#include "browser_request.hpp"
#include "generator_settings.hpp"
#include "browser_list.hpp"
#include <QCoreApplication>
#include <QLocalSocket>
#include <QDeadlineTimer>
#include <QProcess>
#include <QProcessEnvironment>
#include <QUrl>
#include <QDir>
#include <QFileInfo>
#include <QRegularExpression>
#include <QtEndian>
#include <cstdio>
#include <cerrno>
#include <poll.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <pwd.h>
#include "sleep_registration.hpp"

namespace mp {
namespace {
constexpr qsizetype FrameMax=65536,ReplyMax=16384;
bool sameFile(const struct stat &a,const struct stat &b){return a.st_dev==b.st_dev&&a.st_ino==b.st_ino;}
bool browserParent(){
  const auto pid=getppid();if(pid<=1)return false;
  const auto process=QByteArray("/proc/")+QByteArray::number(pid);
  struct stat directory{},exe{};
  if(::stat(process.constData(),&directory)||directory.st_uid!=geteuid()||
     ::stat((process+"/exe").constData(),&exe)||!S_ISREG(exe.st_mode)||exe.st_uid!=0||(exe.st_mode&0022))return false;
  static const char *const paths[]{"/usr/lib/chromium/chromium","/opt/google/chrome/chrome",
    "/opt/brave.com/brave/brave","/opt/brave-bin/brave"};
  for(auto path:paths){struct stat known{};if(!::lstat(path,&known)&&sameFile(known,exe))return getppid()==pid;}
  return false;
}
// The native messaging process owns only an exact on-demand child launch.
// No user manager/bus is needed, and incoming browser plugin/code-loading
// environment is never inherited by the GUI connector.
bool trustedDirectory(const QString &path){
  if(!path.startsWith('/')||QDir::cleanPath(path)!=path||QFileInfo(path).canonicalFilePath()!=path)return false;
  struct stat st{};const auto name=QFile::encodeName(path);
  return !::lstat(name.constData(),&st)&&S_ISDIR(st.st_mode)&&st.st_uid==geteuid()&&!(st.st_mode&0022);
}
bool trustedSocket(const QByteArray &path,bool allowRoot=false){
  struct stat st{};return !::lstat(path.constData(),&st)&&S_ISSOCK(st.st_mode)&&
    (st.st_uid==geteuid()||(allowRoot&&st.st_uid==0));
}
bool launchVault(const QByteArray &directory){
  struct stat installed{},self{};
  if(::lstat("/usr/bin/mypass",&installed)||::stat("/proc/self/exe",&self)||
     !S_ISREG(installed.st_mode)||installed.st_uid!=0||(installed.st_mode&0022)||!sameFile(installed,self)||
     !trustedDirectory(QFile::decodeName(directory)))return false;
  passwd account{},*found=nullptr;char buffer[16384]{};
  if(::getpwuid_r(geteuid(),&account,buffer,sizeof(buffer),&found)||!found||!found->pw_dir)return false;
  const auto home=QFile::decodeName(found->pw_dir);
  if(!trustedDirectory(home))return false;
  QProcessEnvironment env;
  env.insert("PATH","/usr/bin");env.insert("HOME",home);
  env.insert("XDG_RUNTIME_DIR",QFile::decodeName(directory));
  for(auto key:{"XDG_CONFIG_HOME","XDG_DATA_HOME","XDG_CACHE_HOME","XDG_STATE_HOME"}){
    if(!qEnvironmentVariableIsSet(key))continue;
    const auto path=qEnvironmentVariable(key);
    if(path.isEmpty())continue;
    // Existing explicit path may be outside HOME but must remain the exact
    // canonical user-owned directory. A not-yet-created path is accepted
    // only beneath the verified home with a verified existing parent.
    bool safe=trustedDirectory(path);
    if(!safe&&QDir::cleanPath(path)==path&&path.startsWith(home+'/')){
      auto candidate=path;
      struct stat info{};
      // QFileInfo::exists follows symlinks; a dangling symlink is NOT a
      // missing directory. Require actual ENOENT for every missing step,
      // and the first existing ancestor must be the canonical owned dir.
      for(;;){
        const auto encoded=QFile::encodeName(candidate);
        if(!::lstat(encoded.constData(),&info)){safe=trustedDirectory(candidate);break;}
        if(errno!=ENOENT||candidate==home)break;
        candidate=QFileInfo(candidate).absolutePath();
        if(candidate!=home&&!candidate.startsWith(home+'/'))break;
      }
    }
    if(!safe)return false;
    env.insert(QString::fromLatin1(key),path);
  }
  const auto bus=directory+"/bus";
  if(trustedSocket(bus))env.insert("DBUS_SESSION_BUS_ADDRESS",
    "unix:path="+QString::fromLatin1(QUrl::toPercentEncoding(QFile::decodeName(bus),"/")));
  static const QRegularExpression word("^[A-Za-z0-9_.@:-]{1,64}$");
  for(auto key:{"LANG","LC_ALL","LC_CTYPE","XDG_CURRENT_DESKTOP","XDG_SESSION_DESKTOP","XDG_SESSION_TYPE",
                "QT_QPA_PLATFORMTHEME","QT_STYLE_OVERRIDE","MYWM_QT_THEME_DEFAULT"}){
    const auto value=qEnvironmentVariable(key);
    if(word.match(value).hasMatch())env.insert(QString::fromLatin1(key),value);
  }
  const auto wayland=qgetenv("WAYLAND_DISPLAY");
  const auto display=qEnvironmentVariable("DISPLAY");
  static const QRegularExpression localX("^:([0-9]{1,5})(?:\\.[0-9]{1,3})?$");
  const auto x=localX.match(display);
  const bool wl=!wayland.isEmpty()&&word.match(QString::fromLatin1(wayland)).hasMatch()&&
    trustedSocket(directory+'/'+wayland);
  const bool x11=x.hasMatch()&&trustedSocket(("/tmp/.X11-unix/X"+x.captured(1)).toLatin1(),true);
  if(wl){env.insert("WAYLAND_DISPLAY",QString::fromLatin1(wayland));env.insert("QT_QPA_PLATFORM","wayland");}
  if(x11){
    env.insert("DISPLAY",display);if(!wl)env.insert("QT_QPA_PLATFORM","xcb");
    const auto auth=qEnvironmentVariable("XAUTHORITY");
    if(!auth.isEmpty()){
      struct stat st{};const auto name=QFile::encodeName(auth);
      if(!auth.startsWith('/')||QFileInfo(auth).canonicalFilePath()!=auth||::lstat(name.constData(),&st)||
        !S_ISREG(st.st_mode)||st.st_uid!=geteuid()||(st.st_mode&0077)||st.st_nlink!=1)return false;
      env.insert("XAUTHORITY",auth);
    }
  }
  if(!wl&&!x11){
    if(qEnvironmentVariable("QT_QPA_PLATFORM")!="offscreen")return false;
    env.insert("QT_QPA_PLATFORM","offscreen");
  }
  // Match the old transient service's no-new-privileges fence. The child
  // inherits it even though it is detached from the native host lifetime.
  if(prctl(PR_SET_NO_NEW_PRIVS,1L,0L,0L,0L))return false;
  QProcess process;process.setProcessEnvironment(env);process.setProgram("/usr/bin/mypass");
  process.setArguments({"--connector"});process.setWorkingDirectory("/");
  process.setStandardInputFile(QProcess::nullDevice());process.setStandardOutputFile(QProcess::nullDevice());
  process.setStandardErrorFile(QProcess::nullDevice());
  qint64 pid=0;return process.startDetached(&pid)&&pid>1;
}
bool writeLine(QLocalSocket &socket,const QByteArray &message,QDeadlineTimer deadline){
  if(socket.write(message)!=message.size())return false;
  while(socket.bytesToWrite()>0){
    const auto left=deadline.remainingTime();if(left<=0||!socket.waitForBytesWritten(int(left)))return false;
  }
  return true;
}
QByteArray readLine(QLocalSocket &socket,QDeadlineTimer deadline,bool watchBrowser=false,qsizetype limit=ReplyMax){
  QByteArray result;
  while(!deadline.hasExpired()){
    if(socket.bytesAvailable()>0){
      result+=socket.readAll();
      if(result.size()>limit)return {};
      const auto newline=result.indexOf('\n');
      if(newline>=0)return newline==result.size()-1?result:QByteArray{};
    }
    const auto left=deadline.remainingTime();if(left<=0)return {};
    if(watchBrowser){
      // An aborted WebAuthn request closes the dedicated native port.
      // Drop the local socket immediately so the desktop cancels approval.
      pollfd fds[]={{STDIN_FILENO,POLLIN,0},{int(socket.socketDescriptor()),POLLIN,0}};
      const int rc=::poll(fds,2,int(left));
      if(rc<0&&errno==EINTR)continue;
      if(rc<=0||fds[0].revents||!(fds[1].revents&POLLIN))return {};
    }
    if(!socket.waitForReadyRead(int(qMax<qint64>(0,deadline.remainingTime())))&&socket.bytesAvailable()==0)return {};
  }
  return {};
}
QJsonObject accepted(const QJsonObject &request,const QByteArray &line){
  if(line.size()>ReplyMax||!line.endsWith('\n')||line.count('\n')!=1)return {};
  QJsonParseError err;const auto reply=QJsonDocument::fromJson(line,&err).object();
  if(err.error!=QJsonParseError::NoError||reply.size()!=5)return {};
  for(auto key:{"v","request","origin"})if(reply[key]!=request[key])return {};
  if(request["v"].toInt()==2){
    if(reply["rpId"]!=request["rpId"])return {};
    const auto context=BrowserPasskeyRequest::parse(QJsonDocument(request).toJson(QJsonDocument::Compact));
    if(!context)return {};
    if(reply["status"]=="unavailable"||reply["status"]=="denied")return reply;
    const auto result=reply[context->create?"registration":"assertion"];
    if(result.isObject()&&validPasskeyResult(*context,result.toObject()))return reply;
    return {};
  }
  for(auto key:{"username","password"}){
    const auto value=reply[key].toString();
    if(value.isEmpty()||value.contains(QChar::Null)||value.contains('\r')||value.contains('\n'))return {};
  }
  return reply;
}
QByteArray route(const QByteArray &frame,bool desktopActivation=false){
  const bool activation=frame=="\"open-desktop\"";
  if(desktopActivation?!activation:!browserParent())return "false";
  QJsonObject request;
  bool passkey=false;std::optional<BrowserListRequest> metadata;
  if(!activation){
    QJsonParseError err;request=QJsonDocument::fromJson(frame,&err).object();
    if(err.error!=QJsonParseError::NoError)return "false";
    if(request["v"]==4&&request["action"]=="generator-settings"){
      if(!browserParent())return "false";
      std::optional<GeneratorSettings> settings;
      if(request.size()==2)settings=generatorSettings();
      else if(request.size()==4&&request["field"].isString()&&request.contains("value")){
        const auto field=request["field"].toString();const auto value=request["value"];
        if(!((field=="length"&&value.isDouble()&&value.toInt(-1)>=12&&value.toInt(-1)<=64)||
             ((field=="avoid"||field=="class0"||field=="class1"||field=="class2"||field=="class3")&&value.isBool())))return "false";
        settings=generatorSettings(field,value);
      }else return "false";
      if(!browserParent())return "false";
      if(!settings)return "{\"error\":\"settings-unavailable\"}";
      return QJsonDocument(settings->json()).toJson(QJsonDocument::Compact);
    }
    metadata=BrowserListRequest::parse(frame);
    passkey=request["v"].toInt()==2;
    if(metadata){}
    else if(passkey){if(!BrowserPasskeyRequest::parse(frame))return "false";}
    else if(request["v"].toInt()==3){if(!BrowserFillRequest::parse(frame))return "false";}
    else if(frame.size()>512||frame.count(',')!=2||!BrowserRequest::parse(frame))return "false";
  }
  const auto directory=native_endpoint::runtimeDirectory();if(directory.isEmpty())return "false";
  const auto path=directory+(passkey?"/mypass-passkey-v2.socket":"/mypass-fill-v1.socket");
  QLocalSocket socket;
  bool launchAttempted=false,launched=false;
  if(!native_endpoint::connectDesktop(socket,directory,path,QDeadlineTimer(5000),[&]{
    if(!desktopActivation&&!browserParent())return false;
    launchAttempted=true;launched=launchVault(directory);return launched;
  })){
    if(metadata&&launchAttempted&&browserParent())
      return launched?"{\"error\":\"connector-timeout\"}":"{\"error\":\"connector-start-failed\"}";
    return "false";
  }
  ucred peer{};socklen_t n=sizeof(peer);
  if(getsockopt(socket.socketDescriptor(),SOL_SOCKET,SO_PEERCRED,&peer,&n)||n!=sizeof(peer)||peer.uid!=geteuid())return "false";
  socket.setReadBufferSize(metadata?65537:ReplyMax+1);
  if(!writeLine(socket,frame+"\n",QDeadlineTimer(3000))||readLine(socket,QDeadlineTimer(3000),passkey)!="READY\n")return "false";
  // Server authenticates the exact installed host inode before this drops
  // dumpability; any credential response is received only afterwards.
  if(prctl(PR_SET_DUMPABLE,0L)||!writeLine(socket,"OK\n",QDeadlineTimer(3000)))return "false";
  if(activation){
    const auto result=readLine(socket,QDeadlineTimer(3000));
    return result=="true\n"&&(desktopActivation||browserParent())?QByteArray("true"):QByteArray("false");
  }
  if(metadata){
    auto line=readLine(socket,QDeadlineTimer(6000),false,65536);
    QJsonParseError err;const auto reply=QJsonDocument::fromJson(line,&err).object();
    if(line.endsWith('\n')&&err.error==QJsonParseError::NoError&&browserListNativeReply(reply,*metadata)&&browserParent()){
      line.chop(1);return line;
    }
    if(!line.isEmpty())explicit_bzero(line.data(),size_t(line.size()));
    return "false";
  }
  auto line=readLine(socket,QDeadlineTimer(75000),passkey);
  const bool valid=!accepted(request,line).isEmpty()&&browserParent();
  if(valid){line.chop(1);return line;}
  if(!line.isEmpty()){volatile char *bytes=line.data();for(qsizetype i=0;i<line.size();++i)bytes[i]=0;}
  return "false";
}
} // namespace
int desktopActivationMain(){return route("\"open-desktop\"",true)=="true"?0:1;}
int nativeHostMain(){
  unsigned char header[4]{};
  if(std::fread(header,1,4,stdin)!=4)return 1;
  const auto size=qFromLittleEndian<quint32>(header);
  if(!size||size>FrameMax)return 1;
  QByteArray request(qsizetype(size),Qt::Uninitialized);
  if(std::fread(request.data(),1,size,stdin)!=size)return 1;
  // Preserve the real untrusted-parent framing denial without requiring
  // privileged helper access. A trusted parent must register the exact
  // lifetime before any route or credential-bearing response. No late
  // reparenting can turn the unregistered route into an admitted one.
  sleepgate::Registration registration;
#ifdef MYPASS_TEST_ENDPOINT
  const bool admitted=browserParent(); // noninstalled isolated test target
#else
  const bool admitted=browserParent()&&registration.begin();
#endif
  QByteArray response=admitted?route(request):QByteArrayLiteral("false");

  if(response.size()>65536)return 1;
  qToLittleEndian<quint32>(quint32(response.size()),header);
  const bool ok=std::fwrite(header,1,4,stdout)==4&&
      std::fwrite(response.constData(),1,size_t(response.size()),stdout)==size_t(response.size())&&std::fflush(stdout)==0;
  if(!response.isEmpty()){volatile char *bytes=response.data();for(qsizetype i=0;i<response.size();++i)bytes[i]=0;}
  return ok?0:1;
}
} // namespace mp
