// SPDX-License-Identifier: MIT
// Independent implementation of the documented native messaging + local
// approval protocol. Qt local socket, bounded framing, exact request receipt.
#include "native_host.hpp"
#include "native_endpoint.hpp"
#include "browser_request.hpp"
#include "generator_settings.hpp"
#include <QCoreApplication>
#include <QLocalSocket>
#include <QDeadlineTimer>
#include <QProcess>
#include <QProcessEnvironment>
#include <QUrl>
#include <QtEndian>
#include <cstdio>
#include <cerrno>
#include <poll.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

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
bool launchVault(const QByteArray &directory){
  const auto bus=directory+"/bus";
  struct stat st{},executable{};
  if(::lstat("/usr/bin/systemctl",&executable)||!S_ISREG(executable.st_mode)||
     executable.st_uid!=0||(executable.st_mode&0022)||
     ::lstat(bus.constData(),&st)||!S_ISSOCK(st.st_mode)||st.st_uid!=geteuid())return false;
  QProcessEnvironment env;
  env.insert("XDG_RUNTIME_DIR",QFile::decodeName(directory));
  env.insert("DBUS_SESSION_BUS_ADDRESS","unix:path="+QString::fromLatin1(QUrl::toPercentEncoding(QFile::decodeName(bus),"/")));
  env.insert("PATH","/usr/bin");
  QProcess process;
  process.setProcessEnvironment(env);process.setProgram("/usr/bin/systemctl");
  process.setArguments({"--user","start","--no-block","mypass-ui.service"});
  process.setWorkingDirectory("/");
  process.setStandardInputFile(QProcess::nullDevice());process.setStandardOutputFile(QProcess::nullDevice());
  process.setStandardErrorFile(QProcess::nullDevice());
  process.start();
  if(!process.waitForStarted(1000))return false;
  if(!process.waitForFinished(1500)){process.kill();process.waitForFinished(300);return false;}
  return process.exitStatus()==QProcess::NormalExit&&process.exitCode()==0;
}
bool writeLine(QLocalSocket &socket,const QByteArray &message,QDeadlineTimer deadline){
  if(socket.write(message)!=message.size())return false;
  while(socket.bytesToWrite()>0){
    const auto left=deadline.remainingTime();if(left<=0||!socket.waitForBytesWritten(int(left)))return false;
  }
  return true;
}
QByteArray readLine(QLocalSocket &socket,QDeadlineTimer deadline,bool watchBrowser=false){
  QByteArray result;
  while(!deadline.hasExpired()){
    if(socket.bytesAvailable()>0){
      result+=socket.readAll();
      if(result.size()>ReplyMax)return {};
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
  bool passkey=false;
  if(!activation){
    QJsonParseError err;request=QJsonDocument::fromJson(frame,&err).object();
    if(err.error!=QJsonParseError::NoError)return "false";
    if(request["v"]==4&&request["action"]=="generator-settings"){
      if(!browserParent())return "false";
      std::optional<GeneratorSettings> settings;
      if(request.size()==2)settings=generatorSettings();
      else if(request.size()==4&&request["field"].isString()&&!request["field"].toString().isEmpty()&&request.contains("value"))
        settings=generatorSettings(request["field"].toString(),request["value"]);
      if(!settings||!browserParent())return "false";
      return QJsonDocument(settings->json()).toJson(QJsonDocument::Compact);
    }
    passkey=request["v"].toInt()==2;
    if(passkey){if(!BrowserPasskeyRequest::parse(frame))return "false";}
    else if(request["v"].toInt()==3){if(!BrowserFillRequest::parse(frame))return "false";}
    else if(frame.size()>512||frame.count(',')!=2||!BrowserRequest::parse(frame))return "false";
  }
  const auto directory=native_endpoint::runtimeDirectory();if(directory.isEmpty())return "false";
  const auto path=directory+(passkey?"/mypass-passkey-v2.socket":"/mypass-fill-v1.socket");
  QLocalSocket socket;
  if(!native_endpoint::connectDesktop(socket,directory,path,QDeadlineTimer(5000),[&]{return launchVault(directory);}))return "false";
  ucred peer{};socklen_t n=sizeof(peer);
  if(getsockopt(socket.socketDescriptor(),SOL_SOCKET,SO_PEERCRED,&peer,&n)||n!=sizeof(peer)||peer.uid!=geteuid())return "false";
  socket.setReadBufferSize(ReplyMax+1);
  if(!writeLine(socket,frame+"\n",QDeadlineTimer(3000))||readLine(socket,QDeadlineTimer(3000),passkey)!="READY\n")return "false";
  // Server authenticates the exact installed host inode before this drops
  // dumpability; any credential response is received only afterwards.
  if(prctl(PR_SET_DUMPABLE,0L)||!writeLine(socket,"OK\n",QDeadlineTimer(3000)))return "false";
  if(activation){
    const auto result=readLine(socket,QDeadlineTimer(3000));
    return result=="true\n"&&(desktopActivation||browserParent())?QByteArray("true"):QByteArray("false");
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
  QByteArray response=route(request);
  if(response.size()>ReplyMax)return 1;
  qToLittleEndian<quint32>(quint32(response.size()),header);
  const bool ok=std::fwrite(header,1,4,stdout)==4&&
      std::fwrite(response.constData(),1,size_t(response.size()),stdout)==size_t(response.size())&&std::fflush(stdout)==0;
  if(!response.isEmpty()){volatile char *bytes=response.data();for(qsizetype i=0;i<response.size();++i)bytes[i]=0;}
  return ok?0:1;
}
} // namespace mp
