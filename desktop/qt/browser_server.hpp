#pragma once
#include "vault_shell.hpp"
#include "native_host.hpp"
#include "native_endpoint.hpp"
#include "browser_list.hpp"
#include <functional>
#include <QLocalServer>
#include <QLocalSocket>
#include <sys/socket.h>
#include <sys/stat.h>

namespace mp {
enum class ConnectorHost { None, Browser, Desktop };
inline ConnectorHost installedConnectorHost(QLocalSocket &socket) {
    ucred cred{};
    socklen_t size=sizeof cred;
    if (getsockopt(socket.socketDescriptor(),SOL_SOCKET,SO_PEERCRED,&cred,&size) ||
        size!=sizeof cred || cred.uid!=getuid()) return ConnectorHost::None;
    const auto path=QString("/proc/%1/exe").arg(cred.pid).toLocal8Bit();
    struct stat actual{}, installed{};
    QFile command(QString("/proc/%1/cmdline").arg(cred.pid));
    if(!command.open(QIODevice::ReadOnly))return ConnectorHost::None;
    const auto arguments=command.read(4096);
    const auto pieces=arguments.split('\0');
    if(arguments.size()>=4096||pieces.size()!=3||pieces[0].isEmpty()||
       !pieces[2].isEmpty())return ConnectorHost::None;
    const auto kind=pieces[1]==BrowserExtensionOrigin?ConnectorHost::Browser:
        pieces[1]=="--activate"?ConnectorHost::Desktop:ConnectorHost::None;
    if(kind==ConnectorHost::None)return kind;
    return (!stat(path.constData(), &actual) && !lstat("/usr/bin/mypass",&installed) &&
           installed.st_uid==0 && S_ISREG(installed.st_mode) && !(installed.st_mode & 022) &&
           installed.st_dev==actual.st_dev && installed.st_ino==actual.st_ino)?kind:ConnectorHost::None;
  }

using ConnectorShell=std::function<VaultShell*()>;
inline bool presentConnectorShell(VaultShell &shell){
  if(shell.isMinimized())shell.showNormal();else if(!shell.isVisible())shell.show();
  shell.raise();shell.activateWindow();
  return shell.isVisible();
}

// One local, explicitly approved fill at a time. Never expose a list or search API.
class BrowserServer final : public QObject {
  ConnectorShell shell;
  QLocalServer server;
  QLockFile owner;
  QPointer<QLocalSocket> peer,incoming;
  ConnectorHost incomingKind=ConnectorHost::None;
  bool activating=false;
  std::optional<BrowserListRequest> metadata;
  bool metadataConfirmed=false;
  QPointer<Window> metadataOwner;
  QTimer metadataPoll;
  QTimer admission;
  QDeadlineTimer incomingDeadline;
  QPointer<Window> offered;
  QPointer<VaultShell> presentation;
  QTimer poll, limit;
  BrowserRequest request;
  std::optional<BrowserFillRequest> nativeRequest;
  bool confirmed = false;
  void closeRequest(const LoginData *login=nullptr,const QByteArray *native=nullptr) {
    if (!peer) return;
    poll.stop();
    limit.stop();
    auto socket=peer;
    peer.clear();
    if (offered){offered->finishBrowser(nullptr);offered->finishNativeFill(nullptr);}
    offered.clear();
    auto shown=presentation;presentation.clear();if(shown)shown->endConnectorNavigation(this);
    if (confirmed && socket->state()==QLocalSocket::ConnectedState) {
      QJsonObject data{{"v",nativeRequest?3:1},{"request",nativeRequest?nativeRequest->id:request.id}};
      if(nativeRequest){
        const auto value=native?QJsonDocument::fromJson(*native).object():QJsonObject{};
        if(native&&!limitExpired()&&value.size()==2&&value["username"].isString()&&value["password"].isString()){
          data.insert("origin",nativeRequest->origin);data.insert("username",value["username"]);data.insert("password",value["password"]);
        }else data.insert("denied",true);
      }else if (login && !limitExpired() && websiteMatches(login->origin,request.origin)) {
        data.insert("origin",request.origin);
        data.insert("username",login->username);
        data.insert("password",login->password);
      } else data.insert("denied",true);
      Buffer frame;
      frame.bytes=QJsonDocument(data).toJson(QJsonDocument::Compact);
      frame.bytes.append('\n');
      if (frame.bytes.size()<=16384) socket->write(frame.bytes);
    }
    request={};nativeRequest.reset();
    confirmed=false;
    socket->disconnectFromServer();
  }
  QDeadlineTimer deadline;
  bool limitExpired() const { return deadline.hasExpired(); }
  void readLine() {
    if (!peer || limitExpired() || confirmed || peer->bytesAvailable()>16384) return closeRequest();
    if (!peer->canReadLine()) return;
    const auto line=peer->readLine();
    if (peer->bytesAvailable()) return closeRequest();
    if (line!="OK\n") return closeRequest();
    confirmed=true;
    deadline=QDeadlineTimer(65000);
    limit.start(65000);
    const auto original=peer;
    auto *window=shell();
    if(!original||peer!=original)return;
    if(limitExpired())return closeRequest();
    if(!window){if(peer==original)closeRequest();return;}
    presentation=window;window->beginConnectorNavigation(this);
    if(!presentConnectorShell(*window)){if(peer==original)closeRequest();return;}
    if(!original||peer!=original)return;
    poll.start(150);
  }
  void clearIncoming(){
    admission.stop();metadataPoll.stop();auto socket=incoming;incoming.clear();
    metadata.reset();metadataConfirmed=false;metadataOwner.clear();incomingKind=ConnectorHost::None;activating=false;
    if(socket)socket->abort();
  }
  void finishMetadata(QString state,const QByteArray *page=nullptr){
    if(!incoming||!metadata)return clearIncoming();
    auto socket=incoming;const auto response=browserListReply(*metadata,state,page);
    admission.stop();metadataPoll.stop();incoming.clear();metadata.reset();metadataConfirmed=false;metadataOwner.clear();
    incomingKind=ConnectorHost::None;activating=false;
    Buffer frame;frame.bytes=QJsonDocument(response).toJson(QJsonDocument::Compact);frame.bytes+='\n';
    if(frame.bytes.size()<=65536)socket->write(frame.bytes);
    socket->disconnectFromServer();
  }
  void pollMetadata(){
    if(!incoming||!metadata||!metadataConfirmed)return clearIncoming();
    if(incomingDeadline.hasExpired())return finishMetadata("busy");
    if(metadataOwner)return;
    auto *window=shell();
    if(!incoming||!metadata)return;
    if(!window)return finishMetadata("unavailable");
    const auto state=window->browserMetadataState();
    if(state=="busy")return;
    if(state!="ready")return finishMetadata(state);
    auto *actor=window->browserWindow();
    if(!actor)return finishMetadata("busy");
    const auto socket=incoming;const auto original=metadata->request;
    metadataOwner=actor;
    if(!actor->offerList(metadata->core(),[this,socket,original](const QByteArray *data){
      if(incoming==socket&&metadata&&metadata->request==original)finishMetadata(data?"ready":"unavailable",data);
    }))finishMetadata("busy");
  }
  void admit(){
    if(!incoming||incomingDeadline.hasExpired()||incoming->bytesAvailable()>16384)return clearIncoming();
    if(!incoming->canReadLine())return;
    const auto line=incoming->readLine();
    if(incoming->bytesAvailable())return clearIncoming();
    if(metadata){
      if(metadataConfirmed||line!="OK\n")return clearIncoming();
      metadataConfirmed=true;
      incomingDeadline=QDeadlineTimer(5000);admission.start(5000);
      metadataPoll.start(40);pollMetadata();return;
    }
    if(activating){
      if(line!="OK\n")return clearIncoming();
      const auto original=incoming;
      auto *window=shell();
      if(!original||incoming!=original)return;
      if(incomingDeadline.hasExpired())return clearIncoming();
      QPointer<VaultShell> presented(window);const bool shown=window&&presentConnectorShell(*window);
      if(!original||incoming!=original)return;
      if(incomingDeadline.hasExpired())return clearIncoming();
      if(shown&&presented)presented->explicitDesktopNavigation();
      if(!original||incoming!=original)return;
      if(incomingDeadline.hasExpired())return clearIncoming();
      admission.stop();incoming.clear();incomingKind=ConnectorHost::None;activating=false;
      original->write(shown?"true\n":"false\n");
      original->disconnectFromServer();return;
    }
    if(line=="\"open-desktop\"\n"){
      activating=true;incoming->write("READY\n");return;
    }
    if(incomingKind==ConnectorHost::Browser){
      if(auto list=BrowserListRequest::parse(line)){metadata=*list;incoming->write("READY\n");return;}
    }
    if(incomingKind!=ConnectorHost::Browser||peer)return clearIncoming();
    if(auto input=BrowserFillRequest::parse(line))nativeRequest=*input;
    else if(auto input=BrowserRequest::parse(line))request=*input;
    else return clearIncoming();
    auto socket=incoming;incoming.clear();admission.stop();incomingKind=ConnectorHost::None;
    peer=socket;
    connect(socket.data(),&QLocalSocket::disconnected,this,[this,socket]{if(peer==socket)closeRequest();});
    connect(socket.data(),&QLocalSocket::readyRead,this,[this,socket]{if(peer==socket)readLine();});
    deadline=QDeadlineTimer(3000);limit.start(3000);socket->write("READY\n");
  }
  void accept() {
    while (server.hasPendingConnections()) {
      auto *socket=server.nextPendingConnection();
      connect(socket,&QLocalSocket::disconnected,socket,&QObject::deleteLater);
      const auto kind=installedConnectorHost(*socket);
      if (incoming || kind==ConnectorHost::None) {
        socket->abort();socket->deleteLater();continue;
      }
      incoming=socket;incomingKind=kind;activating=false;
      socket->setReadBufferSize(16385);
      connect(socket,&QLocalSocket::disconnected,this,[this,socket]{if(incoming==socket)clearIncoming();});
      connect(socket,&QLocalSocket::readyRead,this,[this,socket]{if(incoming==socket)admit();});
      incomingDeadline=QDeadlineTimer(3000);admission.start(3000);if(socket->bytesAvailable())admit();
    }
  }
public:
  explicit BrowserServer(ConnectorShell window) : shell(std::move(window)),
      owner(qEnvironmentVariable("XDG_RUNTIME_DIR")+"/mypass-fill-v1.lock") {
    auto path=qgetenv("XDG_RUNTIME_DIR");
    struct stat st{};
    if (!path.startsWith('/') || lstat(path.constData(),&st) || !S_ISDIR(st.st_mode) ||
        st.st_uid!=getuid() || (st.st_mode&077) || !owner.tryLock(0)) return;
    const auto socketPath=path+"/mypass-fill-v1.socket";
    if(!native_endpoint::prepareListener(path,socketPath))return;
    const auto name=QFile::decodeName(socketPath);
    server.setSocketOptions(QLocalServer::UserAccessOption);
    limit.setSingleShot(true);admission.setSingleShot(true);
    connect(&admission,&QTimer::timeout,this,[this]{if(metadata&&metadataConfirmed)finishMetadata("busy");else clearIncoming();});
    connect(&metadataPoll,&QTimer::timeout,this,[this]{pollMetadata();});
    connect(&limit,&QTimer::timeout,this,[this]{closeRequest();});
    connect(&poll,&QTimer::timeout,this,[this]{
      if (limitExpired()) return closeRequest();
      const auto original=peer;auto *window=shell();
      if(!original||peer!=original)return;
      if (auto w=window?window->browserWindow():nullptr) {
        poll.stop();
        offered=w;
        if(nativeRequest){
          if(!w->offerNativeFill(*nativeRequest,[this](const QByteArray *result){closeRequest(nullptr,result);}))closeRequest();
        }else if (!w->offerBrowser(request.origin,[this](const LoginData *login){ closeRequest(login); }))closeRequest();
      }
    });
    connect(&server,&QLocalServer::newConnection,this,[this]{accept();});
    server.listen(name);
  }
  bool listening()const{return server.isListening();}
  bool pendingRequest()const{return incoming||peer||server.hasPendingConnections();}
  ~BrowserServer() override { clearIncoming();closeRequest();server.close(); }
};
}
