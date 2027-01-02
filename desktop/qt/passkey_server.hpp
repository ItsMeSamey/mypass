#pragma once
#include "browser_server.hpp"

namespace mp {
// One exact user-approved passkey request. Only the installed native
// browser host may connect; descriptors never leave the native Window.
class PasskeyServer final:public QObject {
  ConnectorShell shell;
  QLocalServer server;
  QLockFile owner;
  QPointer<QLocalSocket> peer;
  QPointer<Window> offered;
  QPointer<VaultShell> presentation;
  QTimer poll,limit;
  QDeadlineTimer deadline;
  std::optional<BrowserPasskeyRequest> request;
  bool confirmed=false;
  void closeRequest(const QByteArray *assertion=nullptr,bool unavailable=false){
    if(!peer)return;
    poll.stop();limit.stop();auto socket=peer;peer.clear();
    if(offered)offered->finishPasskey(nullptr);
    offered.clear();
    auto shown=presentation;presentation.clear();if(shown)shown->endConnectorNavigation(this);
    if(confirmed&&request&&socket->state()==QLocalSocket::ConnectedState){
      QJsonObject data{{"v",2},{"request",request->id},{"origin",request->origin},{"rpId",request->rpId}};
      const auto obj=assertion?QJsonDocument::fromJson(*assertion).object():QJsonObject{};
      if(assertion&&!deadline.hasExpired()&&validPasskeyResult(*request,obj))data.insert(request->create?"registration":"assertion",obj);
      else data.insert("status",unavailable?"unavailable":"denied");
      QByteArray frame=QJsonDocument(data).toJson(QJsonDocument::Compact);frame.append('\n');
      if(frame.size()<=16384)socket->write(frame);
    }
    request.reset();confirmed=false;socket->disconnectFromServer();
  }
  void readLine(){
    if(!peer||deadline.hasExpired()||confirmed||peer->bytesAvailable()>65536)return closeRequest();
    if(!peer->canReadLine())return;
    const auto line=peer->readLine();
    if(peer->bytesAvailable())return closeRequest();
    if(!request){
      request=BrowserPasskeyRequest::parse(line);
      if(!request)return closeRequest();
      peer->write("READY\n");return;
    }
    if(line!="OK\n")return closeRequest();
    confirmed=true;deadline=QDeadlineTimer(65000);limit.start(65000);
    const auto original=peer;auto *window=shell();
    if(!original||peer!=original)return;
    if(deadline.hasExpired())return closeRequest();
    if(!window){if(peer==original)closeRequest();return;}
    presentation=window;window->beginConnectorNavigation(this);
    if(!presentConnectorShell(*window)){if(peer==original)closeRequest();return;}
    if(!original||peer!=original)return;
    poll.start(150);
  }
  void accept(){
    while(server.hasPendingConnections()){
      auto socket=server.nextPendingConnection();
      connect(socket,&QLocalSocket::disconnected,socket,&QObject::deleteLater);
      if(peer||installedConnectorHost(*socket)!=ConnectorHost::Browser){socket->abort();socket->deleteLater();continue;}
      peer=socket;socket->setReadBufferSize(65537);
      connect(socket,&QLocalSocket::disconnected,this,[this,socket]{if(peer==socket)closeRequest();});
      connect(socket,&QLocalSocket::readyRead,this,[this,socket]{if(peer==socket)readLine();});
      deadline=QDeadlineTimer(3000);limit.start(3000);if(socket->bytesAvailable())readLine();
    }
  }
public:
  explicit PasskeyServer(ConnectorShell window):shell(std::move(window)),owner(qEnvironmentVariable("XDG_RUNTIME_DIR")+"/mypass-passkey-v2.lock"){
    auto path=qgetenv("XDG_RUNTIME_DIR");struct stat st{};
    if(!path.startsWith('/')||lstat(path.constData(),&st)||!S_ISDIR(st.st_mode)||
       st.st_uid!=getuid()||(st.st_mode&077)||!owner.tryLock(0))return;
    const auto socketPath=path+"/mypass-passkey-v2.socket";
    if(!native_endpoint::prepareListener(path,socketPath))return;
    auto name=QFile::decodeName(socketPath);server.setSocketOptions(QLocalServer::UserAccessOption);
    limit.setSingleShot(true);
    connect(&limit,&QTimer::timeout,this,[this]{closeRequest();});
    connect(&poll,&QTimer::timeout,this,[this]{
      if(deadline.hasExpired()||!request)return closeRequest();
      const auto original=peer;auto *window=shell();
      if(!original||peer!=original)return;
      if(auto w=window?window->passkeyWindow():nullptr){
        poll.stop();offered=w;
        if(!w->offerPasskey(*request,[this](const QByteArray *result,bool unavailable){closeRequest(result,unavailable);}))closeRequest(nullptr,true);
      }
    });
    connect(&server,&QLocalServer::newConnection,this,[this]{accept();});server.listen(name);
  }
  bool listening()const{return server.isListening();}
  bool pendingRequest()const{return peer||server.hasPendingConnections();}
  ~PasskeyServer()override{closeRequest();server.close();}
};
} // namespace mp
