#pragma once
#include "vault_shell.hpp"
#include <QLocalServer>
#include <QLocalSocket>
#include <sys/socket.h>
#include <sys/stat.h>

namespace mp {
// One local, explicitly approved fill at a time. Never expose a list or search API.
class BrowserServer final : public QObject {
  VaultShell &shell;
  QLocalServer server;
  QLockFile owner;
  QPointer<QLocalSocket> peer;
  QPointer<Window> offered;
  QTimer poll, limit;
  BrowserRequest request;
  bool confirmed = false;
  static bool installedHost(QLocalSocket &socket) {
    ucred cred{};
    socklen_t size=sizeof cred;
    if (getsockopt(socket.socketDescriptor(),SOL_SOCKET,SO_PEERCRED,&cred,&size) ||
        size!=sizeof cred || cred.uid!=getuid()) return false;
    const auto path=QString("/proc/%1/exe").arg(cred.pid).toLocal8Bit();
    struct stat actual{}, installed{};
    return !stat(path.constData(), &actual) && !stat("/usr/lib/mypass/open-desktop",&installed) &&
           installed.st_uid==0 && S_ISREG(installed.st_mode) && !(installed.st_mode & 022) &&
           installed.st_dev==actual.st_dev && installed.st_ino==actual.st_ino;
  }
  void closeRequest(const LoginData *login=nullptr) {
    if (!peer) return;
    poll.stop();
    limit.stop();
    auto socket=peer;
    peer.clear();
    if (offered) offered->finishBrowser(nullptr);
    offered.clear();
    if (confirmed && socket->state()==QLocalSocket::ConnectedState) {
      QJsonObject data{{"v",1},{"request",request.id}};
      if (login && !limitExpired() && websiteMatches(login->origin,request.origin)) {
        data.insert("origin",request.origin);
        data.insert("username",login->username);
        data.insert("password",login->password);
      } else data.insert("denied",true);
      Buffer frame;
      frame.bytes=QJsonDocument(data).toJson(QJsonDocument::Compact);
      frame.bytes.append('\n');
      if (frame.bytes.size()<=16384) socket->write(frame.bytes);
    }
    request={};
    confirmed=false;
    socket->disconnectFromServer();
  }
  QDeadlineTimer deadline;
  bool limitExpired() const { return deadline.hasExpired(); }
  void readLine() {
    if (!peer || limitExpired() || confirmed || peer->bytesAvailable()>1024) return closeRequest();
    if (!peer->canReadLine()) return;
    const auto line=peer->readLine();
    if (peer->bytesAvailable()) return closeRequest();
    if (request.id.isEmpty()) {
      auto input=BrowserRequest::parse(line);
      if (!input) return closeRequest();
      request=*input;
      peer->write("READY\n");
      return;
    }
    if (line!="OK\n") return closeRequest();
    confirmed=true;
    deadline=QDeadlineTimer(65000);
    limit.start(65000);
    if (shell.isMinimized()) shell.showNormal();
    shell.raise();
    shell.activateWindow();
    poll.start(150);
  }
  void accept() {
    while (server.hasPendingConnections()) {
      auto socket=server.nextPendingConnection();
      connect(socket,&QLocalSocket::disconnected,socket,&QObject::deleteLater);
      if (peer || !installedHost(*socket)) {
        socket->abort();
        socket->deleteLater();
        continue;
      }
      peer=socket;
      socket->setReadBufferSize(1025);
      connect(socket,&QLocalSocket::disconnected,this,[this,socket]{
        if (peer==socket) closeRequest();
      });
      connect(socket,&QLocalSocket::readyRead,this,[this,socket]{
        if (peer==socket) readLine();
      });
      deadline=QDeadlineTimer(3000);
      limit.start(3000);
      if (socket->bytesAvailable()) readLine();
    }
  }
public:
  explicit BrowserServer(VaultShell &window) : shell(window),
      owner(qEnvironmentVariable("XDG_RUNTIME_DIR")+"/mypass-fill-v1.lock") {
    auto path=qgetenv("XDG_RUNTIME_DIR");
    struct stat st{};
    if (!path.startsWith('/') || lstat(path.constData(),&st) || !S_ISDIR(st.st_mode) ||
        st.st_uid!=getuid() || (st.st_mode&077) || !owner.tryLock(0)) return;
    const auto name=QFile::decodeName(path)+"/mypass-fill-v1.socket";
    QLocalServer::removeServer(name);
    server.setSocketOptions(QLocalServer::UserAccessOption);
    limit.setSingleShot(true);
    connect(&limit,&QTimer::timeout,this,[this]{closeRequest();});
    connect(&poll,&QTimer::timeout,this,[this]{
      if (limitExpired()) return closeRequest();
      if (auto w=shell.browserWindow()) {
        poll.stop();
        offered=w;
        if (!w->offerBrowser(request.origin,[this](const LoginData *login){ closeRequest(login); }))
          closeRequest();
      }
    });
    connect(&server,&QLocalServer::newConnection,this,[this]{accept();});
    server.listen(name);
  }
  ~BrowserServer() override { closeRequest(); server.close(); }
};
}
