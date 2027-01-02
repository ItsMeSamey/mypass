// SPDX-License-Identifier: MIT
#pragma once
#include <QDeadlineTimer>
#include <QFile>
#include <QLocalSocket>
#include <cerrno>
#include <sys/stat.h>
#include <unistd.h>

namespace mp::native_endpoint {
inline QByteArray runtimeDirectory() {
  auto directory=qgetenv("XDG_RUNTIME_DIR");
  if(!qEnvironmentVariableIsSet("XDG_RUNTIME_DIR"))directory="/run/user/"+QByteArray::number(geteuid());
  struct stat d{};
  if(!directory.startsWith('/')||::lstat(directory.constData(),&d)||!S_ISDIR(d.st_mode)||
     d.st_uid!=geteuid()||(d.st_mode&0077))return {};
  return directory;
}
inline bool prepareListener(const QByteArray &directory,const QByteArray &path) {
  struct stat d{},s{};
  if(!directory.startsWith('/')||::lstat(directory.constData(),&d)||!S_ISDIR(d.st_mode)||
     d.st_uid!=geteuid()||(d.st_mode&0077))return false;
  if(::lstat(path.constData(),&s))return errno==ENOENT;
  if(!S_ISSOCK(s.st_mode)||s.st_uid!=geteuid())return false;
  return ::unlink(path.constData())==0;
}
inline bool privateSocket(const QByteArray &directory,const QByteArray &path,bool &absent){
  struct stat d{},s{};absent=false;
  if(!directory.startsWith('/')||::lstat(directory.constData(),&d)||!S_ISDIR(d.st_mode)||
     d.st_uid!=geteuid()||(d.st_mode&0077))return false;
  if(::lstat(path.constData(),&s)){absent=errno==ENOENT;return absent;}
  return S_ISSOCK(s.st_mode)&&s.st_uid==geteuid();
}

template<class Launch>
bool connectDesktop(QLocalSocket &socket,const QByteArray &directory,const QByteArray &path,
                    QDeadlineTimer startup,Launch launchVault) {
  const auto name=QFile::decodeName(path);
  bool launched=false;
  int delayMs=10;
  while (!startup.hasExpired()) {
    bool absent=false;
    if (!privateSocket(directory,path,absent)) return false;
    if (!absent) {
      socket.connectToServer(name,QIODevice::ReadWrite);
      if (socket.state()==QLocalSocket::ConnectedState ||
          (socket.state()==QLocalSocket::ConnectingState &&
           socket.waitForConnected(int(startup.remainingTime())))) return true;
      // A crash can leave a refused endpoint. The owner may also be
      // replacing it between lstat and connect. No request has been sent.
      if (socket.error()!=QLocalSocket::ConnectionRefusedError &&
          socket.error()!=QLocalSocket::ServerNotFoundError) return false;
      socket.abort();
    }
    if (!launched) {
      // Only the desktop process holding its lock may replace a stale socket.
      if (startup.hasExpired() || !launchVault()) return false;
      launched=true;
      continue;
    }
    const auto pause=qMin<qint64>(delayMs,startup.remainingTime());
    if (pause<=0) break;
    usleep(useconds_t(pause*1000));
    delayMs=qMin(100,delayMs*2);
  }
  return false;
}
}
