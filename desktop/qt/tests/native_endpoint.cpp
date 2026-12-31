// SPDX-License-Identifier: MIT
#include "../native_endpoint.hpp"
#include <QCoreApplication>
#include <QElapsedTimer>
#include <QLocalServer>
#include <QTemporaryDir>
#include <QProcess>
#include <QDir>
#include <sys/wait.h>

#define CHECK(expr) do { if (!(expr)) { qCritical() << "Failed at" << __LINE__ << #expr; return 1; } } while (false)

int main(int argc,char **argv) {
  QCoreApplication app(argc,argv);
  QTemporaryDir runtime(QDir::tempPath()+"/ep-XXXXXX");
  CHECK(runtime.isValid());
  const auto directory=QFile::encodeName(runtime.path());
  for (const auto *leaf:{"/mypass-passkey-v2.socket","/mypass-fill-v1.socket"}) {
    const auto path=directory+leaf;
    const auto name=QFile::decodeName(path);
    QLocalServer server;
    int launches=0;
    auto launch=[&] {
      ++launches;
      QLocalServer::removeServer(name);
      return server.listen(name);
    };
    auto connect=[&] {
      QLocalSocket socket;
      return mp::native_endpoint::connectDesktop(socket,directory,path,QDeadlineTimer(1000),launch);
    };
    QElapsedTimer clock;
    clock.start();
    CHECK(connect() && launches==1);
    qInfo()<<"Cold connection ms"<<clock.elapsed();
    CHECK(connect() && launches==1);
    server.close();
    // A desktop process dying before its destructor leaves the socket inode behind.
    const auto child=fork();
    CHECK(child>=0);
    if (child==0) {
      QLocalServer crashed;
      _exit(crashed.listen(name)?0:1);
    }
    int status=0;
    CHECK(waitpid(child,&status,0)==child && WIFEXITED(status) && WEXITSTATUS(status)==0);
    CHECK(QFile::exists(name));
    CHECK(connect() && launches==2);
    server.close();
    QFile other(name);
    CHECK(other.open(QIODevice::NewOnly|QIODevice::WriteOnly));
    other.close();
    CHECK(!connect() && launches==2 && other.exists());
    CHECK(other.remove());
    QLocalSocket waiting;
    int attempts=0;
    CHECK(!mp::native_endpoint::connectDesktop(waiting,directory,path,QDeadlineTimer(80),[&]{++attempts;return true;}));
    CHECK(attempts==1);
    CHECK(!mp::native_endpoint::connectDesktop(waiting,directory,path,QDeadlineTimer(1000),[]{return false;}));
  }
  if (argc==2) {
    // Exercise both real desktop listeners. No protocol payload is sent.
    // Only the explicitly spawned, offscreen fixture is stopped.
    QProcessEnvironment env;
    for (auto key:{"PATH","LD_LIBRARY_PATH","QT_PLUGIN_PATH"})
      if (qEnvironmentVariableIsSet(key)) env.insert(key,qEnvironmentVariable(key));
    for (auto key:{"HOME","TMPDIR","XDG_RUNTIME_DIR","XDG_DATA_HOME","XDG_CONFIG_HOME","XDG_CACHE_HOME","XDG_STATE_HOME"})
      env.insert(key,runtime.path());
    env.insert("DBUS_SESSION_BUS_ADDRESS","unix:path="+runtime.path()+"/no-bus");
    env.insert("DBUS_SYSTEM_BUS_ADDRESS","unix:path="+runtime.path()+"/no-bus");
    env.insert("QT_QPA_PLATFORM","offscreen");
    QProcess desktop;
    desktop.setProcessEnvironment(env);
    desktop.setWorkingDirectory(runtime.path());
    int starts=0;
    auto launch=[&] {
      ++starts;
      if (desktop.state()!=QProcess::NotRunning) return false;
      desktop.start(QString::fromLocal8Bit(argv[1]),QStringList{});
      return desktop.waitForStarted(2000);
    };
    const QByteArray sites[]={directory+"/mypass-fill-v1.socket",directory+"/mypass-passkey-v2.socket"};
    for (int turn=0;turn<3;++turn) {
      QElapsedTimer elapsed;
      elapsed.start();
      for (int index=0;index<2;++index) {
        QLocalSocket client;
        CHECK(mp::native_endpoint::connectDesktop(client,directory,sites[(turn+index)%2],QDeadlineTimer(5000),launch));
        CHECK(starts==turn+1);
        // The fixture is not an authorized browser host. The GUI must reject it.
        if (client.state()!=QLocalSocket::UnconnectedState) CHECK(client.waitForDisconnected(2000));
        CHECK(client.bytesAvailable()==0);
      }
      // A cold or restarted desktop must replace a stale agent socket
      // without publishing any identities before opt-in and unlock.
      QLocalSocket agent;
      agent.connectToServer(runtime.filePath("mypass-ssh-agent.socket"));
      CHECK(agent.waitForConnected(2000));
      if (agent.state()!=QLocalSocket::UnconnectedState) CHECK(agent.waitForDisconnected(2000));
      CHECK(agent.bytesAvailable()==0);
      qInfo()<<"Both desktop listeners and caller rejection ms"<<elapsed.elapsed();
      desktop.kill();
      CHECK(desktop.waitForFinished(2000));
      for (const auto &site:sites) CHECK(QFile::exists(QFile::decodeName(site)));
    }
  }
  qInfo()<<"PASS cold, active, crashed, invalid, stalled and failed desktop startup";
}
