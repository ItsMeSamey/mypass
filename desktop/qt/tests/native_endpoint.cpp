// SPDX-License-Identifier: MIT
#include "../native_endpoint.hpp"
#include "../native_host.hpp"
#include "../generator_settings.hpp"
#include <QtEndian>
#include <cstdio>
#include <QCoreApplication>
#include <QElapsedTimer>
#include <QLocalServer>
#include <QTemporaryDir>
#include <QProcess>
#include <QDir>
#include <QScopeGuard>
#include <sys/wait.h>

#define CHECK(expr) do { if (!(expr)) { qCritical() << "Failed at" << __LINE__ << #expr; return 1; } } while (false)

int main(int argc,char **argv) {
  QCoreApplication app(argc,argv);
  QTemporaryDir runtime(QDir::tempPath()+"/ep-XXXXXX");
  CHECK(runtime.isValid());
  const auto directory=QFile::encodeName(runtime.path());
  {
    QTemporaryDir preferences(QDir::tempPath()+"/generator-XXXXXX");CHECK(preferences.isValid());
    QSettings::setPath(QSettings::NativeFormat,QSettings::UserScope,preferences.path());
    auto initial=mp::generatorSettings();CHECK(initial&&initial->length==24&&initial->classes==15&&!initial->avoid);
    CHECK(mp::generatorSettings("length",64));CHECK(mp::generatorSettings("avoid",true));
    CHECK(mp::generatorSettings("class0",false));CHECK(mp::generatorSettings("class1",false));CHECK(mp::generatorSettings("class2",false));
    CHECK(!mp::generatorSettings("class3",false));CHECK(!mp::generatorSettings("length",65));CHECK(!mp::generatorSettings("password","synthetic"));
    auto saved=mp::generatorSettings();CHECK(saved&&saved->length==64&&saved->classes==8&&saved->avoid);
    const auto generated=mp::generatePassword(*saved);CHECK(generated.size()==64);
    for(QChar c:generated)CHECK(QStringLiteral("!@#$%^&*()-_=+?").contains(c));
    const auto child=fork();CHECK(child>=0);if(child==0){auto current=mp::generatorSettings();_exit(current&&current->json()==saved->json()&&mp::generatorSettings("length",12)?0:1);}
    int result=0;CHECK(waitpid(child,&result,0)==child&&WIFEXITED(result)&&WEXITSTATUS(result)==0);
    saved=mp::generatorSettings();CHECK(saved&&saved->length==12&&saved->classes==8&&saved->avoid);
    std::fputs("Actual cross-process canonical generator settings and character bounds passed\n",stderr);
  }
  {
    const bool had=qEnvironmentVariableIsSet("XDG_RUNTIME_DIR");const auto original=qgetenv("XDG_RUNTIME_DIR");
    auto restore=qScopeGuard([&]{if(had)qputenv("XDG_RUNTIME_DIR",original);else qunsetenv("XDG_RUNTIME_DIR");});
    qputenv("XDG_RUNTIME_DIR",directory);CHECK(mp::native_endpoint::runtimeDirectory()==directory);
    qputenv("XDG_RUNTIME_DIR",directory+"/missing");CHECK(mp::native_endpoint::runtimeDirectory().isEmpty());
    qputenv("XDG_RUNTIME_DIR","");CHECK(mp::native_endpoint::runtimeDirectory().isEmpty());
    const auto alias=directory+"/directory-alias";CHECK(::symlink(directory.constData(),alias.constData())==0);
    qputenv("XDG_RUNTIME_DIR",alias);CHECK(mp::native_endpoint::runtimeDirectory().isEmpty());
    CHECK(::unlink(alias.constData())==0);
    const auto unrelated=directory+"/ordinary-file";
    QFile f(QFile::decodeName(unrelated));CHECK(f.open(QIODevice::NewOnly|QIODevice::WriteOnly));f.close();
    CHECK(!mp::native_endpoint::prepareListener(directory,unrelated)&&f.exists());CHECK(f.remove());
  }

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
    {
      // The installed host now requires an authentic browser even for
      // activation. A real non-browser parent must not start any connector.
      QTemporaryDir denied(QDir::tempPath()+"/ep-denied-XXXXXX");CHECK(denied.isValid());
      auto isolated=env;
      for(auto key:{"HOME","TMPDIR","XDG_RUNTIME_DIR","XDG_DATA_HOME","XDG_CONFIG_HOME","XDG_CACHE_HOME","XDG_STATE_HOME"})
        isolated.insert(key,denied.path());
      isolated.insert("DBUS_SESSION_BUS_ADDRESS","unix:path="+denied.path()+"/no-bus");
      isolated.insert("DBUS_SYSTEM_BUS_ADDRESS","unix:path="+denied.path()+"/no-bus");
      auto frame=[](const QByteArray &body){
        QByteArray result(4,Qt::Uninitialized);
        qToLittleEndian<quint32>(quint32(body.size()),result.data());result.append(body);return result;
      };
      QProcess host;host.setProcessEnvironment(isolated);host.setWorkingDirectory(denied.path());
      host.start(QString::fromLocal8Bit(argv[1]),{QString::fromLatin1(mp::BrowserExtensionOrigin)});
      CHECK(host.waitForStarted(2000));
      const auto request=frame("\"open-desktop\"");
      CHECK(host.write(request)==request.size());host.closeWriteChannel();
      CHECK(host.waitForFinished(4000)&&host.exitStatus()==QProcess::NormalExit&&host.exitCode()==0);
      CHECK(host.readAllStandardOutput()==frame("false")&&host.readAllStandardError().isEmpty());
      for(auto leaf:{"/mypass-ui.lock","/mypass-fill-v1.socket","/mypass-passkey-v2.socket","/mypass/registry.sock"})
        CHECK(!QFile::exists(denied.path()+leaf));
      QProcess settingsHost;settingsHost.setProcessEnvironment(isolated);settingsHost.setWorkingDirectory(denied.path());
      settingsHost.start(QString::fromLocal8Bit(argv[1]),{QString::fromLatin1(mp::BrowserExtensionOrigin)});CHECK(settingsHost.waitForStarted(2000));
      const auto prefs=frame("{\"v\":4,\"action\":\"generator-settings\",\"field\":\"length\",\"value\":64}");
      CHECK(settingsHost.write(prefs)==prefs.size());settingsHost.closeWriteChannel();
      CHECK(settingsHost.waitForFinished(4000)&&settingsHost.exitCode()==0&&settingsHost.readAllStandardOutput()==frame("false"));
      CHECK(!QFile::exists(denied.path()+"/ItsMeSamey/MyPass.conf"));
      std::fputs("Non-browser native activation and generator settings denied before connector launch\n",stderr);
    }
    {
      QTemporaryDir hidden(QDir::tempPath()+"/ep-hidden-XXXXXX");CHECK(hidden.isValid());
      auto isolated=env;
      for(auto key:{"HOME","TMPDIR","XDG_RUNTIME_DIR","XDG_DATA_HOME","XDG_CONFIG_HOME","XDG_CACHE_HOME","XDG_STATE_HOME"})
        isolated.insert(key,hidden.path());
      isolated.insert("DBUS_SESSION_BUS_ADDRESS","unix:path="+hidden.path()+"/no-bus");
      isolated.insert("DBUS_SYSTEM_BUS_ADDRESS","unix:path="+hidden.path()+"/no-bus");
      QProcess connector;connector.setProcessEnvironment(isolated);connector.setWorkingDirectory(hidden.path());
      connector.start(QString::fromLocal8Bit(argv[1]),{"--connector"});CHECK(connector.waitForStarted(2000));
      const auto hiddenDirectory=QFile::encodeName(hidden.path());
      for(auto leaf:{"/mypass-fill-v1.socket","/mypass-passkey-v2.socket"}){
        QLocalSocket client;CHECK(mp::native_endpoint::connectDesktop(client,hiddenDirectory,hiddenDirectory+leaf,
          QDeadlineTimer(2500),[]{return true;}));client.disconnectFromServer();
      }
      CHECK(!QFile::exists(hidden.path()+"/mypass/registry.sock"));
      CHECK(connector.waitForFinished(15000)&&connector.exitStatus()==QProcess::NormalExit&&connector.exitCode()==0);
      CHECK(!QFile::exists(hidden.path()+"/mypass-fill-v1.socket")&&!QFile::exists(hidden.path()+"/mypass-passkey-v2.socket"));
    }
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
