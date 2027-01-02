// SPDX-License-Identifier: MIT
// The sole executable loads this private UI module only for GUI, browser
// native messaging or the explicit foreground TTY importer.
#include "vault_shell.hpp"
#include "browser_server.hpp"
#include "passkey_server.hpp"
#include "ssh_server.hpp"
#include "bitwarden_import.hpp"
#include "native_host.hpp"
#include "native_endpoint.hpp"
#include <QProcess>
#include <QScopedValueRollback>
#include <QLockFile>
#include <QTimer>
#include <QSocketNotifier>
#include "sleep_registration.hpp"
#if !defined(MYPASS_PEER_APPROVED) && !defined(MYPASS_SYNC_FIXTURE)
#error "Packaging requires explicit release approval"
#endif
extern "C" __attribute__((visibility("default"))) int mypass_ui_entry(int argc,char **argv,int mode){
  const bool browserHost=mode==1,import=mode==2,connector=mode==3,activate=mode==4;
  if(mode<0||mode>4)return 2;
  if(activate){QCoreApplication app(argc,argv);return mp::desktopActivationMain();}
  if(browserHost){
    // Native host remains inspectable only through its initial READY frame;
    // it disables dumpability before the credential-bearing reply.
    QCoreApplication app(argc,argv);
    return mp::nativeHostMain();
  }
  if(import) {
#ifdef MYPASS_SYNC_FIXTURE
    return 2;
#else
    QCoreApplication app(argc,argv);
    return mp::runBitwardenImport();
#endif
  }
#ifdef MYPASS_SYNC_FIXTURE
  // Keep the development client away from the installed vault catalog.
  const auto home = QDir::homePath() + "/.local/share/mypass-sync-test";
  if (!QDir().mkpath(home) || !qputenv("XDG_DATA_HOME", home.toUtf8())) return 2;
#endif
  const auto runtime=mp::native_endpoint::runtimeDirectory();
  if(runtime.isEmpty())return 2;
  if(!qEnvironmentVariableIsSet("XDG_RUNTIME_DIR"))qputenv("XDG_RUNTIME_DIR",runtime);
  QApplication app(argc, argv);
  app.setApplicationName("MyPass");
  app.setDesktopFileName("org.smallthingz.MyPass");
  app.setWindowIcon(QIcon::fromTheme("org.smallthingz.MyPass"));

  smallthingz::DesktopUi ui(app, mp::desktopThemeOptions());
  QLockFile shellOwner(QFile::decodeName(runtime)+"/mypass-ui.lock");
  if(!shellOwner.tryLock(0)){
    if(connector)return 0; // the existing backend owns the cold-start race
    QProcess activation;
    activation.setProgram("/usr/bin/mypass");activation.setArguments({"--activate"});
    activation.setStandardInputFile(QProcess::nullDevice());activation.setStandardOutputFile(QProcess::nullDevice());
    activation.setStandardErrorFile(QProcess::nullDevice());
    activation.start();if(!activation.waitForStarted(1000))return 1;
    if(!activation.waitForFinished(15000)){activation.kill();activation.waitForFinished(500);return 1;}
    return activation.exitStatus()==QProcess::NormalExit&&activation.exitCode()==0?0:1;
  }
  QTimer idle;idle.setSingleShot(true);
  std::unique_ptr<mp::VaultShell> shell;std::unique_ptr<mp::SshServer> ssh;
  bool constructingShell=false;
  auto ensureShell=[&]() -> mp::VaultShell* {
    if(constructingShell)return nullptr;
    if(!shell){
      QScopedValueRollback<bool> construction(constructingShell,true);
      shell=std::make_unique<mp::VaultShell>();
      ssh=std::make_unique<mp::SshServer>(*shell);
      shell->revokeSsh=[&]{if(ssh)ssh->revokeConnections();};shell->resize(900,520);
#ifdef MYPASS_SYNC_FIXTURE
      shell->setWindowTitle("MyPass | MySync test | Synthetic logins only");
#endif
    }
    return shell.get();
  };
  mp::BrowserServer browser(ensureShell);mp::PasskeyServer passkeys(ensureShell);
  if(connector&&(!browser.listening()||!passkeys.listening()))return 1;
  QObject::connect(&idle,&QTimer::timeout,&app,[&]{
    if(shell&&shell->isVisible())return;
    if(constructingShell||browser.pendingRequest()||passkeys.pendingRequest())idle.start(3000);
    else app.quit();
  });
  QSocketNotifier hibernateNotice(mp::sleepgate::wakeFd,QSocketNotifier::Read,&app);
  QObject::connect(&hibernateNotice,&QSocketNotifier::activated,&app,[&]{
    uint64_t pending=0;if(read(mp::sleepgate::wakeFd,&pending,sizeof(pending))!=sizeof(pending))return;
    // No compulsory save/kill of pending external actions. Exact process
    // exit is observed by root; if retirement cannot begin it denies sleep.
    if(constructingShell||browser.pendingRequest()||passkeys.pendingRequest())return;
    auto exit=[&]{QMetaObject::invokeMethod(&app,&QCoreApplication::quit,Qt::QueuedConnection);};
    if(shell){if(shell->hibernateRetire(exit))idle.stop();}
    else exit();
  });
  auto clear=[&]{if(shell)shell->deactivate();};
#if QT_CONFIG(sessionmanager)
  const auto sessionConnection=QObject::connect(&app,&QGuiApplication::commitDataRequest,&app,
      [&](QSessionManager &){clear();},Qt::DirectConnection);
#endif
  if(connector)idle.start(10000);
  else if(auto *window=ensureShell())window->show();else return 1;
  int status=app.exec();
  if(shell){shell->revokeSsh={};if(ssh)ssh->shutdown();}
#if QT_CONFIG(sessionmanager)
  QObject::disconnect(sessionConnection);
#endif
  return status;
}
