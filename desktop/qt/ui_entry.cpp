// SPDX-License-Identifier: MIT
// The sole executable loads this private UI module only for GUI, browser
// native messaging or the explicit foreground TTY importer.
#include "vault_shell.hpp"
#include "browser_server.hpp"
#include "passkey_server.hpp"
#include "ssh_server.hpp"
#include "bitwarden_import.hpp"
#include "native_host.hpp"
#if !defined(MYPASS_PEER_APPROVED) && !defined(MYPASS_SYNC_FIXTURE)
#error "Packaging requires explicit release approval"
#endif
extern "C" __attribute__((visibility("default"))) int mypass_ui_entry(int argc,char **argv,int mode){
  const bool browserHost=mode==1,import=mode==2;
  if(mode<0||mode>2)return 2;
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
  QApplication app(argc, argv);
  app.setApplicationName("MyPass");
  app.setDesktopFileName("org.smallthingz.MyPass");
  app.setWindowIcon(QIcon::fromTheme("org.smallthingz.MyPass"));

  smallthingz::DesktopUi ui(app, mp::desktopThemeOptions());
  mp::VaultShell shell;
  mp::BrowserServer browser(shell);
  mp::PasskeyServer passkeys(shell);
  mp::SshServer ssh(shell);
  shell.revokeSsh = [&ssh] { ssh.revokeConnections(); };
  auto clear = [&] { shell.deactivate(); };
#if QT_CONFIG(sessionmanager)
  QObject::connect(
      &app, &QGuiApplication::commitDataRequest, &shell,
      [&](QSessionManager &) { clear(); }, Qt::DirectConnection);
#endif
  shell.resize(900, 520);
#ifdef MYPASS_SYNC_FIXTURE
  shell.setWindowTitle("MyPass | MySync test | Synthetic logins only");
#endif
  shell.show();
  int status = app.exec();
  shell.revokeSsh = {};
  ssh.shutdown();
  QObject::disconnect(&app, nullptr, &shell, nullptr);
  return status;
}
