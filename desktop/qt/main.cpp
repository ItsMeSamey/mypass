#include "vault_shell.hpp"
#include <sys/prctl.h>
#include <sys/resource.h>
#if !defined(MYPASS_PEER_APPROVED) && !defined(MYPASS_SYNC_FIXTURE)
#error "Packaging requires explicit release approval"
#endif

int main(int argc, char **argv) {
  // No credentials, file paths, platform overrides or test switches on argv.
  if (argc != 1 || getuid() != geteuid() || getgid() != getegid() || !geteuid())
    return 2;
  umask(0077);
  const rlimit limit{0, 0};
  if (setrlimit(RLIMIT_CORE, &limit) || prctl(PR_SET_DUMPABLE, 0))
    return 2;
#ifdef MYPASS_SYNC_FIXTURE
  // Keep the development client away from the installed vault catalog.
  const auto home = QDir::homePath() + "/.local/share/mypass-sync-test";
  if (!QDir().mkpath(home) || !qputenv("XDG_DATA_HOME", home.toUtf8())) return 2;
#endif
  QApplication app(argc, argv);
  app.setApplicationName("MyPass");
  app.setDesktopFileName("org.smallthingz.MyPass");
  app.setWindowIcon(QIcon::fromTheme("org.smallthingz.MyPass"));

  smallthingz::DesktopUi ui(app);
  mp::VaultShell shell;
  auto clear = [&] { shell.deactivate(); };
  QObject::connect(&app, &QGuiApplication::applicationStateChanged, &shell,
                   [&](Qt::ApplicationState state) {
                     if (state != Qt::ApplicationActive)
                       clear();
                   });
  QObject::connect(&app, &QCoreApplication::aboutToQuit, &shell, clear);
#if QT_CONFIG(sessionmanager)
  QObject::connect(
      &app, &QGuiApplication::commitDataRequest, &shell,
      [&](QSessionManager &) { clear(); }, Qt::DirectConnection);
#endif
  shell.resize(1000, 660);
#ifdef MYPASS_SYNC_FIXTURE
  shell.setWindowTitle("MyPass | Centeral test | Synthetic logins only");
#endif
  shell.show();
  int status = app.exec();
  clear();
  QObject::disconnect(&app, nullptr, &shell, nullptr);
  return status;
}
