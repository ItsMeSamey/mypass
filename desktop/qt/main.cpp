#include "window.hpp"
#include <sys/prctl.h>
#include <sys/resource.h>
#ifndef MYPASS_PEER_APPROVED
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
  QApplication app(argc, argv);
  app.setApplicationName("MyPass");
  app.setDesktopFileName("org.smallthingz.MyPass");
  app.setWindowIcon(QIcon::fromTheme("org.smallthingz.MyPass"));

#ifdef MP_SHARED_STYLE
  app.setStyle(new smallthingz::SharpMenuStyle);
#endif
  QWidget shell;
  shell.setWindowTitle("MyPass");
  auto *layout = new QVBoxLayout(&shell);
  auto *selector = new QComboBox;
  selector->setAccessibleName("Vault");
  selector->addItems({"Personal", "Work"});
  selector->setPlaceholderText("Select a vault");
  selector->setCurrentIndex(-1);
  layout->addWidget(selector);
  auto *stack = new QStackedWidget;
  stack->addWidget(
      new QLabel("Select Personal or Work to unlock or create a local vault."));
  layout->addWidget(stack);
  std::array<mp::Window *, 2> views{};
  int selected = -1;
  QObject::connect(
      selector, &QComboBox::currentIndexChanged, &shell, [&](int next) {
        if (next < 0 || next >= 2 || next == selected)
          return;
        if (selected >= 0) {
          auto old = views[selected];
          old->deactivate();
          if (!old->canSwitch()) {
            QSignalBlocker block(selector);
            selector->setCurrentIndex(selected);
            return;
          }
        }
        if (!views[next]) {
          views[next] = new mp::Window(
              std::make_unique<mp::VaultDir>(next ? "work" : "personal"));
          views[next]->switchState = [&, next](bool unlocked) {
            if (selected == next)
              selector->setEnabled(unlocked);
          };
          stack->addWidget(views[next]);
        }
        selected = next;
        stack->setCurrentWidget(views[next]);
      });
  auto clear = [&] {
    for (auto *view : views)
      if (view)
        view->deactivate();
  };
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
  shell.resize(740, 510);
  shell.show();
  int status = app.exec();
  clear();
  QObject::disconnect(selector, nullptr, &shell, nullptr);
  QObject::disconnect(&app, nullptr, &shell, nullptr);
  return status;
}
