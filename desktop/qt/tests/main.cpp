#include "linked.hpp"
#include "../vault_shell.hpp"
#include <cstdio>
namespace mp {
// linked.hpp intentionally undefines its private CHECK macro. Keep this
// independent fixture's assertion local and report only source location.
#define ONBOARD_CHECK(expr) do { if (!(expr)) { \
  qCritical() << "Onboarding check failed at" << __LINE__ << #expr; \
  return false; } } while (false)
inline bool onboardingTest(const QString &root) {
  auto xdg = QFile::encodeName(root + "/onboarding-data");
  ONBOARD_CHECK(QDir().mkdir(QString::fromLocal8Bit(xdg)));
  ONBOARD_CHECK(chmod(xdg.constData(),0700)==0 && qputenv("XDG_DATA_HOME",xdg));
  auto wait = [](auto predicate) {
    QElapsedTimer timer; timer.start();
    do { QCoreApplication::processEvents(); QThread::msleep(3); }
    while (!predicate() && timer.elapsed()<20000);
    return predicate();
  };
  auto enter = [&](Window *w, bool create) {
    if (!w) return false;
    auto pw = w->findChild<QLineEdit *>("password");
    auto confirm = w->findChild<QLineEdit *>("confirmation");
    auto submit = w->findChild<QPushButton *>("enter");
    auto add = w->findChild<QPushButton *>("new");
    auto sync = w->findChild<QPushButton *>("syncPasswords");
    if (!sync || sync->isVisible() == create) return false;
    if (!pw || !confirm || !submit || !add || !pw->isVisible() || add->isVisible() ||
        confirm->isVisible()!=create) return false;
    auto pressEnter = [](QLineEdit *field) {
      QKeyEvent press(QEvent::KeyPress, Qt::Key_Return, Qt::NoModifier);
      QKeyEvent release(QEvent::KeyRelease, Qt::Key_Return, Qt::NoModifier);
      QApplication::sendEvent(field, &press);
      QApplication::sendEvent(field, &release);
    };
    QApplication::setActiveWindow(w->window());
    pw->setFocus(Qt::OtherFocusReason);
    if (!wait([&] { return pw->hasFocus(); })) return false;
    pw->setText("synthetic-onboarding-password");
    if (create) {
      pressEnter(pw);
      if (!wait([&] { return confirm->hasFocus(); }) || !w->settled()) return false;
      confirm->setText("synthetic-onboarding-password");
      pressEnter(confirm);
    } else {
      pressEnter(pw);
    }
    return wait([&] { return w->settled() && add->isEnabled() && add->isVisible() && !sync->isVisible(); });
  };
  QByteArray second;
  {
    VaultShell shell; shell.resize(900,520); shell.show();
    ONBOARD_CHECK(wait([&]{return shell.fixtureReady();}));
    ONBOARD_CHECK(shell.fixtureCatalogState().vaults.isEmpty() && shell.fixtureWindow());
    ONBOARD_CHECK(!shell.findChild<QComboBox *>("vaultSelector")->isVisible());
    ONBOARD_CHECK(!shell.findChild<QPushButton *>("createVault")->isVisible());
    auto *first = shell.fixtureWindow()->findChild<QLineEdit *>("password");
    ONBOARD_CHECK(first && first->isVisible() && shell.fixtureWindow()->isCreating());
    QCoreApplication::processEvents();
    ONBOARD_CHECK(qAbs(first->mapTo(&shell, first->rect().center()).x()-shell.rect().center().x())<4);
    ONBOARD_CHECK(shell.fixtureSlot()=="personal" && VaultDir("personal").inspect()==Presence::Absent);
    ONBOARD_CHECK(enter(shell.fixtureWindow(),true));
    ONBOARD_CHECK(wait([&]{return shell.fixtureReady() && shell.fixtureCatalogState().selected=="personal";}));
    shell.fixtureWindow()->findChild<QPushButton *>("lock")->click();
    ONBOARD_CHECK(wait([&]{return shell.fixtureWindow()->canSwitch();}));
    ONBOARD_CHECK(!shell.fixtureWindow()->findChild<QTreeWidget *>()->isVisible());
    auto *w = shell.fixtureWindow();
    auto *sync = w->findChild<QPushButton *>("syncPasswords");
    auto *pw = w->findChild<QLineEdit *>("password");
    ONBOARD_CHECK(sync && sync->isVisible() && pw);
    w->fixtureHelperDir(root);
    pw->setText("synthetic-onboarding-password");
    sync->click();
    ONBOARD_CHECK(w->settled() && w->message().contains("centeral-passwords") && pw->text().isEmpty());
    auto helper = [&](QString name, QByteArray script) {
      QFile file(root + "/" + name);
      return file.open(QIODevice::WriteOnly) && file.write("#!/bin/sh\n") == 10 &&
             file.write(script) == script.size() && fchmod(file.handle(), 0700) == 0;
    };
    const QByteArray account(64, 'a');
    ONBOARD_CHECK(helper("centeral-passwords", "test \"$*\" = --identity && echo " + account));
    pw->setText("synthetic-onboarding-password");
    sync->click();
    ONBOARD_CHECK(w->settled() && w->message().contains("mypass-sync") && pw->text().isEmpty());
    auto marker = root + "/started";
    ONBOARD_CHECK(helper("mypass-sync", "touch \"$XDG_DATA_HOME/../started\"\n"
        "test $# = 0 && IFS= read -r line && test \"$line\" = "
        "'{\"account\":\"" + account + "\",\"origin\":\"" +
        hexId(shell.fixtureCatalogState().vaults.first().origin) +
        "\",\"password\":\"synthetic-onboarding-password\",\"path\":\"'\"$XDG_DATA_HOME\"'/mypass/personal/vault.mypass\"}'\n"));
    auto prompt = [&]() -> QMessageBox * {
      pw->setText("synthetic-onboarding-password");
      sync->click();
      if (!wait([&]{ return QApplication::activeModalWidget() || w->settled(); })) return nullptr;
      return qobject_cast<QMessageBox *>(QApplication::activeModalWidget());
    };
    auto *box = prompt();
    ONBOARD_CHECK(box && box->text().contains(QString::fromLatin1(account)) &&
                  box->text().contains("Trash") && box->defaultButton() == box->button(QMessageBox::Cancel));
    box->reject();
    ONBOARD_CHECK(w->settled() && pw->text().isEmpty() && !QFile::exists(marker));
    ONBOARD_CHECK(prompt());
    w->deactivate();
    ONBOARD_CHECK(wait([&]{return w->settled();}) && pw->text().isEmpty() && !QFile::exists(marker));
    box = prompt();
    ONBOARD_CHECK(box && !w->canSwitch());
    for (auto *button : box->buttons())
      if (box->buttonRole(button) == QMessageBox::AcceptRole) button->click();
    ONBOARD_CHECK(wait([&]{return w->settled();}) && w->message().startsWith("Sync finished on this device") &&
                  pw->text().isEmpty() && pw->isVisible() && QFile::exists(marker));
    ONBOARD_CHECK(helper("mypass-sync", "exit 1"));
    box = prompt();
    ONBOARD_CHECK(box);
    for (auto *button : box->buttons())
      if (box->buttonRole(button) == QMessageBox::AcceptRole) button->click();
    ONBOARD_CHECK(wait([&]{return w->settled();}) && w->message().startsWith("Sync did not finish") &&
                  pw->text().isEmpty() && pw->isVisible());
    if (qEnvironmentVariableIsSet("MYPASS_TEST_CENTERAL")) {
      const auto runtime = qgetenv("XDG_RUNTIME_DIR");
      auto reset = qScopeGuard([&]{ qputenv("XDG_RUNTIME_DIR",runtime); });
      ONBOARD_CHECK(qputenv("XDG_RUNTIME_DIR",QFile::encodeName(root)));
      ONBOARD_CHECK(QDir().mkdir(root + "/centeral"));
      QFile signal(root + "/centeral/passwords-changed");
      ONBOARD_CHECK(signal.open(QIODevice::WriteOnly));
      signal.close();
      ONBOARD_CHECK(helper("mypass-sync", "exit 0"));
      box = prompt();
      ONBOARD_CHECK(box);
      for (auto *button : box->buttons())
        if (box->buttonRole(button) == QMessageBox::ActionRole) button->click();
      ONBOARD_CHECK(wait([&]{return w->settled();}) && w->message() == "Automatic sync on.");
      // The wrong account must keep all exchanges away from installed providers.
      ONBOARD_CHECK(helper("centeral-passwords",
        R"(echo x >> "$XDG_DATA_HOME/../checked" && echo )" + QByteArray(64,'b')));
      QFileInfo checked(root + "/checked");
      checked.setCaching(false);
      ONBOARD_CHECK(enter(w,false) && checked.size() == 2);
      ONBOARD_CHECK(signal.open(QIODevice::Append) && signal.write("x") == 1);
      signal.close();
      ONBOARD_CHECK(wait([&]{return w->settled() && checked.size() == 4;}));
      w->deactivate();
      ONBOARD_CHECK(wait([&]{return w->canSwitch();}));
      ONBOARD_CHECK(signal.open(QIODevice::Append) && signal.write("x") == 1);
      signal.close();
      QElapsedTimer quiet; quiet.start();
      ONBOARD_CHECK(wait([&]{return quiet.elapsed() > 500;}) && checked.size()==4);
      sync->click();
      ONBOARD_CHECK(w->message() == "Automatic sync off.");
    }
    ONBOARD_CHECK(helper("centeral-passwords", "echo invalid"));
    ONBOARD_CHECK(!prompt() && w->settled() && pw->text().isEmpty());

  }
  {
    VaultShell shell; shell.resize(900,520); shell.show();
    ONBOARD_CHECK(wait([&]{return shell.fixtureReady() && shell.fixtureWindow();}));
    ONBOARD_CHECK(shell.fixtureSlot()=="personal" && shell.fixtureCatalogState().vaults.size()==1);
    auto *password = shell.fixtureWindow()->findChild<QLineEdit *>("password");
    QApplication::setActiveWindow(&shell);
    ONBOARD_CHECK(wait([&]{return password->hasFocus();}) && password->isVisible() && password->text().isEmpty());
    ONBOARD_CHECK(!shell.findChild<QComboBox *>("vaultSelector")->isVisible());
    ONBOARD_CHECK(!shell.fixtureWindow()->findChild<QTreeWidget *>()->isVisible());
    ONBOARD_CHECK(enter(shell.fixtureWindow(),false));
    shell.fixtureWindow()->findChild<QPushButton *>("lock")->click();
    ONBOARD_CHECK(wait([&]{return shell.fixtureWindow()->canSwitch() && shell.fixtureReady();}));
    shell.findChild<QPushButton *>("createVault")->click();
    second = shell.fixtureSlot();
    ONBOARD_CHECK(second.startsWith("vault-") && VaultDir(second).inspect()==Presence::Absent);
    ONBOARD_CHECK(enter(shell.fixtureWindow(),true));
    ONBOARD_CHECK(wait([&]{return shell.fixtureReady() && shell.fixtureCatalogState().selected==second;}));
  }
  {
    VaultShell shell; shell.resize(900,520); shell.show();
    ONBOARD_CHECK(wait([&]{return shell.fixtureReady() && shell.fixtureWindow();}));
    ONBOARD_CHECK(shell.fixtureSlot()==second && shell.fixtureCatalogState().vaults.size()==2);
    ONBOARD_CHECK(shell.fixtureWindow()->findChild<QLineEdit *>("password")->text().isEmpty());
    ONBOARD_CHECK(!shell.findChild<QComboBox *>("vaultSelector")->isVisible());
    ONBOARD_CHECK(shell.findChild<QPushButton *>("switchVault")->isVisible());
  }
  const QString dir = QString::fromUtf8(xdg) + "/mypass";
  ONBOARD_CHECK(QDir(dir).rename(QString::fromLatin1(second),"synthetic-offline-slot"));
  {
    VaultShell shell; shell.resize(900,520); shell.show();
    ONBOARD_CHECK(wait([&]{return shell.fixtureReady();}));
    ONBOARD_CHECK(!shell.fixtureWindow() && shell.fixtureCatalogState().unavailable &&
          shell.fixtureCatalogState().selected.isEmpty() &&
          shell.fixtureCatalogState().vaults.size()==1);
    ONBOARD_CHECK(shell.fixtureCatalogState().vaults.first().slot=="personal");
  }
  ONBOARD_CHECK(QDir(dir).rename("synthetic-offline-slot",QString::fromLatin1(second)));
  std::fprintf(stderr, "PASS real registry first-use, remembered unlock, explicit second vault, missing selection denial\n");
  return true;
}
#undef ONBOARD_CHECK
}
int main(int argc, char **argv) {
  QApplication app(argc, argv);
  if (app.platformName() != "offscreen")
    return 2;
  smallthingz::DesktopUi uiTheme(app);
  QTemporaryDir temp(QDir::tempPath() + "/mypass-qt-XXXXXX");
  if (!temp.isValid())
    return 2;
  const bool core = mp::coreTest(temp.filePath("fixture.mypass").toUtf8());
  std::fprintf(stderr, "MYPASS linked core: %s\n", core ? "PASS" : "FAIL");
  const bool ui = mp::productPathTest(temp.path());
  std::fprintf(stderr, "MYPASS linked product UI: %s\n", ui ? "PASS" : "FAIL");
  const bool identity = mp::boundIdentityTest(temp.path());
  std::fprintf(stderr, "MYPASS linked identity: %s\n", identity ? "PASS" : "FAIL");
  const bool onboarding = mp::onboardingTest(temp.path());
  std::fprintf(stderr, "MYPASS linked onboarding: %s\n", onboarding ? "PASS" : "FAIL");
  const bool seedOverflow = mp::seedOverflowTest();
  std::fprintf(stderr, "MYPASS seed overflow: %s\n", seedOverflow ? "PASS" : "FAIL");
  const bool codeClipboard = mp::totpClipboardTimerTest();
  std::fprintf(stderr, "MYPASS code clipboard: %s\n", codeClipboard ? "PASS" : "FAIL");
  const bool totp = mp::totpProductTest(temp.path());
  std::fprintf(stderr, "MYPASS linked authenticator: %s\n", totp ? "PASS" : "FAIL");
  return core && ui && identity && onboarding && seedOverflow && codeClipboard && totp ? 0 : 1;
}
