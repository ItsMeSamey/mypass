#include "linked.hpp"
#include "../vault_shell.hpp"
#include "../browser_server.hpp"
#include "../passkey_server.hpp"
#include <cstdio>
#include <openssl/pem.h>
namespace mp {
// linked.hpp intentionally undefines its private CHECK macro. Keep this
// independent fixture's assertion local and report only source location.
#define ONBOARD_CHECK(expr) do { if (!(expr)) { \
  std::fprintf(stderr,"Onboarding check failed at %d: %s\n",__LINE__,#expr); \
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
    auto settings = w->findChild<QToolButton *>("vaultSettings");
    if (!settings || settings->isVisible() || !settings->menu()) return false;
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
    return wait([&] { return w->settled() && add->isEnabled() && add->isVisible() && settings->isVisible() && settings->isEnabled(); });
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
    ONBOARD_CHECK(qAbs(first->mapTo(&shell,first->rect().center()).y()-shell.rect().center().y()) < shell.height()/5);
    ONBOARD_CHECK(qAbs(first->mapTo(&shell, first->rect().center()).x()-shell.rect().center().x())<4);
    ONBOARD_CHECK(shell.fixtureSlot()=="personal" && VaultDir("personal").inspect()==Presence::Absent);
    ONBOARD_CHECK(enter(shell.fixtureWindow(),true));
    ONBOARD_CHECK(wait([&]{return shell.fixtureReady() && shell.fixtureCatalogState().selected=="personal";}));
    ONBOARD_CHECK(shell.fixtureWindow()->fixtureIdle());
    ONBOARD_CHECK(wait([&]{return shell.fixtureWindow()->canSwitch();}));
    ONBOARD_CHECK(!shell.fixtureWindow()->findChild<QTreeWidget *>()->isVisible());
    auto *w = shell.fixtureWindow();
    auto *settings = w->findChild<QToolButton *>("vaultSettings");
    auto *pw = w->findChild<QLineEdit *>("password");
    ONBOARD_CHECK(settings && !settings->isVisible() && pw && pw->isVisible());
    w->fixtureHelperDir(root);
    ONBOARD_CHECK(enter(w,false));
    auto *login = w->findChild<QPushButton *>("newLogin");
    ONBOARD_CHECK(login && login->isVisible());
    const QSize initial = shell.size();
    for (int width : {480, 960, 2560, 520}) {
      shell.resize(width, 540);
      QCoreApplication::processEvents();
      ONBOARD_CHECK(login->width() <= login->fontMetrics().horizontalAdvance(login->text()) + 128);
      ONBOARD_CHECK(qAbs(login->mapTo(w,login->rect().center()).x()-w->rect().center().x()) < 65);
      ONBOARD_CHECK(shell.width() <= width + 10);
      for (auto name : {"vaultHeader", "vaultBody"}) {
        auto area = w->findChild<QWidget *>(name);
        ONBOARD_CHECK(area && area->isVisible() && area->width() == w->width());
      }
    }
    shell.resize(initial);
    QCoreApplication::processEvents();

    auto *sync = settings->menu()->findChild<QAction *>("syncPasswords");
    ONBOARD_CHECK(sync && sync->isCheckable() && !sync->isChecked());
    auto denied = [&] {
      sync->trigger();
      return wait([&]{return w->settled();}) && !QApplication::activeModalWidget() &&
             !sync->isChecked() && !pw->isVisible() && pw->text().isEmpty() &&
             w->message().contains("MySync");
    };
    ONBOARD_CHECK(denied());
    auto helper = [&](QString name, QByteArray script) {
      QFile file(root + "/" + name);
      return file.open(QIODevice::WriteOnly) && file.write("#!/bin/sh\n") == 10 &&
             file.write(script) == script.size() && fchmod(file.handle(), 0700) == 0;
    };
    ONBOARD_CHECK(helper("centeral-passwords", "echo invalid") && denied());
    const QByteArray account(64, 'a');
    ONBOARD_CHECK(helper("centeral-passwords", "test \"$*\" = --identity && echo " + account));
    auto prompt = [&]() -> QMessageBox * {
      sync->trigger();
      if (!wait([&]{ return QApplication::activeModalWidget() || w->settled(); })) return nullptr;
      return qobject_cast<QMessageBox *>(QApplication::activeModalWidget());
    };
    auto *box = prompt();
    ONBOARD_CHECK(box && box->text().contains(QString::fromLatin1(account)) &&
                  box->text().contains("Trash") && box->defaultButton() == box->button(QMessageBox::Cancel));
    box->button(QMessageBox::Cancel)->click();
    ONBOARD_CHECK(w->settled() && !sync->isChecked() && settings->isVisible());
    ONBOARD_CHECK(prompt());
    w->deactivate();
    ONBOARD_CHECK(wait([&]{return w->canSwitch();}) && !settings->isVisible() &&
                  !sync->isChecked() && pw->text().isEmpty());
    ONBOARD_CHECK(enter(w,false));
    if (qEnvironmentVariableIsSet("MYPASS_TEST_CENTERAL")) {
      const auto runtime = qgetenv("XDG_RUNTIME_DIR");
      auto reset = qScopeGuard([&]{ qputenv("XDG_RUNTIME_DIR",runtime); });
      ONBOARD_CHECK(qputenv("XDG_RUNTIME_DIR",QFile::encodeName(root)));
      ONBOARD_CHECK(QDir().mkdir(root + "/centeral"));
      QFile signal(root + "/centeral/passwords-changed");
      ONBOARD_CHECK(signal.open(QIODevice::WriteOnly));
      signal.close();
      box = prompt();
      ONBOARD_CHECK(box && !w->canSwitch());
      box->button(QMessageBox::Yes)->click();
      ONBOARD_CHECK(wait([&]{return w->canSwitch();}) && sync->isChecked() &&
                    !settings->isVisible() && pw->isVisible() && pw->text().isEmpty());
      // The wrong account must keep all exchanges away from installed providers.
      ONBOARD_CHECK(helper("centeral-passwords",
        R"(echo x >> "$XDG_DATA_HOME/../checked" && echo )" + QByteArray(64,'b')));
      QFileInfo checked(root + "/checked");
      checked.setCaching(false);
      ONBOARD_CHECK(enter(w,false));
      ONBOARD_CHECK(wait([&]{return w->settled() && checked.size() == 2;}) &&
                    w->message().contains("Sync pending"));
      // A provider hint while a real modal editor owns the vault is parked,
      // then admitted once on cancellation. Do not poll the open editor.
      auto *noteButton = w->findChild<QPushButton *>("new");
      ONBOARD_CHECK(noteButton && noteButton->isEnabled());
      bool parked = false;
      QTimer modal;
      QObject::connect(&modal, &QTimer::timeout, w, [&] {
        auto *dialog = qobject_cast<QDialog *>(QApplication::activeModalWidget());
        if (!dialog || dialog->windowTitle() != "New secure note") return;
        modal.stop();
        if (!signal.open(QIODevice::Append) || signal.write("x") != 1) {
          signal.close();
          dialog->reject();
          return;
        }
        signal.close();
        if (wait([&]{return w->fixtureSyncDeferred();})) {
          QElapsedTimer quiet; quiet.start();
          parked = wait([&]{return quiet.elapsed() >= 750;}) &&
                   w->fixtureSyncDeferred() && checked.size() == 2;
        }
        dialog->reject();
      });
      modal.start(5);
      noteButton->click();
      modal.stop();
      ONBOARD_CHECK(parked);
      ONBOARD_CHECK(wait([&]{return w->settled() && checked.size() == 4;}));
      w->deactivate();
      ONBOARD_CHECK(wait([&]{return w->canSwitch();}));
      ONBOARD_CHECK(signal.open(QIODevice::Append) && signal.write("x") == 1);
      signal.close();
      QElapsedTimer quiet; quiet.start();
      ONBOARD_CHECK(wait([&]{return quiet.elapsed() > 500;}) && checked.size()==4);
      ONBOARD_CHECK(!settings->isVisible() && enter(w,false));
      ONBOARD_CHECK(wait([&]{return w->settled() && checked.size() == 6;}));
      sync->trigger();
      ONBOARD_CHECK(wait([&]{return w->settled();}) && !sync->isChecked() && w->message().isEmpty());
    }
    ONBOARD_CHECK(helper("centeral-passwords", "echo invalid") && denied());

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
    ONBOARD_CHECK(enter(shell.fixtureWindow(),false));
    ONBOARD_CHECK(wait([&]{return shell.fixtureReady();}));
    auto *settings = shell.fixtureWindow()->findChild<QToolButton *>("vaultSettings");
    auto *another = settings->menu()->findChild<QAction *>("anotherVault");
    ONBOARD_CHECK(another && settings->isVisible());
    another->trigger();
    ONBOARD_CHECK(wait([&]{return shell.fixtureWindow() && shell.fixtureSlot().startsWith("vault-");}));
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
    // A catalog can become stale before an explicit create. The owned
    // fixture's deliberately relative path is rejected before any filesystem
    // access. Refusal retains the original locked vault and displays a
    // visible error; selecting a valid location again clears only that error.
    auto *status = shell.findChild<QLabel *>("vaultRegistryStatus");
    auto *switcher = shell.findChild<QPushButton *>("switchVault");
    auto *create = shell.findChild<QPushButton *>("createVault");
    auto *previous = shell.fixtureWindow();
    ONBOARD_CHECK(status && !status->isVisible() && create && switcher);
    switcher->click();
    ONBOARD_CHECK(create->isVisible() && create->isEnabled());
    ONBOARD_CHECK(qputenv("XDG_DATA_HOME", "synthetic-relative-invalid-vault-root"));
    create->click();
    const bool restored = qputenv("XDG_DATA_HOME", xdg);
    ONBOARD_CHECK(restored);
    ONBOARD_CHECK(shell.fixtureWindow() == previous && shell.fixtureSlot() == second);
    ONBOARD_CHECK(status->isVisible() && status->text().contains("unsafe"));
    ONBOARD_CHECK(create->isVisible() && create->isEnabled());
    create->click();
    ONBOARD_CHECK(shell.fixtureWindow() && shell.fixtureSlot() != second &&
          shell.fixtureSlot().startsWith("vault-") && shell.fixtureWindow()->isCreating());
    ONBOARD_CHECK(!status->isVisible() && status->text().isEmpty());
    ONBOARD_CHECK(VaultDir(shell.fixtureSlot()).inspect() == Presence::Absent);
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
#define LINK_CHECK(expr) do { if (!(expr)) { \
  qCritical() << "Link policy check failed at" << __LINE__ << #expr; return false; \
} } while(false)
inline bool linkPolicyWindowTest(const QString &root) {
  const auto data=root+"/link-policy-data";
  LINK_CHECK(QDir().mkdir(data) && chmod(QFile::encodeName(data).constData(),0700)==0);
  LINK_CHECK(qputenv("XDG_DATA_HOME",QFile::encodeName(data)));
  const QByteArray pass="owned synthetic link vault fixture";
  const QByteArray account(64,'a');
  auto create=[&](const QByteArray &slot,Id &origin) {
    VaultDir location(slot);Id prior{};PendingWrite pending{};
    if (!location.prepare(true,prior,pending)) return false;
    Session core;
    if (core.open(location.path())!=MYPASS_OK) return false;
    core.beforeWrite=[&](int op,Id id,Id item){ return location.reserve({op,id,item}); };
    const auto made=core.call(MYPASS_CREATE,pass);
    core.beforeWrite={};
    if (made.status!=MYPASS_COMMITTED) return false;
    origin=made.durable;
    return origin!=Id{} && location.check(false) && core.lock()==MYPASS_OK && core.close()==MYPASS_OK;
  };
  Id personal{},work{},third{};
  const QByteArray thirdName="vault-0123456789abcdef0123456789abcdef";
  LINK_CHECK(create("personal",personal) && create("work",work) && create(thirdName,third));
  const auto linkRoot=data+"/mypass/";
  auto write=[&](const QString &path,const QByteArray &body) {
    QFile f(path);return f.open(QIODevice::WriteOnly|QIODevice::NewOnly) &&
      f.setPermissions(QFileDevice::ReadOwner|QFileDevice::WriteOwner) && f.write(body)==body.size();
  };
  auto marker=[&](Id origin) {return QByteArray(reinterpret_cast<const char*>(origin.data()),16)+account;};
  const auto firstMarker=linkRoot+"personal/centeral",secondMarker=linkRoot+"work/centeral";
  // Model exact already-existing legacy same-account configuration, not a
  // successful call to the new admission path.
  LINK_CHECK(write(firstMarker,marker(personal)) && write(secondMarker,marker(work)));
  auto bytes=[&](const QString &path){QFile f(path);return f.open(QIODevice::ReadOnly)?f.readAll():QByteArray{};};
  const auto helper=root+"/link-policy-helper";
  LINK_CHECK(QDir().mkdir(helper));
  QFile fake(helper+"/centeral-passwords");
  const QByteArray script="#!/bin/sh\necho x >> \"$XDG_DATA_HOME/../link-policy-called\"\necho "+account+"\n";
  LINK_CHECK(fake.open(QIODevice::WriteOnly|QIODevice::NewOnly) && fchmod(fake.handle(),0700)==0 && fake.write(script)==script.size());
  fake.close();
  QFileInfo called(root+"/link-policy-called");called.setCaching(false);
  auto wait=[&](auto predicate) {
    QElapsedTimer t;t.start();do{QCoreApplication::processEvents();QThread::msleep(2);}while(!predicate()&&t.elapsed()<20000);
    return predicate();
  };
  auto quiet=[&](int ms){QElapsedTimer t;t.start();return wait([&]{return t.elapsed()>=ms;});};
  auto enter=[&](Window &window) {
    window.show();QApplication::setActiveWindow(&window);QCoreApplication::processEvents();
    auto *pw=window.findChild<QLineEdit*>("password");auto *enter=window.findChild<QPushButton*>("enter");
    if (!pw || !enter) return false;
    pw->setText(QString::fromLatin1(pass));enter->click();
    return wait([&]{return window.settled();}) && !pw->isVisible();
  };
  {
    Window w(std::make_unique<VaultDir>("personal"),false,personal);w.fixtureHelperDir(helper);
    LINK_CHECK(enter(w));
    auto *sync=w.findChild<QAction*>("syncPasswords");auto *add=w.findChild<QPushButton*>("new");
    auto *tree=w.findChild<QTreeWidget*>();
    LINK_CHECK(sync&&add&&tree&&sync->isChecked()&&sync->isEnabled()&&add->isEnabled()&&
               w.message().contains("more than one vault")&&quiet(650)&&!called.exists());
    LINK_CHECK(bytes(firstMarker)==marker(personal)&&bytes(secondMarker)==marker(work));
    // The actual local actor still creates an ordinary note while sync is
    // blocked. No fake provider is called and no linked data is touched.
    QTimer::singleShot(0,&w,[&]{
      auto *dialog=qobject_cast<QDialog*>(QApplication::activeModalWidget());
      if (!dialog) return;
      auto *title=dialog->findChild<QLineEdit*>();auto *body=dialog->findChild<QPlainTextEdit*>();
      if(!title||!body){dialog->reject();return;}
      title->setText("Local only fixture");body->setPlainText("synthetic note");dialog->accept();
    });
    add->click();LINK_CHECK(wait([&]{return w.settled();})&&tree->topLevelItemCount()==1&&add->isEnabled()&&!called.exists());
    sync->trigger();LINK_CHECK(wait([&]{return w.settled();})&&!sync->isChecked()&&sync->isEnabled()&&
      !QFile::exists(firstMarker)&&bytes(secondMarker)==marker(work)&&!called.exists());
    // Explicit new link attempts may identify the account; confirming the
    // already-owned same account is denied before any marker or sync.
    sync->trigger();
    LINK_CHECK(wait([&]{return QApplication::activeModalWidget() || w.settled();}));
    auto *box=qobject_cast<QMessageBox*>(QApplication::activeModalWidget());
    LINK_CHECK(box&&box->text().contains(QString::fromLatin1(account)));
    box->button(QMessageBox::Yes)->click();
    LINK_CHECK(wait([&]{return w.settled();})&&!sync->isChecked()&&add->isEnabled()&&tree->topLevelItemCount()==1&&
      w.message().contains("already linked")&&!QFile::exists(firstMarker)&&bytes(secondMarker)==marker(work)&&called.size()==2);
    LINK_CHECK(quiet(650)&&called.size()==2);
  }
  // A malformed marker elsewhere must not be interpreted as absence.
  const auto damaged=linkRoot+QString::fromLatin1(thirdName)+"/centeral";
  LINK_CHECK(write(damaged,"owned invalid marker"));
  {
    local::Fd lock(open(QFile::encodeName(linkRoot.chopped(1)).constData(),O_DIRECTORY|O_RDONLY|O_CLOEXEC|O_NOFOLLOW));
    LINK_CHECK(lock.get()>=0&&flock(lock.get(),LOCK_EX|LOCK_NB)==0);
    Window w(std::make_unique<VaultDir>("work"),false,work);w.fixtureHelperDir(helper);
    LINK_CHECK(enter(w));auto *sync=w.findChild<QAction*>("syncPasswords");auto *add=w.findChild<QPushButton*>("new");
    LINK_CHECK(sync&&add&&sync->isChecked()&&!sync->isEnabled()&&add->isEnabled()&&w.message().contains("Sync link is busy")&&called.size()==2);
    LINK_CHECK(flock(lock.get(),LOCK_UN)==0);
    w.deactivate();LINK_CHECK(wait([&]{return w.canSwitch();})&&enter(w));
    LINK_CHECK(sync->isChecked()&&sync->isEnabled()&&add->isEnabled()&&w.message().contains("could not be verified")&&quiet(650)&&called.size()==2);
    LINK_CHECK(bytes(secondMarker)==marker(work)&&bytes(damaged)=="owned invalid marker");
  }
  qInfo()<<"PASS ambiguous, duplicate, unavailable and corrupt links preserve local actor and exact markers; no provider call for blocked links";
  return true;
}
#undef LINK_CHECK
#define PRIOR_CHECK(expr) do { if (!(expr)) { qCritical() << "Prior marker check failed at" << __LINE__ << #expr; return false; } } while(false)
inline bool priorMarkerWindowTest(const QString &root) {
  const auto data=root+"/prior-marker-window";
  PRIOR_CHECK(QDir().mkdir(data) && chmod(QFile::encodeName(data).constData(),0700)==0);
  PRIOR_CHECK(qputenv("XDG_DATA_HOME",QFile::encodeName(data)));
  const auto vaultRoot=data+"/mypass", personal=vaultRoot+"/personal";
  PRIOR_CHECK(QDir().mkdir(vaultRoot) && chmod(QFile::encodeName(vaultRoot).constData(),0700)==0);
  PRIOR_CHECK(QDir().mkdir(personal) && chmod(QFile::encodeName(personal).constData(),0700)==0);
  const QByteArray marker=QByteArray(16,'x')+QByteArray(64,'a');
  { QFile file(personal+"/centeral"); PRIOR_CHECK(file.open(QIODevice::WriteOnly|QIODevice::NewOnly));
    PRIOR_CHECK(file.setPermissions(QFileDevice::ReadOwner|QFileDevice::WriteOwner));
    PRIOR_CHECK(file.write(marker)==marker.size()); }
  auto unchanged=[&] { QFile file(personal+"/centeral"); return file.open(QIODevice::ReadOnly)&&file.readAll()==marker&&
    !QFile::exists(personal+"/vault.mypass")&&!QFile::exists(personal+"/origin")&&!QFile::exists(personal+"/desktop-owner.lock"); };
  auto wait = [](auto predicate) {
    QElapsedTimer timer; timer.start();
    do { QCoreApplication::processEvents(); QThread::msleep(3); }
    while (!predicate() && timer.elapsed()<20000);
    return predicate();
  };
  VaultShell shell; shell.resize(900,520);shell.show();
  PRIOR_CHECK(wait([&]{return shell.fixtureReady();}));
  PRIOR_CHECK(shell.fixtureCatalogState().vaults.isEmpty());
  PRIOR_CHECK(!shell.fixtureWindow());
  auto *banner=shell.findChild<QLabel *>("vaultRegistryStatus");
  auto *create=shell.findChild<QPushButton *>("createVault");
  PRIOR_CHECK(banner && banner->isVisible() && banner->text().contains("Restore"));
  PRIOR_CHECK(create && create->isVisible() && create->isEnabled() && create->text().contains("another"));
  PRIOR_CHECK(unchanged());
  create->click();
  PRIOR_CHECK(shell.fixtureWindow() && shell.fixtureSlot().startsWith("vault-") && shell.fixtureWindow()->isCreating());
  PRIOR_CHECK(VaultDir(shell.fixtureSlot()).inspect()==Presence::Absent && unchanged());
  std::fprintf(stderr,"PASS actual empty registry prior marker recovery gate and explicit alternate form\n");
  return true;
}
#undef PRIOR_CHECK
}
// Private standalone fixture only. It never uses the real user's data root,
// runtime, session keyring or browser. Seed and verify are separate processes
// around the actual unified foreground import command.
static bool portableNativeFixture(bool verify,bool serve=false,bool editOnly=false){
  using namespace mp;
  auto fail=[](const char *stage){std::fprintf(stderr,"Portable native fixture stage failed: %s\n",stage);return false;};
  if(qgetenv("MYPASS_TEST_PORTABLE_NATIVE")!="1")return fail("fixture opt-in");
  const auto base=qEnvironmentVariable("XDG_DATA_HOME"),runtime=qEnvironmentVariable("XDG_RUNTIME_DIR");
  QFileInfo data(base),run(runtime);struct stat ds{},rs{};
  if(!data.isAbsolute()||!run.isAbsolute()||data.isSymLink()||run.isSymLink()||!data.isDir()||!run.isDir())return fail("private path type");
  if(data.dir().absolutePath()!=run.dir().absolutePath()||!data.dir().dirName().startsWith("mypass-check.")||data.fileName()!="data"||run.fileName()!="runtime")return fail("private sibling path naming");
  if(lstat(QFile::encodeName(base).constData(),&ds)||lstat(QFile::encodeName(runtime).constData(),&rs)||ds.st_uid!=getuid()||rs.st_uid!=getuid()||(ds.st_mode&077)||(rs.st_mode&077))return fail("private directory owner/mode");
  if(QFileInfo::exists(base+"/mypass")!=verify)return fail("synthetic vault fixture presence");
  // The actual production preference is turned off solely for this private
  // fixture; do not save or resume any session key during TTY/browser tests.
  const QByteArray vaultPath=QFile::encodeName(base)+"/mypass/personal/vault.mypass";
  QSettings prefs("ItsMeSamey","MyPass");prefs.setValue("resume/stay/"+QString::fromLatin1(QCryptographicHash::hash(vaultPath,QCryptographicHash::Sha256).toHex()),false);prefs.sync();
  if(prefs.status()!=QSettings::NoError)return fail("synthetic resume preference");
  VaultShell::fixtureUseInstalledRegistry();
  auto wait=[](auto predicate,int timeout=20000){QElapsedTimer clock;clock.start();do{QCoreApplication::processEvents();QThread::msleep(3);}while(!predicate()&&clock.elapsed()<timeout);return predicate();};
  VaultShell shell;shell.resize(900,520);shell.show();QApplication::setActiveWindow(&shell);
  if(!wait([&]{return shell.fixtureReady()&&shell.fixtureWindow();}))return fail("registry catalog/window");
  auto *window=shell.fixtureWindow();auto *pass=window->findChild<QLineEdit*>("password");
  auto *confirm=window->findChild<QLineEdit*>("confirmation");auto *enter=window->findChild<QPushButton*>("enter");
  if(!pass||!confirm||!enter||!pass->isVisible()||confirm->isVisible()==verify)return fail("password form mode");
  pass->setText("synthetic-native-import-password");if(!verify)confirm->setText("synthetic-native-import-password");enter->click();
  auto *tree=window->findChild<QTreeWidget*>();
  if(!tree||!wait([&]{return window->settled()&&!pass->isVisible()&&shell.fixtureReady();}))return fail("vault create/unlock/registry receipt");
  if(!verify){
    auto *add=window->findChild<QPushButton*>("newLogin");if(!add||!add->isEnabled())return fail("ordinary login action");
    QTimer::singleShot(0,window,[]{
      auto dialog=qobject_cast<QDialog*>(QApplication::activeModalWidget());if(!dialog)return;
      for(auto pair:std::array<std::pair<const char*,const char*>,4>{{{"loginTitle","ordinary"},{"loginOrigin","https://login.example.test/signin"},{"loginUsername","ordinary-user"},{"loginPassword","ordinary-secret"}}}){
        auto field=dialog->findChild<QLineEdit*>(pair.first);if(!field){dialog->reject();return;}field->setText(QString::fromLatin1(pair.second));
      }
      if(auto buttons=dialog->findChild<QDialogButtonBox*>()){if(auto ok=buttons->button(QDialogButtonBox::Save)){ok->click();return;}if(auto ok=buttons->button(QDialogButtonBox::Ok)){ok->click();return;}}
      dialog->reject();
    });
    add->click();if(!wait([&]{return window->settled()&&tree->topLevelItemCount()==1;}))return fail("ordinary login commit/list");
    window->deactivate();return wait([&]{return window->canSwitch();})||fail("seed retirement");
  }
  if(tree->topLevelItemCount()!=2)return fail("imported and ordinary list count");
  if(editOnly){
    auto *types=window->findChild<QComboBox*>("types");auto *edit=window->findChild<QPushButton*>("edit");
    if(!types||!edit)return fail("category/edit controls");
    types->setCurrentIndex(1);if(tree->topLevelItem(0)->isHidden()||tree->topLevelItem(1)->isHidden())return fail("ordinary and imported login category");
    auto select=[&](const QString &title){
      for(int i=0;i<tree->topLevelItemCount();++i){auto row=tree->topLevelItem(i);
        if(row->text(0)==title){tree->setCurrentItem(row);return row->text(1)=="Login";}}
      return false;
    };
    auto contents=[&]{QFile f(QString::fromUtf8(vaultPath));return f.open(QIODevice::ReadOnly)?f.readAll():QByteArray();};
    const auto before=contents();struct stat beforeStat{},afterStat{};
    if(before.isEmpty()||stat(vaultPath.constData(),&beforeStat))return fail("owned ciphertext receipt");
    auto perform=[&](const QString &title,const QString &replacement,bool undo){
      if(!select(title)||!edit->isEnabled())return false;
      int phase=0;bool malformed=false;QTimer poll,timeout;timeout.setSingleShot(true);
      auto reject=[&]{
        std::fprintf(stderr,"Portable edit fixture timed out/rejected at phase %d\n",phase);
        malformed=true;poll.stop();
        // Only dialogs in this private synthetic VaultShell are retired.
        while(auto d=qobject_cast<QDialog*>(QApplication::activeModalWidget())){
          if(!shell.isAncestorOf(d))break;
          d->reject();
          if(QApplication::activeModalWidget()==d)break;
        }
        for(auto *d:shell.findChildren<QDialog*>())if(d->isVisible())d->reject();
      };
      auto queuedClick=[](QAbstractButton *button,QWidget *parent=nullptr){
        QPointer<QWidget> restore=parent;
        QTimer::singleShot(0,button,[button,restore]{button->click();if(restore)QApplication::setActiveWindow(restore);});
      };
      QObject::connect(&timeout,&QTimer::timeout,window,reject);timeout.start(15000);
      QObject::connect(&poll,&QTimer::timeout,window,[&]{
        auto *dialog=qobject_cast<QDialog*>(QApplication::activeModalWidget());if(!dialog)return;
        if(phase==0&&dialog->windowTitle()==title){
          auto combo=dialog->findChild<QComboBox*>();QPushButton *action=nullptr;
          for(auto *button:dialog->findChildren<QPushButton*>())if(button->accessibleName()==(undo?"Undo previous edit":"Edit selected field"))action=button;
          if(!combo||!action||combo->findText("Title")<0){reject();return;}
          combo->setCurrentIndex(combo->findText("Title"));phase=undo?1:2;std::fprintf(stderr,"Portable edit fixture detail selected\n");queuedClick(action);return;
        }
        if(phase==1&&undo&&dialog->windowTitle()=="Undo edit"){
          auto *box=qobject_cast<QMessageBox*>(dialog);if(!box||!box->button(QMessageBox::Yes)){reject();return;}
          phase=2;std::fprintf(stderr,"Portable edit fixture undo confirmed\n");queuedClick(box->button(QMessageBox::Yes));return;
        }
        if(phase==2&&dialog->windowTitle()=="Verify password"){
          auto *input=dialog->findChild<QLineEdit*>();auto *buttons=dialog->findChild<QDialogButtonBox*>();
          if(!input||!buttons||!buttons->button(QDialogButtonBox::Ok)){reject();return;}
          input->setText("synthetic-native-import-password");auto *parent=dialog->parentWidget();
          phase=undo?4:3;std::fprintf(stderr,"Portable edit fixture reprompt supplied\n");queuedClick(buttons->button(QDialogButtonBox::Ok),parent);return;
        }
        if(phase==3&&!undo&&dialog->windowTitle()=="Title"){
          auto *input=dialog->findChild<QLineEdit*>();auto *buttons=dialog->findChild<QDialogButtonBox*>();
          if(!input||!buttons||!buttons->button(QDialogButtonBox::Save)||input->text()!=title){reject();return;}
          input->setText(replacement);auto *parent=dialog->parentWidget();phase=4;
          std::fprintf(stderr,"Portable edit fixture editor save\n");queuedClick(buttons->button(QDialogButtonBox::Save),parent);return;
        }
      });
      QApplication::setActiveWindow(&shell);poll.start(20);edit->click();
      const bool complete=wait([&]{return malformed||(phase==4&&window->settled()&&!QApplication::activeModalWidget());},16000);
      poll.stop();timeout.stop();std::fprintf(stderr,"Portable edit fixture completion phase=%d complete=%d malformed=%d\n",phase,int(complete),int(malformed));return complete&&!malformed&&phase==4&&select(replacement);
    };
    const QString title="imported",changed="imported edited";
    if(!perform(title,title,false))return fail("native no-op modal");
    if(contents()!=before||stat(vaultPath.constData(),&afterStat)||beforeStat.st_ino!=afterStat.st_ino||
       beforeStat.st_mtim.tv_sec!=afterStat.st_mtim.tv_sec||beforeStat.st_mtim.tv_nsec!=afterStat.st_mtim.tv_nsec)return fail("native no-op wrote vault");
    if(!perform(title,changed,false)||contents()==before)return fail("native committed title");
    const auto revision=contents();
    if(!perform(changed,title,true)||contents()==revision||contents()==before)return fail("native append-only undo");
    if(QFileInfo::exists(QString::fromUtf8(vaultPath).section('/',0,-2)+"/pending"))return fail("native receipt sidecar not retired");
    std::fprintf(stderr,"PASS portable native category, original reprompt, exact no-op inode/bytes, committed edit and append-only undo\n");
    window->deactivate();return wait([&]{return window->canSwitch();});
  }
  if(serve){
    BrowserServer browser(shell);PasskeyServer passkeys(shell);
    QTimer poll;int approved=0;QObject::connect(&poll,&QTimer::timeout,window,[&]{
      auto dialog=qobject_cast<QDialog*>(QApplication::activeModalWidget());if(!dialog)return;
      if(dialog->objectName()!="portablePasskeyChooser"&&dialog->objectName()!="portableFillChooser")return;
      auto list=dialog->findChild<QListWidget*>();auto edit=dialog->findChild<QLineEdit*>();auto buttons=dialog->findChild<QDialogButtonBox*>();
      if(!list||!edit||!buttons){dialog->reject();return;}
      if(dialog->objectName()=="portableFillChooser"){
        for(int row=0;row<list->count();++row)if(list->item(row)->text().startsWith("imported")){list->setCurrentRow(row);break;}
        if(!list->currentItem()||!list->currentItem()->text().startsWith("imported")){dialog->reject();return;}
      }
      if(edit->isVisible())edit->setText("synthetic-native-import-password");
      auto ok=buttons->button(QDialogButtonBox::Ok);if(ok&&ok->isEnabled()){++approved;ok->click();QApplication::setActiveWindow(&shell);QTimer::singleShot(0,window,[&shell]{QApplication::setActiveWindow(&shell);});}
    });
    poll.start(20);QFile ready(runtime+"/portable-fixture-ready");
    if(!ready.open(QIODevice::WriteOnly|QIODevice::NewOnly))return false;ready.close();
    QTimer deadline;deadline.setSingleShot(true);QObject::connect(&deadline,&QTimer::timeout,&shell,[&]{qApp->quit();});deadline.start(90000);
    QTimer done;QObject::connect(&done,&QTimer::timeout,&shell,[&]{if(QFileInfo::exists(runtime+"/portable-fixture-done"))qApp->quit();});done.start(100);
    qApp->exec();window->deactivate();return approved>=2&&wait([&]{return window->canSwitch();});
  }
  // The actual actor/query and native choice dialog. No simulated actor reply.
  const BrowserFillRequest input{"https://login.example.test","01234567-89ab-4def-8012-3456789abcde","https://login.example.test/signin"};
  auto exercise=[&](const QString &title,bool reprompt,const QString &username,const QString &password){
    bool finished=false,accepted=false;QTimer poll;
    QObject::connect(&poll,&QTimer::timeout,window,[&]{
      auto dialog=qobject_cast<QDialog*>(QApplication::activeModalWidget());if(!dialog||dialog->objectName()!="portableFillChooser")return;
      auto list=dialog->findChild<QListWidget*>();auto edit=dialog->findChild<QLineEdit*>();auto buttons=dialog->findChild<QDialogButtonBox*>();
      if(!list||list->count()!=2||!edit||!buttons){std::fputs("Portable fill fixture choice count/shape failed\n",stderr);poll.stop();dialog->reject();return;}
      for(int row=0;row<list->count();++row)if(list->item(row)->text().startsWith(title)){list->setCurrentRow(row);break;}
      if(!list->currentItem()||!list->currentItem()->text().startsWith(title)||edit->isVisible()!=reprompt){std::fputs("Portable fill fixture selection/reprompt visibility failed\n",stderr);poll.stop();dialog->reject();return;}
      if(reprompt)edit->setText("synthetic-native-import-password");poll.stop();buttons->button(QDialogButtonBox::Ok)->click();QApplication::setActiveWindow(&shell);QTimer::singleShot(0,window,[&shell]{QApplication::setActiveWindow(&shell);});
    });
    QApplication::setActiveWindow(&shell);
    if(!window->offerNativeFill(input,[&](const QByteArray *bytes){
      if(bytes){const auto obj=QJsonDocument::fromJson(*bytes).object();accepted=obj.size()==2&&obj["username"]==username&&obj["password"]==password;}
      finished=true;
    }))return fail("native fill offer");
    poll.start(20);const bool complete=wait([&]{return finished;});poll.stop();
    if(!complete)window->finishNativeFill(nullptr);
    if(!complete||!accepted)std::fprintf(stderr,"Portable fill fixture callback: complete=%d accepted=%d\n",int(complete),int(accepted));
    return complete&&accepted;
  };
  const bool ordinary=exercise("ordinary",false,"ordinary-user","ordinary-secret");
  const bool imported=ordinary&&exercise("imported",true,"imported-user","imported-secret");
  std::fprintf(stderr,"Portable native fill verified: ordinary=%d imported=%d\n",int(ordinary),int(imported));
  bool passed=false,finished=false;
  if(imported){
    const BrowserPasskeyRequest pk{"https://login.example.test","example.test",QString::fromLatin1(QByteArray(32,'x').toBase64(QByteArray::Base64UrlEncoding|QByteArray::OmitTrailingEquals)),"01234567-89ab-4def-8012-3456789abcde",QJsonArray{"AQIDBA"}};
    QTimer poll;QObject::connect(&poll,&QTimer::timeout,window,[&]{
      auto dialog=qobject_cast<QDialog*>(QApplication::activeModalWidget());if(!dialog||dialog->objectName()!="portablePasskeyChooser")return;
      auto list=dialog->findChild<QListWidget*>();auto edit=dialog->findChild<QLineEdit*>();auto buttons=dialog->findChild<QDialogButtonBox*>();
      if(!list||list->count()!=1||!edit||!buttons){poll.stop();dialog->reject();return;}
      edit->setText("synthetic-native-import-password");poll.stop();buttons->button(QDialogButtonBox::Ok)->click();QApplication::setActiveWindow(&shell);QTimer::singleShot(0,window,[&shell]{QApplication::setActiveWindow(&shell);});
    });
    QApplication::setActiveWindow(&shell);
    if(window->offerPasskey(pk,[&](const QByteArray *bytes,bool unavailable){
      finished=true;if(!bytes||unavailable)return;
      const auto obj=QJsonDocument::fromJson(*bytes).object();if(!validPasskeyAssertion(pk,obj)||obj["credentialId"]!="AQIDBA"||obj["userHandle"]!="BQYH")return;
      const auto auth=passkeyBase64(obj["authenticatorData"].toString(),37,37),client=passkeyBase64(obj["clientDataJSON"].toString(),1,4096),signature=passkeyBase64(obj["signature"].toString(),1,80);
      if(!auth||!client||!signature)return;
      QByteArray message=*auth+QCryptographicHash::hash(*client,QCryptographicHash::Sha256);
      BIO *bio=BIO_new_file("/usr/share/mypass/bitwarden-fixture-public.pem","r");if(!bio)return;
      EVP_PKEY *key=PEM_read_bio_PUBKEY(bio,nullptr,nullptr,nullptr);BIO_free(bio);if(!key)return;
      EVP_MD_CTX *ctx=EVP_MD_CTX_new();
      if(ctx)passed=EVP_DigestVerifyInit(ctx,nullptr,EVP_sha256(),nullptr,key)==1&&
         EVP_DigestVerify(ctx,reinterpret_cast<const unsigned char*>(signature->constData()),size_t(signature->size()),
                          reinterpret_cast<const unsigned char*>(message.constData()),size_t(message.size()))==1;
      EVP_MD_CTX_free(ctx);EVP_PKEY_free(key);
    })){
      poll.start(20);const bool complete=wait([&]{return finished;});poll.stop();if(!complete)window->finishPasskey(nullptr);
    }
  }
  std::fprintf(stderr,"Portable native passkey verified: callback=%d signature=%d\n",int(finished),int(passed));
  window->deactivate();return ordinary&&imported&&finished&&passed&&wait([&]{return window->canSwitch();});
}
int main(int argc, char **argv) {
  QApplication app(argc, argv);
  if (app.platformName() != "offscreen")
    return 2;
  smallthingz::DesktopUi uiTheme(app);
  if(app.arguments().contains("--portable-seed")||app.arguments().contains("--portable-verify")||app.arguments().contains("--portable-serve")||app.arguments().contains("--portable-edit-only")){
    const bool serve=app.arguments().contains("--portable-serve"),editOnly=app.arguments().contains("--portable-edit-only");
    const bool ok=portableNativeFixture(serve||editOnly||app.arguments().contains("--portable-verify"),serve,editOnly);
    std::fprintf(stderr,"MYPASS private portable native fixture: %s\n",ok?"PASS":"FAIL");return ok?0:1;
  }
  QTemporaryDir temp(QDir::tempPath() + "/mypass-qt-XXXXXX");
  if (!temp.isValid())
    return 2;
  if (app.arguments().contains("--browser-chooser")) {
    const bool ui=mp::productPathTest(temp.path());
    std::fprintf(stderr,"MYPASS browser chooser linked UI: %s\n",ui?"PASS":"FAIL");
    return ui?0:1;
  }
  if (app.arguments().contains("--prior-marker")) {
    const bool prior=mp::priorMarkerWindowTest(temp.path());
    std::fprintf(stderr,"MYPASS prior marker: %s\n",prior?"PASS":"FAIL");
    return prior?0:1;
  }
  if (app.arguments().contains("--link-policy")) {
    const bool linked=mp::linkPolicyWindowTest(temp.path());
    std::fprintf(stderr,"MYPASS link policy: %s\n",linked?"PASS":"FAIL");
    return linked?0:1;
  }
  const bool core = mp::coreTest(temp.filePath("fixture.mypass").toUtf8());
  std::fprintf(stderr, "MYPASS linked core: %s\n", core ? "PASS" : "FAIL");
  const bool ui = mp::productPathTest(temp.path());
  std::fprintf(stderr, "MYPASS linked product UI: %s\n", ui ? "PASS" : "FAIL");
  // Focused real stale selection qualification; the default linked suite
  // still executes every independent fixture.
  if (app.arguments().contains("--stale-selection"))
    return core && ui ? 0 : 1;
  const bool identity = mp::boundIdentityTest(temp.path());
  std::fprintf(stderr, "MYPASS linked identity: %s\n", identity ? "PASS" : "FAIL");
  const bool onboarding = mp::onboardingTest(temp.path());
  std::fprintf(stderr, "MYPASS linked onboarding: %s\n", onboarding ? "PASS" : "FAIL");
  const bool seedOverflow = mp::seedOverflowTest();
  std::fprintf(stderr, "MYPASS seed overflow: %s\n", seedOverflow ? "PASS" : "FAIL");
  const bool codeReceipt = mp::totpReceiptWindowTest();
  std::fprintf(stderr, "MYPASS code receipt: %s\n", codeReceipt ? "PASS" : "FAIL");
  const bool codeClipboard = mp::totpClipboardTimerTest();
  std::fprintf(stderr, "MYPASS code clipboard: %s\n", codeClipboard ? "PASS" : "FAIL");
  const bool totp = mp::totpProductTest(temp.path());
  std::fprintf(stderr, "MYPASS linked authenticator: %s\n", totp ? "PASS" : "FAIL");
  const bool linkPolicy=mp::linkPolicyWindowTest(temp.path());
  std::fprintf(stderr,"MYPASS link policy: %s\n",linkPolicy?"PASS":"FAIL");
  const bool prior=mp::priorMarkerWindowTest(temp.path());
  std::fprintf(stderr,"MYPASS prior marker: %s\n",prior?"PASS":"FAIL");
  return core && ui && identity && onboarding && seedOverflow && codeReceipt && codeClipboard && totp && linkPolicy && prior ? 0 : 1;
}
