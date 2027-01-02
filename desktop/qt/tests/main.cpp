#include <QtTest/QTest>
#include <ctime>
#include <tuple>
#include <type_traits>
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
  const auto render=qEnvironmentVariable("MYPASS_LAYOUT_DIR");
  auto capture=[&](QWidget &view,QString name) {
    if (render.isEmpty()) return true;
    QCoreApplication::processEvents();
    return view.grab().save(render+"/"+name+".png");
  };
  auto xdg = QFile::encodeName(root + "/onboarding-data");
  ONBOARD_CHECK(QDir().mkdir(QString::fromLocal8Bit(xdg)));
  ONBOARD_CHECK(chmod(xdg.constData(),0700)==0 && qputenv("XDG_DATA_HOME",xdg));
  // This fixture exercises provider scheduling, not the host session keyring.
  // Keep real retirement warnings visible in the separate session tests.
  if (qEnvironmentVariableIsSet("MYPASS_TEST_CENTERAL")) {
    const auto path=VaultDir("personal").path();
    QSettings prefs("ItsMeSamey","MyPass");
    prefs.setValue("resume/stay/"+QString::fromLatin1(QCryptographicHash::hash(path,QCryptographicHash::Sha256).toHex()),false);
    prefs.sync();
    ONBOARD_CHECK(prefs.status()==QSettings::NoError);
  }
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
    auto add = w->findChild<QToolButton *>("newItem");
    auto settings = w->findChild<QToolButton *>("vaultSettings");
    auto failed=[&](const char *stage){
      std::fprintf(stderr,"Gate enter failure stage=%s create=%d settled=%d pw=%d confirm=%d submit=%d add=%d settings=%d passwordVisible=%d confirmVisible=%d addVisible=%d addEnabled=%d settingsVisible=%d settingsEnabled=%d messageLength=%lld\n",
        stage,int(create),int(w->settled()),int(bool(pw)),int(bool(confirm)),int(bool(submit)),int(bool(add)),int(bool(settings)),
        int(pw&&pw->isVisible()),int(confirm&&confirm->isVisible()),int(add&&add->isVisible()),int(add&&add->isEnabled()),
        int(settings&&settings->isVisible()),int(settings&&settings->isEnabled()),static_cast<long long>(w->message().size()));
      std::fflush(stderr);return false;
    };
    if (!settings || settings->isVisible() || !settings->menu()) return failed("settings-gate");
    if (!pw || !confirm || !submit || !add || !pw->isVisible() || add->isVisible() ||
        confirm->isVisible()!=create) return failed("initial-controls");
    auto pressEnter = [](QLineEdit *field) {
      QKeyEvent press(QEvent::KeyPress, Qt::Key_Return, Qt::NoModifier);
      QKeyEvent release(QEvent::KeyRelease, Qt::Key_Return, Qt::NoModifier);
      QApplication::sendEvent(field, &press);
      QApplication::sendEvent(field, &release);
    };
    QApplication::setActiveWindow(w->window());
    pw->setFocus(Qt::OtherFocusReason);
    if (!wait([&] { return pw->hasFocus(); })) return failed("password-focus");
    if(!fixtureSetMaster(pw,"synthetic-onboarding-password"))return failed("secure-password-input");
    QLineEdit *submitField=pw;
    if (create) {
      pressEnter(pw);
      if (!wait([&] { return confirm->hasFocus(); }) || !w->settled()) return failed("confirmation-focus");
      if(!fixtureSetMaster(confirm,"synthetic-onboarding-password"))return failed("secure-confirm-input");
      submitField=confirm;
    }
    auto *gateBar=w->findChild<QProgressBar*>("gateProgress");
    auto *gateScroll=w->findChild<QScrollArea*>("vaultGateScroll");
    auto *form=gateBar?gateBar->parentWidget():nullptr;
    if(!gateBar||!gateScroll||!form||!form->layout()||!gateScroll->isVisible()||
       gateBar->isVisible()||form->layout()->indexOf(gateBar)!=-1)return failed("gate-overlay-admission");
    auto gateGeometry=[&]{
      w->layout()->activate();form->layout()->activate();
      auto *scroll=gateScroll->verticalScrollBar();
      return std::tuple(w->window()->geometry(),w->geometry(),w->sizeHint(),w->minimumSizeHint(),
                        gateScroll->geometry(),gateScroll->viewport()->geometry(),form->geometry(),
                        form->sizeHint(),form->minimumSizeHint(),pw->geometry(),confirm->geometry(),
                        submit->geometry(),scroll->value(),scroll->minimum(),scroll->maximum());
    };
    const auto gateIdle=gateGeometry();
    QList<QPair<QWidget *,QRect>> gateActions;
    QWidget *actionsParent=nullptr;
    for(const char *name:{"vaultSelector","createVault","openExistingVault","switchVault"}){
      auto *action=w->window()->findChild<QWidget *>(QString::fromLatin1(name));
      if(action&&action->isVisible()&&form->isAncestorOf(action)){
        if(actionsParent&&actionsParent!=action->parentWidget())return failed("gate-actions-parent");
        actionsParent=action->parentWidget();
        gateActions.append({action,action->geometry()});
      }
    }
    const QRect actionsIdle=actionsParent?actionsParent->geometry():QRect{};
    const auto outer=w->window()->geometry();
    pressEnter(submitField);
    if(!gateBar->isVisible()||gateBar->height()!=3)return failed("gate-overlay-visibility");
    const auto gateActive=gateGeometry();
    if(actionsParent&&(!actionsParent->isVisible()||actionsParent->geometry()!=actionsIdle))return failed("gate-actions-row");
    for(const auto &entry:gateActions)
      if(!entry.first->isVisible()||entry.first->isEnabled()||entry.first->geometry()!=entry.second)return failed("gate-actions-state");
    if(gateActive!=gateIdle||gateBar->focusPolicy()!=Qt::NoFocus||!gateBar->testAttribute(Qt::WA_TransparentForMouseEvents)||
       gateBar->accessibleName()!=QStringLiteral("Opening vault")){
      auto report=[&](const char *phase,const auto &geometry){
        static constexpr const char *names[]={"outer","window","windowHint","windowMinHint","scroll","viewport","form","formHint","formMinHint","password","confirmation","submit","scrollValue","scrollMin","scrollMax"};
        std::size_t n=0;
        auto one=[&](const auto &value){
          using Value=std::decay_t<decltype(value)>;std::fprintf(stderr,"Gate geometry %s %s ",phase,names[n++]);
          if constexpr(std::is_same_v<Value,QRect>)std::fprintf(stderr,"%d,%d,%d,%d\n",value.x(),value.y(),value.width(),value.height());
          else if constexpr(std::is_same_v<Value,QSize>)std::fprintf(stderr,"%d,%d\n",value.width(),value.height());
          else std::fprintf(stderr,"%d\n",int(value));
        };
        std::apply([&](const auto &...value){(one(value),...);},geometry);
      };
      report("idle",gateIdle);report("active",gateActive);
      const auto bar=gateBar->geometry();
      std::fprintf(stderr,"Gate overlay active rect=%d,%d,%d,%d noFocus=%d transparent=%d openingName=%d\n",bar.x(),bar.y(),bar.width(),bar.height(),int(gateBar->focusPolicy()==Qt::NoFocus),int(gateBar->testAttribute(Qt::WA_TransparentForMouseEvents)),int(gateBar->accessibleName()==QStringLiteral("Opening vault")));
      return failed("gate-overlay-geometry");
    }
    const bool entered=wait([&] { return w->settled() && add->isEnabled() && add->isVisible() && settings->isVisible() && settings->isEnabled(); });
    if(!entered)return failed("enter-settled");
    if(gateBar->isVisible()||w->window()->geometry()!=outer){
      const auto next=w->window()->geometry();
      std::fprintf(stderr,"Gate completion geometry before=%d,%d,%d,%d after=%d,%d,%d,%d barVisible=%d\n",outer.x(),outer.y(),outer.width(),outer.height(),next.x(),next.y(),next.width(),next.height(),int(gateBar->isVisible()));
      return failed("gate-completion-geometry");
    }
    return true;
  };
  // A late provider must be discoverable without restarting or creating a local vault.
  {
    const auto helper=root+"/discovery";
    ONBOARD_CHECK(QDir().mkdir(helper));
    Window w(std::make_unique<VaultDir>("personal"),true);
    w.fixtureHelperDir(helper);
    w.show();
    auto *retry=w.findChild<QPushButton*>("checkMySync");
    auto *pw=w.findChild<QLineEdit*>("password");
    auto *confirmation=w.findChild<QLineEdit*>("confirmation");
    ONBOARD_CHECK(retry && pw && confirmation);
    ONBOARD_CHECK(wait([&]{return retry->isVisible() && retry->isEnabled();}));
    ONBOARD_CHECK(confirmation->isVisible());
    retry->click();
    ONBOARD_CHECK(wait([&]{return retry->isEnabled() && w.message().contains("Check MySync");}));
    ONBOARD_CHECK(confirmation->isVisible() && VaultDir("personal").inspect()==Presence::Absent);
    QFile command(helper+"/mypass");
    const auto script=QByteArray("#!/bin/sh\ntest \"$*\" = \"sync --discover\" && echo ")+QByteArray(64,'a')+"\n";
    ONBOARD_CHECK(command.open(QIODevice::WriteOnly|QIODevice::NewOnly) &&
                  command.write(script)==script.size() && fchmod(command.handle(),0700)==0);
    command.close();
    ONBOARD_CHECK(fixtureSetMaster(pw,"synthetic draft"));
    retry->click();
    ONBOARD_CHECK(fixtureMasterEquals(pw,"synthetic draft") && confirmation->isVisible() && retry->isEnabled());
    fixtureClearMaster(pw);
    retry->click();
    ONBOARD_CHECK(wait([&]{return !retry->isVisible() && !confirmation->isVisible();}));
    ONBOARD_CHECK(w.message().isEmpty() && pw->isVisible() && pw->text().isEmpty() && VaultDir("personal").inspect()==Presence::Absent);
  }
  QByteArray second;
  {
    VaultShell shell; shell.resize(900,520); shell.show();
    auto *loading=shell.findChild<QProgressBar*>("vaultRegistryProgress");
    ONBOARD_CHECK(loading && loading->isVisible() && !shell.fixtureWindow());
    ONBOARD_CHECK(wait([&]{return shell.fixtureReady();}));
    ONBOARD_CHECK(!loading->isVisible());
    ONBOARD_CHECK(shell.fixtureCatalogState().vaults.isEmpty() && shell.fixtureWindow());
    ONBOARD_CHECK(!shell.findChild<QComboBox *>("vaultSelector")->isVisible());
    ONBOARD_CHECK(!shell.findChild<QPushButton *>("createVault")->isVisible());
    auto *first = shell.fixtureWindow()->findChild<QLineEdit *>("password");
    ONBOARD_CHECK(first && first->isVisible() && shell.fixtureWindow()->isCreating());
    QCoreApplication::processEvents();
    ONBOARD_CHECK(qAbs(first->mapTo(&shell,first->rect().center()).y()-shell.rect().center().y()) < shell.height()/5);
    ONBOARD_CHECK(qAbs(first->mapTo(&shell, first->rect().center()).x()-shell.rect().center().x())<4);
    auto *scroll = shell.findChild<QScrollArea *>("vaultGateScroll");
    auto *confirm = shell.findChild<QLineEdit *>("confirmation");
    ONBOARD_CHECK(scroll && confirm && !first->accessibleName().isEmpty() &&
                  !confirm->accessibleName().isEmpty());
    shell.resize(360,520);
    ONBOARD_CHECK(capture(shell,"setup"));
    shell.resize(360,220);
    ONBOARD_CHECK(wait([&]{return scroll->verticalScrollBar()->maximum()>0;}));
    QApplication::setActiveWindow(&shell);
    first->setFocus();
    ONBOARD_CHECK(wait([&]{return first->hasFocus();}));
    for (int n=0; n<6 && !confirm->hasFocus(); ++n) {
      auto *focused = QApplication::focusWidget();
      ONBOARD_CHECK(focused && shell.isAncestorOf(focused));
      QKeyEvent tab(QEvent::KeyPress,Qt::Key_Tab,Qt::NoModifier);
      QApplication::sendEvent(focused,&tab);
      QCoreApplication::processEvents();
    }
    ONBOARD_CHECK(confirm->hasFocus());
    ONBOARD_CHECK(scroll->viewport()->rect().contains(confirm->mapTo(scroll->viewport(),confirm->rect().center())));
    shell.resize(900,520);
    first->setFocus();
    QCoreApplication::processEvents();
    ONBOARD_CHECK(shell.fixtureSlot()=="personal" && VaultDir("personal").inspect()==Presence::Absent);
    ONBOARD_CHECK(enter(shell.fixtureWindow(),true));
    ONBOARD_CHECK(wait([&]{return shell.fixtureReady() && shell.fixtureCatalogState().selected=="personal";}));
    ONBOARD_CHECK(shell.fixtureWindow()->fixtureBootUntilExplicitLock());
    ONBOARD_CHECK(wait([&]{return shell.fixtureWindow()->canSwitch();}));
    ONBOARD_CHECK(!shell.fixtureWindow()->findChild<QTreeWidget *>()->isVisible());
    auto *w = shell.fixtureWindow();
    auto *settings = w->findChild<QToolButton *>("vaultSettings");
    auto *pw = w->findChild<QLineEdit *>("password");
    ONBOARD_CHECK(settings && !settings->isVisible() && pw && pw->isVisible());
    QApplication::setActiveWindow(&shell);
    ONBOARD_CHECK(w->fixtureBootMissFocus()&&QApplication::focusWidget()==pw);
    QTest::keyClicks(QApplication::focusWidget(),"synthetic-focus");
    ONBOARD_CHECK(fixtureMasterEquals(pw,"synthetic-focus")&&pw->text()==QString(15,QChar(0x2022)));
    fixtureClearMaster(pw);
    std::fputs("MYPASS_ACTUAL_BOOT_MISS_PASSWORD_FOCUS_PASS\n",stderr);
    w->fixtureHelperDir(root);
    ONBOARD_CHECK(enter(w,false));
    ONBOARD_CHECK(shell.fixtureReady());
    if (!render.isEmpty()) {
      shell.resize(420,520);
      ONBOARD_CHECK(capture(shell,"home"));
      auto *picker=shell.findChild<QComboBox*>("types");
      ONBOARD_CHECK(picker && picker->isVisible() &&
                    picker->width()>=picker->fontMetrics().horizontalAdvance(picker->currentText())+40);
      QEventLoop idleLoop;
      QTimer::singleShot(500,&idleLoop,&QEventLoop::quit);
      idleLoop.exec();
      const auto cpu=std::clock();
      QTimer::singleShot(1000,&idleLoop,&QEventLoop::quit);
      idleLoop.exec();
      std::fprintf(stderr,"Idle process CPU %.3f ms per second\n",1000.*(std::clock()-cpu)/CLOCKS_PER_SEC);
      shell.resize(900,520);
    }
    auto *login = w->findChild<QPushButton *>("newLogin");
    auto *plus = w->findChild<QToolButton *>("newItem");
    ONBOARD_CHECK(login && !login->isVisible() && login->isEnabled() && plus && plus->menu());
    const QSize initial = shell.size();
    for (int width : {480, 960, 2560, 520}) {
      shell.resize(width, 540);
      QCoreApplication::processEvents();
      ONBOARD_CHECK(plus->isVisible() && plus->isEnabled());
      auto list=w->findChild<QWidget *>("listPane");
      auto detail=w->findChild<QWidget *>("detailColumn");
      ONBOARD_CHECK(list && detail && list->isVisible() && detail->isVisible()==(width>=960));
      auto header=w->findChild<QWidget *>("vaultHeader");
      ONBOARD_CHECK(header && header->isAncestorOf(plus));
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
    auto *syncNow = settings->menu()->findChild<QAction *>("syncNow");
    ONBOARD_CHECK(syncNow && !syncNow->isVisible() && !syncNow->isEnabled());
    auto denied = [&] {
      QApplication::setActiveWindow(&shell);
      sync->trigger();
      const bool settled=wait([&]{return w->settled();});
      if(!w->message().contains("MySync")) std::fprintf(stderr,"Fixture sync unavailable: enabled=%d settled=%d checked=%d visible=%d status=%s\n",
        sync->isEnabled(),settled,sync->isChecked(),pw->isVisible(),qPrintable(w->message()));
      return settled && !QApplication::activeModalWidget() &&
             !sync->isChecked() && !pw->isVisible() && pw->text().isEmpty() &&
             w->message().contains("MySync");
    };
    ONBOARD_CHECK(denied());
    auto helper = [&](QString name, QByteArray script) {
      QFile file(root + "/" + name);
      return file.open(QIODevice::WriteOnly) && file.write("#!/bin/sh\n") == 10 &&
             file.write(script) == script.size() && fchmod(file.handle(), 0700) == 0;
    };
    ONBOARD_CHECK(helper("mysync", "echo invalid") && denied());
    const QByteArray account(64, 'a');
    ONBOARD_CHECK(helper("mysync", "test \"$*\" = \"kv --identity\" && echo " + account));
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
      ONBOARD_CHECK(helper("mysync",
        R"(echo x >> "$XDG_DATA_HOME/../checked" && echo )" + QByteArray(64,'b')));
      QFileInfo checked(root + "/checked");
      checked.setCaching(false);
      ONBOARD_CHECK(enter(w,false));
      ONBOARD_CHECK(wait([&]{return w->settled() && checked.size() == 2;}) &&
                    w->message().contains("Sync pending"));
      ONBOARD_CHECK(syncNow->isVisible() && syncNow->isEnabled());
      // A provider hint is deferred until the inline draft is canceled.
      auto *draft=startForm(*w,w->findChild<QPushButton *>("new"));
      ONBOARD_CHECK(draft && draft->findChild<QLineEdit*>("noteTitle"));
      ONBOARD_CHECK(signal.open(QIODevice::Append) && signal.write("x")==1);
      signal.close();
      ONBOARD_CHECK(wait([&]{return w->fixtureSyncDeferred();}));
      QElapsedTimer parked;parked.start();
      ONBOARD_CHECK(wait([&]{return parked.elapsed()>=750;}) &&
                    w->fixtureSyncDeferred() && checked.size()==2 && nativeForm(*w)==draft);
      ONBOARD_CHECK(formClick(draft,QDialogButtonBox::Cancel));
      ONBOARD_CHECK(wait([&]{return w->settled() && checked.size() == 4;}));
      w->deactivate();
      ONBOARD_CHECK(wait([&]{return w->canSwitch();}));
      ONBOARD_CHECK(signal.open(QIODevice::Append) && signal.write("x") == 1);
      signal.close();
      QElapsedTimer quiet; quiet.start();
      ONBOARD_CHECK(wait([&]{return quiet.elapsed() > 500;}) && checked.size()==4);
      ONBOARD_CHECK(!settings->isVisible() && enter(w,false));
      ONBOARD_CHECK(wait([&]{return w->settled() && checked.size() == 6;}));
      auto *syncProgress=w->findChild<QProgressBar*>("syncProgress");
      ONBOARD_CHECK(syncProgress && !syncProgress->isVisible());
      auto *syncTree=w->findChild<QTreeWidget*>();
      auto *syncBody=w->findChild<QWidget*>("vaultBody");
      auto *syncHeading=w->findChild<QWidget*>("vaultHeader");
      ONBOARD_CHECK(syncTree && syncBody && syncHeading && syncTree->isVisible() &&
                    syncTree->isEnabled() && syncTree->viewport()->isVisible());
      QApplication::setActiveWindow(&shell);
      syncTree->setFocus(Qt::OtherFocusReason);
      ONBOARD_CHECK(wait([&]{return QApplication::focusWidget()==syncTree;}));
      auto syncGeometry=[&]{
        static_cast<QWidget&>(shell).layout()->activate();w->layout()->activate();
        return std::tuple(shell.geometry(),shell.sizeHint(),shell.minimumSizeHint(),
                          shell.minimumSize(),w->geometry(),w->sizeHint(),w->minimumSizeHint(),
                          w->layout()->sizeHint(),w->layout()->minimumSize(),
                          syncHeading->geometry(),syncBody->geometry(),syncTree->geometry(),
                          syncTree->viewport()->geometry(),syncTree->verticalScrollBar()->value(),
                          syncTree->verticalScrollBar()->maximum(),QApplication::focusWidget());
      };
      auto reportSyncGeometry=[&](const char *phase,const auto &geometry){
        static constexpr const char *names[]={"shell","shellHint","shellMinHint","shellMin",
          "window","windowHint","windowMinHint","layoutHint","layoutMin","heading","body",
          "tree","viewport","scrollValue","scrollMax","focus"};
        std::size_t index=0;
        auto report=[&](const auto &value){
          using Value=std::decay_t<decltype(value)>;
          std::fprintf(stderr,"Sync geometry %s %s ",phase,names[index++]);
          if constexpr(std::is_same_v<Value,QRect>)
            std::fprintf(stderr,"%d,%d,%d,%d\n",value.x(),value.y(),value.width(),value.height());
          else if constexpr(std::is_same_v<Value,QSize>)
            std::fprintf(stderr,"%d,%d\n",value.width(),value.height());
          else if constexpr(std::is_same_v<Value,QWidget*>)
            std::fprintf(stderr,"none=%d tree=%d\n",int(value==nullptr),int(value==syncTree));
          else std::fprintf(stderr,"%d\n",int(value));
        };
        std::apply([&](const auto &...value){(report(value),...);},geometry);
        auto *last=w->layout()->itemAt(w->layout()->count()-1);
        auto *label=last?qobject_cast<QLabel*>(last->widget()):nullptr;
        const auto bar=syncProgress->geometry(),anchor=syncHeading->geometry();
        std::fprintf(stderr,"Sync overlay %s bar=%d,%d,%d,%d heading=%d,%d,%d,%d parent=%d visible=%d noFocus=%d transparent=%d focusTree=%d\n",
          phase,bar.x(),bar.y(),bar.width(),bar.height(),anchor.x(),anchor.y(),anchor.width(),anchor.height(),
          int(syncProgress->parentWidget()==w),int(syncProgress->isVisible()),int(syncProgress->focusPolicy()==Qt::NoFocus),
          int(syncProgress->testAttribute(Qt::WA_TransparentForMouseEvents)),int(QApplication::focusWidget()==syncTree));
        std::fprintf(stderr,"Sync status %s label=%d messageLength=%lld\n",phase,int(bool(label)),static_cast<long long>(w->message().size()));
        if(label){
          const auto rect=label->geometry();const auto hint=label->sizeHint(),min=label->minimumSizeHint();
          std::fprintf(stderr,"Sync status geometry %s rect=%d,%d,%d,%d hint=%d,%d min=%d,%d visible=%d wrap=%d\n",
            phase,rect.x(),rect.y(),rect.width(),rect.height(),hint.width(),hint.height(),min.width(),min.height(),
            int(label->isVisible()),int(label->wordWrap()));
        }
        std::fflush(stderr);
      };
      const auto idleGeometry=syncGeometry();
      reportSyncGeometry("idle",idleGeometry);
      ONBOARD_CHECK(w->layout()->indexOf(syncProgress)==-1);
      QElapsedTimer feedback;feedback.start();
      syncNow->trigger();
      ONBOARD_CHECK(syncProgress->isVisible() && !syncNow->isEnabled());
      const auto activeGeometry=syncGeometry();
      reportSyncGeometry("active",activeGeometry);
      ONBOARD_CHECK(activeGeometry==idleGeometry &&
                    syncProgress->height()==3 &&
                    syncProgress->geometry().top()==syncHeading->geometry().bottom()+1 &&
                    syncProgress->geometry().width()==syncHeading->width() &&
                    syncProgress->focusPolicy()==Qt::NoFocus &&
                    syncProgress->testAttribute(Qt::WA_TransparentForMouseEvents));
      std::fprintf(stderr,"Manual sync feedback visible in %lld us\n",static_cast<long long>(feedback.nsecsElapsed()/1000));
      ONBOARD_CHECK(wait([&]{return w->settled() && checked.size()==8;}) && !syncProgress->isVisible());
      const auto settledGeometry=syncGeometry();
      reportSyncGeometry("settled",settledGeometry);
      ONBOARD_CHECK(settledGeometry==idleGeometry);
      sync->trigger();
      ONBOARD_CHECK(wait([&]{return w->settled();}));
      if (sync->isChecked() || !w->message().isEmpty())
        std::fprintf(stderr,"Unlink check enabled=%d checked=%d message=%s\n",sync->isEnabled(),sync->isChecked(),qPrintable(w->message()));
      ONBOARD_CHECK(!sync->isChecked() && w->message().isEmpty());
    }
    ONBOARD_CHECK(helper("mysync", "echo invalid") && denied());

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
    auto *cancelCreate=shell.findChild<QPushButton *>("openExistingVault");
    ONBOARD_CHECK(cancelCreate&&cancelCreate->isVisible()&&cancelCreate->isEnabled());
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
    auto *cancel=shell.findChild<QPushButton *>("openExistingVault");
    auto *picker=shell.findChild<QComboBox *>("vaultSelector");
    QApplication::setActiveWindow(&shell);
    switcher->click();
    ONBOARD_CHECK(picker && picker->isVisible() && picker->hasFocus());
    shell.resize(360,520);
    ONBOARD_CHECK(capture(shell,"switch"));
    ONBOARD_CHECK(cancel && cancel->isVisible() && cancel->text()=="Cancel");
    cancel->click();
    ONBOARD_CHECK(!picker->isVisible() && switcher->hasFocus());
    ONBOARD_CHECK(shell.fixtureWindow()==previous && shell.fixtureSlot()==second && shell.fixtureReady());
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
    shell.resize(360,520);
    QCoreApplication::processEvents();
    auto *selector = shell.findChild<QComboBox *>("vaultSelector");
    auto *create = shell.findChild<QPushButton *>("createVault");
    ONBOARD_CHECK(selector && selector->isVisible() && selector->currentIndex()==-1);
    ONBOARD_CHECK(create && create->isVisible() && selector->geometry().bottom()<create->geometry().top());
    ONBOARD_CHECK(!shell.fixtureWindow());
  }
  ONBOARD_CHECK(QDir(dir).rename("synthetic-offline-slot",QString::fromLatin1(second)));
  {
    VaultShell shell; shell.resize(360,520); shell.show();
    ONBOARD_CHECK(wait([&]{return shell.fixtureReady() && shell.fixtureSlot()==second;}));
    auto *pick=shell.findChild<QComboBox*>("vaultSelector");
    auto *change=shell.findChild<QPushButton*>("switchVault");
    ONBOARD_CHECK(pick && change && change->isEnabled());
    change->click();
    const int personal=pick->findData(QByteArray("personal"));
    ONBOARD_CHECK(personal>=0 && pick->isVisible());
    pick->setCurrentIndex(personal);
    pick->activated(personal);
    ONBOARD_CHECK(shell.fixtureSlot()=="personal" && shell.fixtureCatalogState().selected==second);
    ONBOARD_CHECK(shell.fixtureWindow() && enter(shell.fixtureWindow(),false));
    ONBOARD_CHECK(wait([&]{return shell.fixtureReady() && shell.fixtureCatalogState().selected=="personal";}));
    ONBOARD_CHECK(shell.findChild<QTreeWidget*>()->topLevelItemCount()==0);
  }
  std::fprintf(stderr, "PASS real registry first-use, remembered unlock, explicit second vault, missing selection denial\n");
  return true;
}
// Isolated vault and the real unified CLI. No identity or sync calls.
inline bool lockedInboxTest(const QString &root) {
  ONBOARD_CHECK(qputenv("XDG_DATA_HOME", QFile::encodeName(root)));
  auto dir = std::make_unique<VaultDir>("work");
  const auto path = dir->path();
  const auto setting = "resume/stay/" + QString::fromLatin1(QCryptographicHash::hash(path, QCryptographicHash::Sha256).toHex());
  QSettings("ItsMeSamey", "MyPass").setValue(setting, false);
  Window w(std::move(dir), true);
#ifdef MYPASS_TEST_REGISTRY
  w.fixtureHelperDir(QFileInfo(QStringLiteral(MYPASS_TEST_REGISTRY)).absolutePath());
#endif
  w.show();
  auto button = [&](const char *id) { return w.findChild<QPushButton *>(id); };
  auto master = w.findChild<QLineEdit *>("password");
  auto deposit = button("depositLogin");
  auto tree = w.findChild<QTreeWidget *>();
  auto wait = [&] {
    QElapsedTimer t; t.start();
    do { QCoreApplication::processEvents(); QThread::msleep(3); }
    while (!w.settled() && t.elapsed() < 20000);
    return w.settled();
  };
  auto enterVault = [&] {
    if(!fixtureSetMaster(master,"synthetic-inbox-pass"))return false;
    button("enter")->click();
    return wait() && button("lock")->isVisible() && !deposit->isVisible();
  };
  ONBOARD_CHECK(wait() && deposit && !deposit->isVisible() && master && tree);
  ONBOARD_CHECK(fixtureSetMaster(w.findChild<QLineEdit *>("confirmation"),"synthetic-inbox-pass"));
  ONBOARD_CHECK(enterVault());
  button("lock")->click();
  ONBOARD_CHECK(wait() && enterVault() && tree->topLevelItemCount() == 0);
  button("lock")->click();
  ONBOARD_CHECK(wait() && deposit->isVisible() && deposit->isEnabled());
  auto contents = [&] {
    QFile f(QString::fromUtf8(path));
    return f.open(QIODevice::ReadOnly) ? f.readAll() : QByteArray();
  };
  const auto before = contents();
  ONBOARD_CHECK(!before.isEmpty());
  ONBOARD_CHECK(fixtureSetMaster(master,"never-send-this"));
  QApplication::setActiveWindow(&w);
  deposit->click();
  ONBOARD_CHECK(wait());
  auto dialog=qobject_cast<QDialog*>(QApplication::activeModalWidget());
  ONBOARD_CHECK(dialog && dialog->parentWidget()==&w && dialog->objectName()=="loginEditor" &&
                dialog->isVisible() && master->text().isEmpty());
  auto pass=dialog->findChild<QLineEdit*>("loginPassword");
  auto name=dialog->findChild<QLineEdit*>("loginTitle");
  auto site=dialog->findChild<QLineEdit*>("loginOrigin");
  auto user=dialog->findChild<QLineEdit*>("loginUsername");
  ONBOARD_CHECK(pass && pass->echoMode()==QLineEdit::Password && name && site && user);
  name->setText("Inbox fixture");
  site->setText("https://example.invalid");
  user->setText("fixture");
  pass->setText("synthetic-login-secret");
  ONBOARD_CHECK(formClick(dialog,QDialogButtonBox::Save));
  ONBOARD_CHECK(wait() && w.message().startsWith("Login saved.") && master->isVisible());
  ONBOARD_CHECK(!tree->isVisible() && before == contents());
  ONBOARD_CHECK(enterVault() && tree->topLevelItemCount() == 1);
  button("lock")->click();
  ONBOARD_CHECK(wait() && enterVault() && tree->topLevelItemCount() == 1);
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
  QFile fake(helper+"/mysync");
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
    if(!fixtureSetMaster(pw,QString::fromLatin1(pass)))return false;enter->click();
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
    auto form=startForm(w,add);
    LINK_CHECK(form);
    auto title=form->findChild<QLineEdit*>("noteTitle");
    auto body=form->findChild<QPlainTextEdit*>("noteBody");
    LINK_CHECK(title && body);
    title->setText("Local only fixture");body->setPlainText("synthetic note");
    LINK_CHECK(formClick(form,QDialogButtonBox::Save));
    LINK_CHECK(wait([&]{return w.settled()&&!nativeForm(w);})&&tree->topLevelItemCount()==1&&add->isEnabled()&&!called.exists());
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
static bool portableNativeFixture(bool verify,bool serve=false,bool editOnly=false,bool multiChoice=false){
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
  if(!editOnly)VaultShell::fixtureUseInstalledRegistry();
  auto wait=[](auto predicate,int timeout=20000){QElapsedTimer clock;clock.start();do{QCoreApplication::processEvents();QThread::msleep(3);}while(!predicate()&&clock.elapsed()<timeout);return predicate();};
  VaultShell shell;shell.resize(900,520);shell.show();QApplication::setActiveWindow(&shell);
  if(!wait([&]{return shell.fixtureReady()&&shell.fixtureWindow();}))return fail("registry catalog/window");
  auto *window=shell.fixtureWindow();auto *pass=window->findChild<QLineEdit*>("password");
  auto *confirm=window->findChild<QLineEdit*>("confirmation");auto *enter=window->findChild<QPushButton*>("enter");
  if(!pass||!confirm||!enter||!pass->isVisible()||confirm->isVisible()==verify)return fail("password form mode");
  if(!fixtureSetMaster(pass,"synthetic-native-import-password")||(!verify&&!fixtureSetMaster(confirm,"synthetic-native-import-password")))return false;enter->click();
  auto *tree=window->findChild<QTreeWidget*>();
  if(!tree||!wait([&]{return window->settled()&&!pass->isVisible()&&shell.fixtureReady();}))return fail("vault create/unlock/registry receipt");
  if(!verify){
    auto *add=window->findChild<QPushButton*>("newLogin");if(!add||!add->isEnabled())return fail("ordinary login action");
    auto form=startForm(*window,add);
    if(!form)return fail("ordinary inline login form");
    for(auto pair:std::array<std::pair<const char*,const char*>,3>{{{"loginOrigin","https://login.example.test/signin"},{"loginUsername","ordinary-user"},{"loginPassword","ordinary-secret"}}}){
      auto field=form->findChild<QLineEdit*>(pair.first);if(!field)return fail("ordinary form fields");field->setText(QString::fromLatin1(pair.second));
    }
    if(!formClick(form,QDialogButtonBox::Save)||!wait([&]{return window->settled()&&!nativeForm(*window)&&tree->topLevelItemCount()==1;}))
      return fail("ordinary login commit/list");
    window->deactivate();return wait([&]{return window->canSwitch();})||fail("seed retirement");
  }
  if(tree->topLevelItemCount()!=(serve?3:2))return fail("imported, ordinary and exact registered list count");
  if(editOnly){
#ifdef MYPASS_TEST_REGISTRY
    window->fixtureHelperDir(QFileInfo(QStringLiteral(MYPASS_TEST_REGISTRY)).absolutePath());
#endif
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
    const QByteArray proof="synthetic-native-import-password";
    const QString title="imported",changed="imported edited",note="synthetic private note";
    auto unchanged=[&](const QByteArray &bytes,const struct stat &prior){
      return contents()==bytes&&!stat(vaultPath.constData(),&afterStat)&&prior.st_ino==afterStat.st_ino&&
        prior.st_mtim.tv_sec==afterStat.st_mtim.tv_sec&&prior.st_mtim.tv_nsec==afterStat.st_mtim.tv_nsec&&
        !QFileInfo::exists(QString::fromUtf8(vaultPath).section('/',0,-2)+"/pending");
    };
    auto editor=[&]()->QWidget*{
      for(auto *panel:window->findChildren<QWidget*>("portableEditor"))if(panel->isVisible())return panel;
      return nullptr;
    };
    auto obsolete=[](QString text){
      text.remove('&');text=text.trimmed().toLower();
      return text=="view details"||text=="edit selected field"||text.startsWith("undo");
    };
    enum Action {RejectProof,Cancel,Noop,Change,Verify};
    auto perform=[&](Action action){
      const bool updated=action==Verify;
      const auto name=updated?changed:title;
      if(!select(name)||!wait([&]{return window->settled();})||!edit->isEnabled()||
         QApplication::activeModalWidget()||editor())return false;
      auto *details=window->findChild<QWidget*>("portableDetails");
      if(!details||!details->isVisible())return false;
      for(auto *button:window->findChildren<QAbstractButton*>())
        if(button->isVisible()&&(obsolete(button->text())||obsolete(button->accessibleName())))return false;
      for(auto *menu:window->findChildren<QMenu*>())
        for(auto *item:menu->actions())if(item->isVisible()&&obsolete(item->text()))return false;
      bool prompted=false,saving=false,confirmed=false,malformed=false;
      QTimer poll;
      QObject::connect(&poll,&QTimer::timeout,window,[&]{
        auto *dialog=qobject_cast<QDialog*>(QApplication::activeModalWidget());
        if(!dialog||dialog->parentWidget()!=window)return;
        if(!prompted&&dialog->windowTitle()=="Verify password"&&!editor()){
          auto *input=dialog->findChild<QLineEdit*>();auto *buttons=dialog->findChild<QDialogButtonBox*>();
          if(input&&input->echoMode()==QLineEdit::Password&&buttons&&buttons->button(QDialogButtonBox::Ok)){
            prompted=true;
            if(action==RejectProof)dialog->reject();
            else{if(!fixtureSetMaster(input,QString::fromUtf8(proof))){dialog->reject();return;}buttons->button(QDialogButtonBox::Ok)->click();}
            QApplication::setActiveWindow(&shell);
            QTimer::singleShot(0,window,[&shell]{QApplication::setActiveWindow(&shell);});
            return;
          }
        }
        auto *box=qobject_cast<QMessageBox*>(dialog);
        if(saving&&action==Change&&!confirmed&&box&&box->button(QMessageBox::Yes)){
          confirmed=true;box->button(QMessageBox::Yes)->click();QApplication::setActiveWindow(&shell);
          QTimer::singleShot(0,window,[&shell]{QApplication::setActiveWindow(&shell);});return;
        }
        malformed=true;dialog->reject();
      });
      std::fprintf(stderr,"Portable edit test stage %d\n",int(action));
      QApplication::setActiveWindow(&shell);poll.start(15);edit->click();
      if(!wait([&]{return malformed||(prompted&&window->settled()&&!QApplication::activeModalWidget()&&
           (action==RejectProof||editor()));})||malformed){
        std::fprintf(stderr,"Portable form timeout stage=%d prompted=%d active=%d settled=%d malformed=%d status=%s\n",
          int(action),int(prompted),int(window->isActiveWindow()),int(window->settled()),int(malformed),qPrintable(window->message()));
        return false;
      }
      auto *form=editor();
      if(action==RejectProof)return !form;
      if(!form)return false;
      auto line=[&](const char *key){return form->findChild<QLineEdit*>(key);};
      auto *titleField=line("portableTitle"),*user=line("portableUsername"),*password=line("portablePassword");
      auto *totp=line("portableTotp"),*first=line("portableWebsite0"),*second=line("portableWebsite1");
      auto *customName=line("portableCustomName0"),*customValue=line("portableCustomValue0");
      auto *match=form->findChild<QComboBox*>("portableMatch0"),*other=form->findChild<QComboBox*>("portableMatch1");
      auto *customType=form->findChild<QComboBox*>("portableCustomType0");
      auto *notes=form->findChild<QTextEdit*>("portableNotes");auto *favorite=form->findChild<QCheckBox*>("portableFavorite");
      auto *key=form->findChild<QLabel*>("portablePasskey");
      auto *save=form->findChild<QPushButton*>("portableSave"),*cancel=form->findChild<QPushButton*>("portableCancel");
      if(!titleField||!user||!password||!totp||!first||!second||!customName||!customValue||!match||
         !other||!customType||!notes||!favorite||!key||!save||!cancel)return fail("inline form controls");
      if(titleField->text()!=name||user->text()!=(updated?"edited-user":"imported-user")||
         notes->toPlainText()!=(updated?note+"\nsecond line":note)||favorite->isChecked()!=updated||
         !key->isVisible()||key->text().isEmpty())return fail("inline fields and preserved passkey");
      if(!password->text().isEmpty()||!totp->text().isEmpty()||!password->property("present").toBool()||
         totp->property("present").toBool()!=updated)return fail("concealed credential state");
      if(first->text()!=(updated?"https://login.example.test/new-signin":"https://login.example.test/signin")||
         match->currentData().toInt()!=(updated?1:3)||second->text()!=(updated?"https://backup.example.test/login":"")||
         (updated&&other->currentData().toInt()!=3))return fail("website and match rules");
      if(customName->text()!=(updated?"Fixture field":"")||customValue->text()!=(updated?"Fixture value":"")||
         (updated&&customType->currentIndex()!=0))return fail("custom field");
      if(action==Cancel&&qEnvironmentVariableIsSet("MYPASS_RENDER_DIR")){
        shell.resize(1280,860);
        QCoreApplication::processEvents();
        if(!shell.grab().save(qEnvironmentVariable("MYPASS_RENDER_DIR")+"/mypass-desktop-editor.png"))
          return fail("editor render");
      }
      if(action==Change||action==Cancel){
        titleField->setText(changed);user->setText("edited-user");password->setText("edited-secret");
        totp->setText("JBSWY3DPEHPK3PXP");notes->setPlainText(note+"\nsecond line");favorite->setChecked(true);
        first->setText("https://login.example.test/new-signin");match->setCurrentIndex(match->findData(1));
        second->setText("https://backup.example.test/login");other->setCurrentIndex(other->findData(3));
        customType->setCurrentIndex(0);customName->setText("Fixture field");customValue->setText("Fixture value");
      }
      if(action==Cancel)cancel->click();
      else{saving=true;save->click();}
      return wait([&]{return malformed||(!editor()&&window->settled()&&!QApplication::activeModalWidget());})&&
        !malformed&&confirmed==(action==Change)&&select(action==Change?changed:name)&&wait([&]{return window->settled();});
    };
    if(!perform(RejectProof)||!unchanged(before,beforeStat))return fail("protected editor without proof");
    const auto original=window->fixtureSelected();
    if(!perform(Cancel)||!unchanged(before,beforeStat))return fail("canceled full edit");
    if(!perform(Noop)||!unchanged(before,beforeStat))return fail("unchanged form wrote vault");
    if(!perform(Change))return fail("single protected full edit");
    const auto revision=contents();struct stat saved{};
    const auto current=window->fixtureSelected();
    if(revision.isEmpty()||revision==before||stat(vaultPath.constData(),&saved)||current.id!=original.id||
       current.revision==original.revision)return fail("committed full edit receipt");
    if(!perform(Verify)||!unchanged(revision,saved))return fail("reopened full form round trip");
    types->setCurrentIndex(5);
    for(int i=0;i<tree->topLevelItemCount();++i){
      auto *row=tree->topLevelItem(i);
      if(row->isHidden()==(row->text(0)==changed))return fail("linked authenticator filter");
    }
    window->deactivate();if(!wait([&]{return window->canSwitch();}))return fail("editor retirement");
    Session core;
    if(core.open(vaultPath)!=MYPASS_OK||core.call(MYPASS_UNLOCK,proof).status!=MYPASS_OK)return fail("reopen edited vault");
    const auto password=core.call(MYPASS_PORTABLE_FIELD,reference(current)+QByteArray("\x03\0\0",3)+proof);
    if(password.status!=MYPASS_OK||password.payload.bytes!="edited-secret")return fail("durable password replacement");
    for(int attempt=0;;++attempt){
      const auto code=core.call(MYPASS_PORTABLE_TOTP,reference(current)+proof);
      if(code.status==MYPASS_TOO_LATE&&attempt<3){QThread::msleep(500);continue;}
      if(code.status!=MYPASS_OK||!validTotpPayload(code.payload.bytes))return fail("durable authenticator setup");
      break;
    }
    const BrowserPasskeyRequest pk{"https://login.example.test","example.test",QString::fromLatin1(QByteArray(32,'x').toBase64(QByteArray::Base64UrlEncoding|QByteArray::OmitTrailingEquals)),"01234567-89ab-4def-8012-3456789abcde",QJsonArray{"AQIDBA"}};
    const auto discovery=core.call(MYPASS_DESKTOP_PASSKEY_DISCOVER,pk.coreJson());
    const auto rows=QJsonDocument::fromJson(discovery.payload.bytes).array();
    if(discovery.status!=MYPASS_OK||rows.size()!=1)return fail("passkey discovery after edit");
    auto row=rows.first().toObject();
    if(row["credentialId"]!="AQIDBA"||row["userHandle"]!="BQYH"||row["rpId"]!="example.test"||
       !row["reprompt"].toBool())return fail("preserved passkey and reprompt");
    if(core.lock()!=MYPASS_OK||core.close()!=MYPASS_OK)return fail("edited vault retirement");
    std::fprintf(stderr,"PASS portable inline edit, proof, cancellation, exact no-op, full save, authenticator and passkey\n");
    return true;
  }
  QByteArray ordinaryRef,importedRef,registeredRef;
  for(int i=0;i<tree->topLevelItemCount();++i){
    auto *row=tree->topLevelItem(i);
    const auto ref=row->data(0,Qt::UserRole+2).toByteArray();
    if(row->text(1)!="Login"||ref.size()!=32)return fail("native login revision shape");
    const bool ordinary=row->text(0)==loginDisplay("https://login.example.test/signin","ordinary-user")&&row->text(2)=="ordinary-user";
    const bool registered=serve&&row->text(0)=="enroll.test"&&row->text(2)=="fixture-user";
    auto &owned=ordinary?ordinaryRef:registered?registeredRef:importedRef;
    if(!owned.isEmpty()||(!ordinary&&!registered&&!row->text(2).isEmpty()))return fail("native login identity");
    owned=ref;
  }
  if(ordinaryRef.size()!=32||importedRef.size()!=32||ordinaryRef.left(16)==importedRef.left(16)||
      (serve&&(registeredRef.size()!=32||registeredRef.left(16)==ordinaryRef.left(16)||registeredRef.left(16)==importedRef.left(16)))||(!serve&&!registeredRef.isEmpty()))return fail("distinct native login revisions");
  auto choiceRow=[](QListWidget *list,const QByteArray &ref){
    int found=-1;
    for(int i=0;i<list->count();++i)if(list->item(i)->data(Qt::UserRole).toByteArray()==ref){
      if(found>=0)return -1;found=i;
    }
    return found;
  };
  if(serve){
    auto connectorShell=[&]() -> VaultShell* {return &shell;};
    BrowserServer browser(connectorShell);PasskeyServer passkeys(connectorShell);
    QTimer poll;int approved=0;QObject::connect(&poll,&QTimer::timeout,window,[&]{
      auto dialog=qobject_cast<QDialog*>(QApplication::activeModalWidget());if(!dialog)return;
      if(dialog->objectName()!="portablePasskeyChooser"&&dialog->objectName()!="portablePasskeyCreate"&&dialog->objectName()!="portableFillChooser")return;
      auto list=dialog->findChild<QListWidget*>();auto edit=dialog->findChild<QLineEdit*>();auto buttons=dialog->findChild<QDialogButtonBox*>();
      if(!list||!edit||!buttons){dialog->reject();return;}
      if(dialog->objectName()=="portableFillChooser"){
        const int row=choiceRow(list,importedRef);
        if(row>=0)list->setCurrentRow(row,QItemSelectionModel::ClearAndSelect);
        if(row<0||!selectedLoginChoice(*list)||selectedLoginChoice(*list)->data(Qt::UserRole).toByteArray()!=importedRef||!edit->isVisible()){dialog->reject();return;}
      }
      if(edit->isVisible())if(!fixtureSetMaster(edit,"synthetic-native-import-password")){dialog->reject();return;}
      auto ok=buttons->button(QDialogButtonBox::Ok);if(ok&&ok->isEnabled()){++approved;ok->click();QApplication::setActiveWindow(&shell);QTimer::singleShot(0,window,[&shell]{QApplication::setActiveWindow(&shell);});}
    });
    poll.start(20);QFile ready(runtime+"/portable-fixture-ready");
    if(!ready.open(QIODevice::WriteOnly|QIODevice::NewOnly))return false;ready.close();
    QTimer deadline;deadline.setSingleShot(true);QObject::connect(&deadline,&QTimer::timeout,&shell,[&]{qApp->quit();});deadline.start(90000);
    QTimer done;QObject::connect(&done,&QTimer::timeout,&shell,[&]{if(QFileInfo::exists(runtime+"/portable-fixture-done"))qApp->quit();});done.start(100);
    qApp->exec();window->deactivate();return approved>=2&&wait([&]{return window->canSwitch();});
  }
  // A previous visit to Trash must not block independent live-only browser requests.
  auto *folder=window->findChild<QComboBox*>("types");
  if(!folder||folder->findText("Trash")<0)return fail("Trash folder");
  folder->setCurrentIndex(folder->findText("Trash"));
  if(!wait([&]{return window->settled()&&folder->currentText()=="Trash";}))return fail("Trash navigation");
  // The actual actor/query and native choice dialog. No simulated actor reply.
  const BrowserFillRequest input{"https://login.example.test","01234567-89ab-4def-8012-3456789abcde","https://login.example.test/signin"};
  auto exercise=[&](const QByteArray &ref,bool reprompt,const QString &username,const QString &password){
    bool finished=false,accepted=false;QTimer poll;
    QObject::connect(&poll,&QTimer::timeout,window,[&]{
      auto dialog=qobject_cast<QDialog*>(QApplication::activeModalWidget());if(!dialog||dialog->objectName()!="portableFillChooser")return;
      auto list=dialog->findChild<QListWidget*>();auto edit=dialog->findChild<QLineEdit*>();auto buttons=dialog->findChild<QDialogButtonBox*>();
      if(!list||list->count()!=2||!edit||!buttons){std::fputs("Portable fill fixture choice count/shape failed\n",stderr);poll.stop();dialog->reject();return;}
      const int row=choiceRow(list,ref);auto *ok=buttons->button(QDialogButtonBox::Ok);
      auto key=[&](int value){QKeyEvent press(QEvent::KeyPress,value,Qt::NoModifier);QApplication::sendEvent(list,&press);QKeyEvent release(QEvent::KeyRelease,value,Qt::NoModifier);QApplication::sendEvent(list,&release);};
      if(row<0||!ok||!list->hasFocus()||selectedLoginChoice(*list)||ok->isEnabled()){std::fputs("Portable fill fixture initial choice authority failed\n",stderr);poll.stop();dialog->reject();return;}
      key(Qt::Key_Return);
      if(!dialog->isVisible()||selectedLoginChoice(*list)||ok->isEnabled()||finished){std::fputs("Portable fill fixture unselected Enter failed\n",stderr);poll.stop();dialog->reject();return;}
      key(row==0?Qt::Key_Home:Qt::Key_End);
      if(!selectedLoginChoice(*list))key(Qt::Key_Space);
      if(list->currentRow()!=row||!selectedLoginChoice(*list)||selectedLoginChoice(*list)->data(Qt::UserRole).toByteArray()!=ref||edit->isVisible()!=reprompt||ok->isEnabled()==reprompt){std::fputs("Portable fill fixture selection/reprompt visibility failed\n",stderr);poll.stop();dialog->reject();return;}
      if(reprompt)if(!fixtureSetMaster(edit,"synthetic-native-import-password")){dialog->reject();return;}
      if(!ok->isEnabled()){std::fputs("Portable fill fixture deliberate choice approval failed\n",stderr);poll.stop();dialog->reject();return;}
      std::fputs("PASS actual unselected Enter denied and deliberate keyboard login selected\n",stderr);poll.stop();ok->click();QApplication::setActiveWindow(&shell);QTimer::singleShot(0,window,[&shell]{QApplication::setActiveWindow(&shell);});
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
  const bool ordinary=exercise(ordinaryRef,false,"ordinary-user","ordinary-secret");
  const bool imported=ordinary&&exercise(importedRef,true,"imported-user","imported-secret");
  std::fprintf(stderr,"Portable native fill verified: ordinary=%d imported=%d\n",int(ordinary),int(imported));
  bool passed=false,finished=false;
  if(imported){
    const BrowserPasskeyRequest pk{"https://login.example.test","example.test",QString::fromLatin1(QByteArray(32,'x').toBase64(QByteArray::Base64UrlEncoding|QByteArray::OmitTrailingEquals)),"01234567-89ab-4def-8012-3456789abcde",QJsonArray{"AQIDBA"}};
    QTimer poll;QObject::connect(&poll,&QTimer::timeout,window,[&]{
      auto dialog=qobject_cast<QDialog*>(QApplication::activeModalWidget());if(!dialog||dialog->objectName()!="portablePasskeyChooser")return;
      auto list=dialog->findChild<QListWidget*>();auto edit=dialog->findChild<QLineEdit*>();auto buttons=dialog->findChild<QDialogButtonBox*>();
      if(!list||list->count()!=1||!edit||!buttons){poll.stop();dialog->reject();return;}
      if(!fixtureSetMaster(edit,"synthetic-native-import-password")){dialog->reject();return;}poll.stop();buttons->button(QDialogButtonBox::Ok)->click();QApplication::setActiveWindow(&shell);QTimer::singleShot(0,window,[&shell]{QApplication::setActiveWindow(&shell);});
    });
    QApplication::setActiveWindow(&shell);
    if(window->offerPasskey(pk,[&](const QByteArray *bytes,bool unavailable){
      finished=true;if(!bytes||unavailable)return;
      const auto obj=QJsonDocument::fromJson(*bytes).object();if(!validPasskeyAssertion(pk,obj)||obj["credentialId"]!="AQIDBA"||obj["userHandle"]!="BQYH")return;
      const auto auth=passkeyBase64(obj["authenticatorData"].toString(),37,37),client=passkeyBase64(obj["clientDataJSON"].toString(),1,4096),signature=passkeyBase64(obj["signature"].toString(),1,80);
      if(!auth||!client||!signature)return;
      QByteArray message=*auth+QCryptographicHash::hash(*client,QCryptographicHash::Sha256);
      const auto localKey=run.dir().filePath("bitwarden-fixture-public.pem");
      const auto publicKey=QFile::encodeName(QFileInfo::exists(localKey)?localKey:QStringLiteral("/usr/share/mypass/bitwarden-fixture-public.pem"));
      BIO *bio=BIO_new_file(publicKey.constData(),"r");if(!bio)return;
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
  auto registration=[&]{
    BrowserPasskeyRequest pk{"https://login.enroll.test","enroll.test",
      QString::fromLatin1(QByteArray(32,'y').toBase64(QByteArray::Base64UrlEncoding|QByteArray::OmitTrailingEquals)),
      "a1234567-89ab-4def-8012-3456789abcde",{},true,"AQID","fixture-user"};
    auto wire=QJsonDocument::fromJson(pk.coreJson()).object();
    wire.insert("v",2);wire.insert("request",pk.id);
    auto parse=[](const QJsonObject &obj){return BrowserPasskeyRequest::parse(QJsonDocument(obj).toJson(QJsonDocument::Compact));};
    auto parsed=parse(wire);
    if(!parsed||!parsed->create||parsed->coreJson()!=pk.coreJson())return false;
    auto bad=wire;bad["userHandle"]="AQ==";if(parse(bad))return false;
    bad=wire;bad["username"]="user\nname";if(parse(bad))return false;
    bad=wire;bad["excludeCredentialIds"]=QJsonArray{"AQID","AQID"};if(parse(bad))return false;
    bad=wire;bad["allowCredentialIds"]=QJsonArray{};if(parse(bad))return false;
    QJsonObject result;
    auto run=[&](bool cancel,bool expectSuccess){
      if(!wait([&]{return window->canOfferBrowser();}))return false;
      QTimer poll;bool shown=false,done=false,ok=false;
      QObject::connect(&poll,&QTimer::timeout,window,[&]{
        auto dialog=qobject_cast<QDialog*>(QApplication::activeModalWidget());
        if(!dialog||dialog->objectName()!=(pk.create?"portablePasskeyCreate":"portablePasskeyChooser"))return;
        poll.stop();
        auto edit=dialog->findChild<QLineEdit*>();auto buttons=dialog->findChild<QDialogButtonBox*>();
        if(!edit||!buttons||buttons->button(QDialogButtonBox::Ok)->isEnabled()){dialog->reject();return;}
        shown=true;
        if(cancel)dialog->reject();
        else{
          if(!fixtureSetMaster(edit,"synthetic-native-import-password")){dialog->reject();return;}
          buttons->button(QDialogButtonBox::Ok)->click();
        }
        QApplication::setActiveWindow(&shell);
        QTimer::singleShot(0,window,[&shell]{QApplication::setActiveWindow(&shell);});
      });
      QApplication::setActiveWindow(&shell);
      if(!window->offerPasskey(pk,[&](const QByteArray *bytes,bool unavailable){
        done=true;if(unavailable)return;
        if(!expectSuccess){ok=!bytes;return;}
        if(bytes){result=QJsonDocument::fromJson(*bytes).object();ok=validPasskeyResult(pk,result);}
      }))return false;
      poll.start(20);const bool complete=wait([&]{return done;});poll.stop();
      if(!complete)window->finishPasskey(nullptr);
      return shown&&complete&&ok;
    };
    if(!run(true,false)||!run(false,true))return false;
    const auto id=result["credentialId"].toString();
    const auto firstPublic=result["publicKey"].toString();
    result["publicKey"]="AQID";if(validPasskeyResult(pk,result))return false;
    pk.allow=QJsonArray{id};
    if(!run(false,false))return false;
    pk.create=false;
    if(!run(false,true)||result["credentialId"]!=id||result["userHandle"]!=pk.userHandle)return false;
    // A newly generated vault key is backup eligible, not yet backed up.
    // Verify the actual new credential's signed data against its exact
    // registration SPKI before separately checking the validator boundary.
    const auto der=passkeyBase64(firstPublic,91,91),auth=passkeyBase64(result["authenticatorData"].toString(),37,37),
      client=passkeyBase64(result["clientDataJSON"].toString(),1,4096),signature=passkeyBase64(result["signature"].toString(),1,80);
    if(!der||!auth||!client||!signature||quint8(auth->at(32))!=0x0d)return false;
    const auto *begin=reinterpret_cast<const unsigned char*>(der->constData());const auto *cursor=begin;
    EVP_PKEY *key=d2i_PUBKEY(nullptr,&cursor,der->size());
    if(!key||cursor!=begin+der->size()){EVP_PKEY_free(key);return false;}
    const QByteArray message=*auth+QCryptographicHash::hash(*client,QCryptographicHash::Sha256);
    EVP_MD_CTX *ctx=EVP_MD_CTX_new();
    const bool verified=ctx&&EVP_DigestVerifyInit(ctx,nullptr,EVP_sha256(),nullptr,key)==1&&
      EVP_DigestVerify(ctx,reinterpret_cast<const unsigned char*>(signature->constData()),size_t(signature->size()),
                      reinterpret_cast<const unsigned char*>(message.constData()),size_t(message.size()))==1;
    EVP_MD_CTX_free(ctx);EVP_PKEY_free(key);if(!verified)return false;
    // These modified copies exercise the structural validator only; the
    // actual unmodified assertion above was cryptographically verified.
    for(int flags=0;flags<256;++flags){
      auto modified=*auth;modified[32]=char(flags);
      auto candidate=result;candidate["authenticatorData"]=QString::fromLatin1(modified.toBase64(QByteArray::Base64UrlEncoding|QByteArray::OmitTrailingEquals));
      if(validPasskeyAssertion(pk,candidate)!=(flags==0x0d||flags==0x1d))return false;
    }
    auto changed=*auth;changed[36]=1;
    auto invalid=result;invalid["authenticatorData"]=QString::fromLatin1(changed.toBase64(QByteArray::Base64UrlEncoding|QByteArray::OmitTrailingEquals));
    if(validPasskeyAssertion(pk,invalid))return false;
    std::fputs("PASS newly registered passkey exact 0x0d assertion signature and all 256 flag boundaries\n",stderr);
    if(!multiChoice)return true;
    const QString firstHandle=pk.userHandle;
    pk.create=true;pk.allow=QJsonArray{};pk.username="fixture-second";pk.userHandle="BAUG";
    pk.id="b1234567-89ab-4def-8012-3456789abcde";
    pk.challenge=QString::fromLatin1(QByteArray(32,'z').toBase64(QByteArray::Base64UrlEncoding|QByteArray::OmitTrailingEquals));
    if(!run(false,true))return false;
    const auto secondId=result["credentialId"].toString(),secondPublic=result["publicKey"].toString();
    if(secondId.isEmpty()||secondId==id)return false;
    const QString secondHandle=pk.userHandle;
    pk.create=false;pk.allow=QJsonArray{};pk.id="c1234567-89ab-4def-8012-3456789abcde";
    pk.challenge=QString::fromLatin1(QByteArray(32,'q').toBase64(QByteArray::Base64UrlEncoding|QByteArray::OmitTrailingEquals));
    if(!wait([&]{return window->canOfferBrowser();}))return false;
    QTimer poll;bool shown=false,done=false,signedChoice=false;
    QString expectedId,expectedPublic,expectedHandle;
    QObject::connect(&poll,&QTimer::timeout,window,[&]{
      auto dialog=qobject_cast<QDialog*>(QApplication::activeModalWidget());
      if(!dialog||dialog->objectName()!="portablePasskeyChooser")return;
      poll.stop();
      auto list=dialog->findChild<QListWidget*>();auto edit=dialog->findChild<QLineEdit*>();auto buttons=dialog->findChild<QDialogButtonBox*>();
      if(!list||list->count()!=2||!edit||!buttons){dialog->reject();return;}
      auto ok=buttons->button(QDialogButtonBox::Ok);list->setFocus(Qt::OtherFocusReason);
      auto target=list->currentItem();
      if(!ok||!target||selectedLoginChoice(*list)||ok->isEnabled()){dialog->reject();return;}
      const auto raw=target->data(Qt::UserRole+1).toByteArray();
      expectedId=QString::fromLatin1(raw.toBase64(QByteArray::Base64UrlEncoding|QByteArray::OmitTrailingEquals));
      if(expectedId==id){expectedPublic=firstPublic;expectedHandle=firstHandle;}
      else if(expectedId==secondId){expectedPublic=secondPublic;expectedHandle=secondHandle;}
      else{dialog->reject();return;}
      edit->setFocus(Qt::OtherFocusReason);if(!fixtureSetMaster(edit,"synthetic-native-import-password")){dialog->reject();return;}
      if(ok->isEnabled()||edit->text().isEmpty()||selectedLoginChoice(*list)){dialog->reject();return;}
      list->setFocus(Qt::OtherFocusReason);
      if(list->currentItem()!=target||selectedLoginChoice(*list)){dialog->reject();return;}
      QKeyEvent press(QEvent::KeyPress,Qt::Key_Space,Qt::NoModifier);QApplication::sendEvent(list,&press);
      QKeyEvent release(QEvent::KeyRelease,Qt::Key_Space,Qt::NoModifier);QApplication::sendEvent(list,&release);
      // The same current row gained a deliberate selection. A current-row
      // change cannot clear the previously typed proof in this test.
      if(selectedLoginChoice(*list)!=target||!edit->text().isEmpty()||ok->isEnabled()){dialog->reject();return;}
      if(!fixtureSetMaster(edit,"synthetic-native-import-password")){dialog->reject();return;}if(!ok->isEnabled()){dialog->reject();return;}
      shown=true;ok->click();QApplication::setActiveWindow(&shell);
      QTimer::singleShot(0,window,[&shell]{QApplication::setActiveWindow(&shell);});
    });
    QApplication::setActiveWindow(&shell);
    if(!window->offerPasskey(pk,[&](const QByteArray *bytes,bool unavailable){
      done=true;if(!bytes||unavailable)return;
      const auto obj=QJsonDocument::fromJson(*bytes).object();
      if(!validPasskeyAssertion(pk,obj)||obj["credentialId"]!=expectedId||obj["userHandle"]!=expectedHandle)return;
      const auto der=passkeyBase64(expectedPublic,91,91),auth=passkeyBase64(obj["authenticatorData"].toString(),37,37),
        client=passkeyBase64(obj["clientDataJSON"].toString(),1,4096),signature=passkeyBase64(obj["signature"].toString(),1,80);
      if(!der||!auth||!client||!signature)return;
      const auto *begin=reinterpret_cast<const unsigned char*>(der->constData());const auto *cursor=begin;
      EVP_PKEY *key=d2i_PUBKEY(nullptr,&cursor,der->size());if(!key||cursor!=begin+der->size()){EVP_PKEY_free(key);return;}
      const QByteArray message=*auth+QCryptographicHash::hash(*client,QCryptographicHash::Sha256);
      EVP_MD_CTX *ctx=EVP_MD_CTX_new();
      if(ctx)signedChoice=EVP_DigestVerifyInit(ctx,nullptr,EVP_sha256(),nullptr,key)==1&&
        EVP_DigestVerify(ctx,reinterpret_cast<const unsigned char*>(signature->constData()),size_t(signature->size()),
                          reinterpret_cast<const unsigned char*>(message.constData()),size_t(message.size()))==1;
      EVP_MD_CTX_free(ctx);EVP_PKEY_free(key);
    }))return false;
    poll.start(20);const bool complete=wait([&]{return done;});poll.stop();if(!complete)window->finishPasskey(nullptr);
    if(shown&&complete&&signedChoice)std::fputs("PASS actual multi-passkey pre-choice proof retired and exact selected assertion signature verified\n",stderr);
    return shown&&complete&&signedChoice;
  };
  const bool registered=passed&&registration();
  std::fprintf(stderr,"Portable native passkey registration, exclusion and sign-in: %d\n",int(registered));
  window->deactivate();return ordinary&&imported&&finished&&passed&&registered&&wait([&]{return window->canSwitch();});
}
#include "ssh_linked.hpp"
#include "last_open.hpp"
int main(int argc, char **argv) {
  QApplication app(argc, argv);
  if (app.platformName() != "offscreen")
    return 2;
  smallthingz::DesktopUi uiTheme(app, mp::desktopThemeOptions());
  if (app.arguments().contains("--ssh-agent")) return testSshLinked()?0:1;
  if (qEnvironmentVariableIsSet("MYPASS_LAYOUT_DIR")) {
    auto font=app.font();
    font.setPixelSize(qBound(12,qEnvironmentVariableIntValue("MYPASS_TEST_PIXELS"),26));
    app.setFont(font);
    if (qEnvironmentVariableIsSet("MYPASS_TEST_DARK")) {
      QPalette p(QColor(45,45,45));
      for (auto role:{QPalette::WindowText,QPalette::Text,QPalette::ButtonText}) p.setColor(role,Qt::white);
      p.setColor(QPalette::Base,QColor(26,26,26));
      app.setPalette(p);
    }
  }
  if(app.arguments().contains("--portable-seed")||app.arguments().contains("--portable-verify")||app.arguments().contains("--portable-serve")||app.arguments().contains("--portable-edit-only")||app.arguments().contains("--portable-multi-choice")){
    const bool serve=app.arguments().contains("--portable-serve"),editOnly=app.arguments().contains("--portable-edit-only"),multiChoice=app.arguments().contains("--portable-multi-choice");
    const bool ok=portableNativeFixture(serve||editOnly||multiChoice||app.arguments().contains("--portable-verify"),serve,editOnly,multiChoice);
    std::fprintf(stderr,"MYPASS private portable native fixture: %s\n",ok?"PASS":"FAIL");return ok?0:1;
  }
  if(app.arguments().contains("--last-open-child")){
    const auto args=app.arguments();if(args.size()!=3||(args.last()!="seed"&&args.last()!="reopen"))return 2;
    return mp::rememberedOpenChild(args.last()=="seed")?0:1;
  }
  QTemporaryDir temp(QDir::tempPath() + "/mypass-qt-XXXXXX");
  if (!temp.isValid())
    return 2;
  if (app.arguments().contains("--lost-ack-only")) return mp::secureActorLostAck(temp.path())?0:1;
  if (app.arguments().contains("--last-open-only")) return mp::rememberedOpenTest(temp.path())?0:1;
  if (app.arguments().contains("--locked-inbox")) {
    const bool ok = mp::lockedInboxTest(temp.path());
    std::fprintf(stderr, "MYPASS locked inbox: %s\n", ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
  }
  if (app.arguments().contains("--browser-chooser")) {
    const bool ui=mp::productPathTest(temp.path());
    std::fprintf(stderr,"MYPASS browser chooser linked UI: %s\n",ui?"PASS":"FAIL");
    return ui?0:1;
  }
  if (app.arguments().contains("--onboarding-only")) return mp::onboardingTest(temp.path())?0:1;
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
  const bool remembered=mp::rememberedOpenTest(temp.path());
  std::fprintf(stderr,"MYPASS remembered open: %s\n",remembered?"PASS":"FAIL");
  return core && ui && identity && onboarding && seedOverflow && codeReceipt && codeClipboard && totp && linkPolicy && prior && remembered ? 0 : 1;
}
