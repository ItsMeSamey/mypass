#pragma once
#include <QtTest/QTest>
namespace mp {
// Actual private registry, GUI and linked actor. Two genuine child processes
// share only their newly created fixture data and device-local settings.
inline bool rememberedOpenChild(bool seed) {
#define OPEN_CHECK(expr) do{if(!(expr)){std::fprintf(stderr,"Remembered open check failed at %d: %s\n",__LINE__,#expr);return false;}}while(false)
  const QFileInfo data(QString::fromLocal8Bit(qgetenv("XDG_DATA_HOME")));
  struct stat st{};
  OPEN_CHECK(data.isAbsolute()&&!data.isSymLink()&&data.isDir()&&data.fileName()=="last-open-data"&&
    data.dir().dirName().startsWith("mypass-qt-")&&lstat(QFile::encodeName(data.absoluteFilePath()).constData(),&st)==0&&st.st_uid==getuid()&&(st.st_mode&077)==0);
  const auto path=VaultDir("personal").path();
  const auto stay="stay/"+QString::fromLatin1(QCryptographicHash::hash(path,QCryptographicHash::Sha256).toHex());
  QSettings("ItsMeSamey","MyPass").setValue("resume/"+stay,false);
  auto wait=[](auto predicate,int limit=20000){QElapsedTimer clock;clock.start();do{QCoreApplication::processEvents();QThread::msleep(3);}while(!predicate()&&clock.elapsed()<limit);return predicate();};
  VaultShell shell;shell.resize(1120,600);shell.show();QApplication::setActiveWindow(&shell);
  OPEN_CHECK(wait([&]{return shell.fixtureReady()&&shell.fixtureWindow();}));
  Window *w=shell.fixtureWindow();auto *tree=w->findChild<QTreeWidget*>();auto *password=w->findChild<QLineEdit*>("password");
  auto button=[&](const char *id){return w->findChild<QPushButton*>(id);};
  OPEN_CHECK(tree&&password&&button("enter")&&button("lock")&&password->isVisible()&&!tree->isVisible());
  const auto enter=[&](bool fresh=false){
    QApplication::setActiveWindow(&shell);if(!fixtureSetMaster(password,"remember-open-synthetic-password"))return false;
    if(fresh){auto *confirm=w->findChild<QLineEdit*>("confirmation");if(!confirm||!confirm->isVisible())return false;if(!fixtureSetMaster(confirm,"remember-open-synthetic-password"))return false;}
    button("enter")->click();return wait([&]{return w->settled()&&button("lock")->isVisible()&&tree->isVisible()&&shell.fixtureReady();});
  };
  const auto locked=[&]{w->deactivate();return wait([&]{return w->canSwitch()&&password->isVisible()&&shell.fixtureReady();});};
  OPEN_CHECK(enter(seed));
  const auto catalog=shell.fixtureCatalogState();OPEN_CHECK(catalog.vaults.size()==1&&catalog.vaults.front().slot=="personal"&&catalog.vaults.front().origin!=Id{});
  const auto recordKey="open-item/"+stay+"/"+QString::fromLatin1(hexId(catalog.vaults.front().origin));
  const auto stored=[&]{return QSettings("ItsMeSamey","MyPass").value(recordKey).toByteArray();};
  const auto find=[&](QString kind,QString label){for(QTreeWidgetItemIterator i(tree,QTreeWidgetItemIterator::NoChildren);*i;++i){if((*i)->text(1)==kind&&(*i)->text(0)==label&&!(*i)->isHidden())return *i;}return static_cast<QTreeWidgetItem*>(nullptr);};
  const auto select=[&](QTreeWidgetItem *item){if(!item)return false;tree->setCurrentItem(item,0,QItemSelectionModel::ClearAndSelect);return wait([&]{return w->settled()&&w->fixtureSelected().id!=Id{};});};
  const auto idbytes=[](Id id){return QByteArray(reinterpret_cast<const char*>(id.data()),16);};
  QFile witness(data.dir().filePath("last-open-seed.ref"));
  if(seed){
    OPEN_CHECK(tree->topLevelItemCount()==0&&stored().isEmpty());
    auto login=startForm(*w,button("newLogin"));OPEN_CHECK(login);
    auto *site=login->findChild<QLineEdit*>("loginOrigin"),*user=login->findChild<QLineEdit*>("loginUsername"),*secret=login->findChild<QLineEdit*>("loginPassword");
    OPEN_CHECK(site&&user&&secret);site->setText("https://login.example.test");user->setText("fixture-account");secret->setText("fixture-login-secret");
    OPEN_CHECK(formClick(login,QDialogButtonBox::Save)&&wait([&]{return w->settled()&&!nativeForm(*w)&&tree->topLevelItemCount()==1;}));
    auto card=startForm(*w,button("newCard"));OPEN_CHECK(card);
    auto *title=card->findChild<QLineEdit*>("supplementalTitle"),*holder=card->findChild<QLineEdit*>("cardHolder"),*number=card->findChild<QLineEdit*>("cardNumber"),*cvv=card->findChild<QLineEdit*>("cardCvv");
    auto *month=card->findChild<QSpinBox*>("cardMonth"),*year=card->findChild<QSpinBox*>("cardYear");
    OPEN_CHECK(title&&holder&&number&&cvv&&month&&year);
    title->setText("Synthetic remembered card");holder->setText("Fixture holder");number->setText("0000000000000000");cvv->setText("000");month->setValue(12);year->setValue(2030);
    OPEN_CHECK(formClick(card,QDialogButtonBox::Save)&&wait([&]{return w->settled()&&!nativeForm(*w)&&tree->topLevelItemCount()==2;}));
    OPEN_CHECK(select(find("Card","Synthetic remembered card")));
    const auto ref=w->fixtureSelected();OPEN_CHECK(ref.id!=Id{}&&ref.revision!=Id{}&&stored()==idbytes(ref.id));
    OPEN_CHECK(witness.open(QIODevice::WriteOnly|QIODevice::NewOnly)&&witness.write(reference(ref))==32);witness.close();
    OPEN_CHECK(locked()&&stored()==idbytes(ref.id));
    std::fputs("PASS remembered open seed exact opaque card identity before process restart\n",stderr);return true;
  }
  OPEN_CHECK(witness.open(QIODevice::ReadOnly));const auto initial=witness.readAll();witness.close();OPEN_CHECK(initial.size()==32);
  const auto restored=w->fixtureSelected();OPEN_CHECK(reference(restored)==initial&&stored()==initial.left(16));
  auto *maskedNumber=w->findChild<QLabel*>("supplementalValue2"),*maskedCvv=w->findChild<QLabel*>("supplementalValue4");
  OPEN_CHECK(maskedNumber&&maskedCvv&&maskedNumber->text()=="••••••••"&&maskedCvv->text()=="••••••••");
  auto edit=startForm(*w,button("edit"));OPEN_CHECK(edit);
  auto *title=edit->findChild<QLineEdit*>("supplementalTitle");OPEN_CHECK(title);title->setText("A renamed card");
  OPEN_CHECK(formClick(edit,QDialogButtonBox::Save)&&wait([&]{return w->settled()&&!nativeForm(*w)&&find("Card","A renamed card");}));
  OPEN_CHECK(select(find("Card","A renamed card")));const auto renamed=w->fixtureSelected();
  OPEN_CHECK(renamed.id==restored.id&&renamed.revision!=restored.revision&&stored()==idbytes(renamed.id));
  OPEN_CHECK(locked()&&enter()&&reference(w->fixtureSelected())==reference(renamed));
  // A pending browser fill/passkey must not open the remembered card. Two
  // original presentation owners can overlap; neither one can retire the other.
  QObject browser,passkey;OPEN_CHECK(locked());shell.beginConnectorNavigation(&browser);shell.beginConnectorNavigation(&passkey);
  OPEN_CHECK(enter()&&w->fixtureSelected().id==Id{}&&stored()==idbytes(renamed.id));
  shell.endConnectorNavigation(&browser);shell.explicitDesktopNavigation();QCoreApplication::processEvents();OPEN_CHECK(w->fixtureSelected().id==Id{});
  shell.endConnectorNavigation(&passkey);QCoreApplication::processEvents();OPEN_CHECK(w->fixtureSelected().id==Id{});
  shell.explicitDesktopNavigation();OPEN_CHECK(wait([&]{return w->fixtureSelected().id==renamed.id;}));
  // A deferred browser-owned presentation must not convert Ctrl+L into
  // explicit item navigation. Use the actual tree-focused Qt shortcut.
  OPEN_CHECK(locked());shell.beginConnectorNavigation(&browser);
  OPEN_CHECK(enter()&&w->fixtureSelected().id==Id{}&&stored()==idbytes(renamed.id));
  shell.endConnectorNavigation(&browser);QCoreApplication::processEvents();
  QApplication::setActiveWindow(&shell);tree->setFocus(Qt::OtherFocusReason);QCoreApplication::processEvents();
  OPEN_CHECK(tree->hasFocus()&&shell.windowHandle());
  QTest::keyClick(shell.windowHandle(),Qt::Key_L,Qt::ControlModifier);
  OPEN_CHECK(wait([&]{return w->canSwitch()&&password->isVisible()&&shell.fixtureReady();})&&stored()==idbytes(renamed.id));
  OPEN_CHECK(enter()&&w->fixtureSelected().id==renamed.id&&stored()==idbytes(renamed.id));
  // The connector may select a valid row for its own presentation. A later
  // explicit same-row mouse click in the wide desktop view must remember it
  // even though neither currentItemChanged nor selectionChanged fires again.
  OPEN_CHECK(locked());shell.beginConnectorNavigation(&browser);
  OPEN_CHECK(enter()&&w->fixtureSelected().id==Id{}&&stored()==idbytes(renamed.id));
  auto *same=find("Login","login.example.test");OPEN_CHECK(same&&select(same));
  const auto connectorRef=w->fixtureSelected();OPEN_CHECK(connectorRef.id!=renamed.id&&stored()==idbytes(renamed.id));
  shell.endConnectorNavigation(&browser);QCoreApplication::processEvents();
  tree->scrollToItem(same);QCoreApplication::processEvents();
  const auto point=tree->visualItemRect(same).center();
  OPEN_CHECK(tree->viewport()->rect().contains(point)&&tree->itemAt(point)==same&&tree->currentItem()==same&&same->isSelected());
  const QPointF local(point),global(tree->viewport()->mapToGlobal(point));
  QMouseEvent press(QEvent::MouseButtonPress,local,global,Qt::LeftButton,Qt::LeftButton,Qt::NoModifier);
  QMouseEvent release(QEvent::MouseButtonRelease,local,global,Qt::LeftButton,Qt::NoButton,Qt::NoModifier);
  QApplication::sendEvent(tree->viewport(),&press);QApplication::sendEvent(tree->viewport(),&release);
  OPEN_CHECK(wait([&]{return w->fixtureSelected().id==connectorRef.id&&stored()==idbytes(connectorRef.id);}));
  OPEN_CHECK(select(find("Card","A renamed card"))&&stored()==idbytes(renamed.id));
  // Move a live item into Archive; on the next unlock, choose its current
  // eligible section without persisting a stale revision or losing the item.
  OPEN_CHECK(button("archive")&&button("archive")->isEnabled());button("archive")->click();
  OPEN_CHECK(wait([&]{return w->settled()&&!find("Card","A renamed card");})&&stored()==idbytes(renamed.id));
  OPEN_CHECK(locked()&&enter()&&w->fixtureSelected().id==renamed.id);
  auto *types=w->findChild<QComboBox*>("types");OPEN_CHECK(types&&types->currentText()=="Archive");
  shell.resize(480,540);QCoreApplication::processEvents();auto *back=w->findChild<QToolButton*>("backToList");OPEN_CHECK(back&&back->isVisible());back->click();
  OPEN_CHECK(stored().isEmpty()&&locked()&&enter()&&w->fixtureSelected().id==Id{});
  // Explicitly leave the old card closed on a delayed unlock callback.
  fixtureClearMaster(password);OPEN_CHECK(locked());if(!fixtureSetMaster(password,"remember-open-synthetic-password"))return false;button("enter")->click();w->deactivate();
  OPEN_CHECK(wait([&]{return w->canSwitch();})&&stored().isEmpty()&&enter()&&w->fixtureSelected().id==Id{});
  // Actual submitted gate returns pending, then takes the same local
  // deadline-cancel branch. No fake result or automatic retry.
  OPEN_CHECK(locked());w->fixtureExpireNextGateWait();
  if(!fixtureSetMaster(password,"remember-open-synthetic-password"))return false;button("enter")->click();
  OPEN_CHECK(wait([&]{return w->canSwitch();})&&w->fixtureGateCanceledAfterAdmission()&&
    stored().isEmpty()&&enter()&&w->fixtureSelected().id==Id{});
  std::fputs("PASS remembered open actual pending gate deadline-cancel and explicit fresh admission\n",stderr);
  shell.resize(1120,600);QCoreApplication::processEvents();OPEN_CHECK(select(find("Card","A renamed card"))&&stored()==idbytes(renamed.id));
  const auto deleting=w->fixtureSelected();w->fixtureOldItem(MYPASS_DELETE,deleting);
  OPEN_CHECK(wait([&]{return w->settled()&&!find("Card","A renamed card");})&&stored().isEmpty());
  OPEN_CHECK(locked()&&enter()&&w->fixtureSelected().id==Id{}&&stored().isEmpty());
  types->setCurrentIndex(0);OPEN_CHECK(select(find("Login","login.example.test")));
  const auto originalLogin=w->fixtureSelected();OPEN_CHECK(stored()==idbytes(originalLogin.id));
  auto *settings=w->findChild<QToolButton*>("vaultSettings");
  auto *another=settings&&settings->menu()?settings->menu()->findChild<QAction*>("anotherVault"):nullptr;OPEN_CHECK(another);
  another->trigger();OPEN_CHECK(wait([&]{return shell.fixtureWindow()&&shell.fixtureSlot().startsWith("vault-");}));
  const auto otherSlot=shell.fixtureSlot();auto *other=shell.fixtureWindow();
  const auto otherPath=VaultDir(otherSlot).path();const auto otherStay="stay/"+QString::fromLatin1(QCryptographicHash::hash(otherPath,QCryptographicHash::Sha256).toHex());
  QSettings("ItsMeSamey","MyPass").setValue("resume/"+otherStay,false);
  // Synthetic stale pointer at this same slot path, but for the old authenticated
  // creation. A newly created/replaced vault must not use that opaque ID.
  QSettings("ItsMeSamey","MyPass").setValue("open-item/"+otherStay+"/"+QString::fromLatin1(hexId(catalog.vaults.front().origin)),idbytes(originalLogin.id));
  auto openOther=[&](Window *target,bool fresh){
    auto *pw=target->findChild<QLineEdit*>("password");auto *submit=target->findChild<QPushButton*>("enter");
    if(!pw||!submit)return false;QApplication::setActiveWindow(&shell);if(!fixtureSetMaster(pw,"remember-open-synthetic-password"))return false;
    if(fresh){auto *confirm=target->findChild<QLineEdit*>("confirmation");if(!confirm)return false;if(!fixtureSetMaster(confirm,"remember-open-synthetic-password"))return false;}
    submit->click();return wait([&]{return target->settled()&&target->findChild<QTreeWidget*>()->isVisible()&&shell.fixtureReady();});
  };
  OPEN_CHECK(openOther(other,true)&&other->fixtureSelected().id==Id{}&&stored()==idbytes(originalLogin.id));
  other->deactivate();OPEN_CHECK(wait([&]{return other->canSwitch()&&shell.fixtureReady();}));
  auto *switcher=shell.findChild<QPushButton*>("switchVault");auto *picker=shell.findChild<QComboBox*>("vaultSelector");OPEN_CHECK(switcher&&picker&&switcher->isEnabled());
  switcher->click();const int personal=picker->findData(QByteArray("personal"));OPEN_CHECK(personal>=0);
  picker->setCurrentIndex(personal);picker->activated(personal);OPEN_CHECK(wait([&]{return shell.fixtureWindow()&&shell.fixtureSlot()=="personal";}));
  OPEN_CHECK(openOther(shell.fixtureWindow(),false)&&shell.fixtureWindow()->fixtureSelected().id==originalLogin.id&&stored()==idbytes(originalLogin.id));
  std::fputs("PASS remembered open process restart, masked current revision, rename, archive, explicit Back, stale lock and browser-owner suppression, deletion, independent vault creation\n",stderr);
  return true;
#undef OPEN_CHECK
}
inline bool rememberedOpenTest(const QString &root) {
  const auto data=root+"/last-open-data",config=root+"/last-open-config",home=root+"/last-open-home",runtime=root+"/last-open-runtime";
  for(const auto &dir:{data,config,home,runtime})if(!QDir().mkdir(dir)||chmod(QFile::encodeName(dir).constData(),0700))return false;
  for(const auto &mode:{QString("seed"),QString("reopen")}){
    QProcess child;auto env=QProcessEnvironment::systemEnvironment();
    env.insert("XDG_DATA_HOME",data);env.insert("XDG_CONFIG_HOME",config);env.insert("HOME",home);env.insert("XDG_RUNTIME_DIR",runtime);env.insert("QT_QPA_PLATFORM","offscreen");
    child.setProcessEnvironment(env);child.setProcessChannelMode(QProcess::MergedChannels);
    child.start(QCoreApplication::applicationFilePath(),{"--last-open-child",mode});
    if(!child.waitForStarted(3000))return false;
    if(!child.waitForFinished(60000)){child.kill();child.waitForFinished(1000);return false;}
    const auto output=child.readAll();std::fwrite(output.constData(),1,size_t(output.size()),stderr);
    if(child.exitStatus()!=QProcess::NormalExit||child.exitCode()!=0||!output.contains(mode=="seed"?"PASS remembered open seed exact opaque card identity":"PASS remembered open process restart"))return false;
  }
  return true;
}
} // namespace mp
