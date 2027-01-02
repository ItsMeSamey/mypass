#pragma once
#include "../window.hpp"
#include <QSet>
#include <QSemaphore>
#include <cstdio>
namespace mp {
#define CHECK(expr)                                                            \
  do {                                                                         \
    if (!(expr)) {                                                             \
      std::fprintf(stderr,"Check failed at %d\n",__LINE__);                   \
      return false;                                                            \
    }                                                                          \
  } while (false)
inline bool secureActorLostAck(const QString&root){
  const auto data=root+"/lost-ack-data";CHECK(QDir().mkpath(data)&&chmod(QFile::encodeName(data).constData(),0700)==0);
  CHECK(qputenv("XDG_DATA_HOME",QFile::encodeName(data))&&qputenv("MYPASS_TEST_ACTOR_DROP_SUBMIT","1"));
  const QByteArray pass="synthetic-lost-ack-only";
  VaultDir location("personal");Id origin{};PendingWrite disk{};
  CHECK(location.prepare(true,origin,disk));
  Session s;CHECK(s.open(location.path())==MYPASS_OK);
  s.beforeWrite=[&](int op,Id id,Id item){return location.reserve({op,id,item});};
  auto created=s.call(MYPASS_CREATE,pass);CHECK(created.status==MYPASS_COMMITTED&&location.check(false));
  PendingWrite reserved{};
  s.beforeWrite=[&](int op,Id id,Id item){reserved={op,id,item};return location.reserve(reserved);};
  auto lost=s.call(MYPASS_INSERT,note("Synthetic lost ACK","no user data"));
  CHECK(lost.status==MYPASS_UNCERTAIN&&!lost.definitelyNotCommitted&&lost.durable!=Id{}&&reserved.id==lost.durable);
  CHECK(s.call(MYPASS_INSERT,note("Must not admit","synthetic")).status==MYPASS_CLOSED);
  CHECK(s.close()==MYPASS_OK);qunsetenv("MYPASS_TEST_ACTOR_DROP_SUBMIT");
  Id reopened{};CHECK(location.prepare(false,reopened,disk)&&reopened==created.durable&&disk.id==reserved.id&&disk.op==MYPASS_INSERT);
  CHECK(s.open(location.path())==MYPASS_OK&&s.call(MYPASS_UNLOCK,pass).status==MYPASS_OK);
  const QByteArray receipt(reinterpret_cast<const char*>(disk.id.data()),16);
  auto proof=s.call(MYPASS_RECONCILE,receipt);auto list=s.call(MYPASS_LIVE);
  QList<Row> rows;CHECK(list.status==MYPASS_OK&&parseList(list.payload.bytes,false,rows));
  CHECK((proof.status==MYPASS_OK&&rows.size()==1)||(proof.status==MYPASS_MISSING&&rows.isEmpty()));
  CHECK(s.close()==MYPASS_OK);std::fputs("PASS real accepted actor lost ACK retained original durable receipt and exact reconciliation\n",stderr);return true;
}
inline bool coreTest(QByteArray path) {
  const QByteArray pass = "synthetic-only-mypass-45-example";
  Session s;
  CHECK(s.open(path) == MYPASS_OK);
  const auto first = s.current();
  auto create = s.call(MYPASS_CREATE, pass);
  qInfo() << "create status" << create.status;
  CHECK(create.status == MYPASS_COMMITTED && first != s.current());
  QList<Row> rows;
  auto list = [&](bool trash, int count) {
    auto res = s.call(trash ? MYPASS_TRASH : MYPASS_LIVE);
    qInfo() << "list" << trash << "status" << res.status << "bytes"
            << res.payload.bytes.size();
    return res.status == MYPASS_OK &&
           parseList(res.payload.bytes, trash, rows) && rows.size() == count;
  };
  CHECK(list(false, 0));
  auto origin =
      QByteArray(reinterpret_cast<const char *>(create.durable.data()), 16);
  auto proof = s.call(MYPASS_RECONCILE, origin);
  CHECK(proof.status == MYPASS_OK && proof.payload.bytes.isEmpty());
  origin[0] = char(origin[0] ^ 1);
  CHECK(s.call(MYPASS_RECONCILE, origin).status == MYPASS_MISSING);
  auto insert = s.call(MYPASS_INSERT, note("Test entry", "synthetic text"));
  qInfo() << "insert status" << insert.status;
  CHECK(insert.status == MYPASS_COMMITTED);
  CHECK(list(false, 1));
  const auto v1 = rows.first().ref;
  CHECK(insert.payload.bytes.mid(16, 32) == reference(v1));
  const auto key =
      QByteArray(reinterpret_cast<const char *>(insert.durable.data()), 16);
  auto receipt = s.call(MYPASS_RECONCILE, key);
  CHECK(receipt.status == MYPASS_OK &&
        receipt.payload.bytes == insert.payload.bytes);
  auto edit = s.call(MYPASS_REPLACE,
                     reference(v1) + note("Revised", "synthetic revision"));
  qInfo() << "edit status" << edit.status;
  CHECK(edit.status == MYPASS_COMMITTED && list(false, 1));
  auto v2 = rows.first().ref;
  CHECK(v2.id == v1.id && v2.revision != v1.revision);
  const auto currentSession=s.current();
  const auto staleRead=s.call(MYPASS_READ_LOCAL,reference(v1));
  CHECK(staleRead.status==MYPASS_STALE_ITEM && staleRead.definitelyNotCommitted &&
        staleRead.payload.bytes.isEmpty() && s.current()==currentSession);
  const auto staleDelete=s.call(MYPASS_DELETE,reference(v1));
  CHECK(staleDelete.status==MYPASS_STALE_ITEM && staleDelete.definitelyNotCommitted &&
        staleDelete.durable!=Id{} && staleDelete.payload.bytes.isEmpty() && s.current()==currentSession);
  CHECK(list(false,1) && rows.first().ref.revision==v2.revision && list(true,0));
  auto read = s.call(MYPASS_READ_LOCAL, reference(v2));
  CHECK(read.status == MYPASS_OK);
  CHECK(QJsonDocument::fromJson(read.payload.bytes)
            .object()
            .value("secure_note")
            .toObject()
            .value("title") == "Revised");
  wipe(read.payload.bytes);
  auto del = s.call(MYPASS_DELETE, reference(v2));
  qInfo() << "trash status" << del.status;
  CHECK(del.status == MYPASS_COMMITTED && list(false, 0) && list(true, 1));
  CHECK(rows.first().ref.id == v1.id &&
        rows.first().ref.revision != v2.revision);
  const auto retired = s.current();
  CHECK(s.lock() == MYPASS_OK && s.current() != retired);
  CHECK(s.close() == MYPASS_OK);
  CHECK(s.open(path) == MYPASS_OK);
  auto unlock = s.call(MYPASS_UNLOCK, pass);
  qInfo() << "unlock status" << unlock.status;
  CHECK(unlock.status == MYPASS_OK && list(true, 1));
  CHECK(rows.first().ref.id == v1.id);
  auto restore = s.call(MYPASS_RESTORE, reference(rows.first().ref));
  qInfo() << "restore status" << restore.status;
  CHECK(restore.status == MYPASS_COMMITTED && list(true, 0) && list(false, 1));
  const auto oldSession = s.current();
  CHECK(s.lock() == MYPASS_OK);
  CHECK(s.call(MYPASS_UNLOCK, pass).status == MYPASS_OK &&
        s.current() != oldSession);
  Session::Pending p;
  CHECK(s.begin(MYPASS_LIVE, {}, p) == MYPASS_OK);
  auto stale = p;
  stale.expected = oldSession;
  Lease foreign;
  int wrongPoll = s.poll(stale, foreign), wrongCancel = s.cancel(stale);
  qInfo() << "stale poll/cancel" << wrongPoll << wrongCancel;
  CHECK(wrongPoll < 0 && !foreign.owned && wrongCancel < 0);
  auto other = p;
  other.admission = token();
  CHECK(s.poll(other, foreign) < 0 && !foreign.owned && s.cancel(other) < 0);
  Lease lease;
  CHECK(s.wait(p, lease) == MYPASS_OK && lease.length == 77);
  CHECK(s.lock() == MYPASS_OK);
  Buffer blocked;
  blocked.bytes.resize(qsizetype(lease.length));
  int revoked = mypass_local_v2_reply_copy(
      lease.id.data(), reinterpret_cast<uint8_t *>(blocked.bytes.data()),
      lease.length);
  int released = lease.release();
  qInfo() << "copy after revocation and release" << revoked << released;
  CHECK(revoked < 0 && released == MYPASS_OK);
  CHECK(s.close() == MYPASS_OK);
  qInfo() << "PASS linked create, receipt, edit, read, trash, reopen, unlock, "
             "restore, stale session, admission and lease";
  return true;
}
// Both files are temporary test vaults created here, with the same invented
// passphrase. A successful ordinary lock must retain the original vault ID.
inline bool boundIdentityTest(const QString &root) {
  const auto first = root + "/identity-a.mypass";
  const auto other = root + "/identity-b.mypass";
  const QByteArray password = "identity-synthetic-test-only";
  Session replacement;
  CHECK(replacement.open(other.toUtf8()) == MYPASS_OK);
  CHECK(replacement.call(MYPASS_CREATE, password).status == MYPASS_COMMITTED);
  CHECK(replacement.lock() == MYPASS_OK && replacement.close() == MYPASS_OK);
  Session bound;
  CHECK(bound.open(first.toUtf8()) == MYPASS_OK);
  CHECK(bound.call(MYPASS_CREATE, password).status == MYPASS_COMMITTED);
  CHECK(bound.lock() == MYPASS_OK);
  CHECK(QFile::rename(first, first + ".saved"));
  CHECK(QFile::rename(other, first));
  const auto locked = bound.current();
  const auto refused = bound.call(MYPASS_UNLOCK, password);
  // Engine::unlock intentionally maps an authenticated but different vault ID
  // to Authentication, just like an invalid encrypted document. No promotion.
  CHECK(refused.status == MYPASS_AUTHENTICATION && refused.payload.bytes.isEmpty() &&
        bound.current() == locked);
  const auto hidden = bound.call(MYPASS_LIVE);
  CHECK(hidden.status == MYPASS_LOCKED && hidden.payload.bytes.isEmpty() &&
        bound.current() == locked);
  CHECK(QFile::rename(first, other));
  CHECK(QFile::rename(first + ".saved", first));
  CHECK(bound.call(MYPASS_UNLOCK, password).status == MYPASS_OK &&
        bound.current() != locked);
  CHECK(bound.lock() == MYPASS_OK && bound.close() == MYPASS_OK);
  qInfo() << "PASS same-client replacement rejected, original restored and unlocked";
  return true;
}

// Only the active, visible detail page belongs to the current request.
// A dismissed form can remain in the QObject tree until deleteLater runs.
inline QWidget *nativeForm(Window &w) {
  auto column=w.findChild<QStackedWidget*>("detailColumn");
  if (!column || QApplication::activeModalWidget()) return nullptr;
  auto form=column->currentWidget();
  return form && form->isVisible() && form->objectName()=="nativeEditor" ? form : nullptr;
}
inline QWidget *startForm(Window &w,QAbstractButton *action) {
  QApplication::setActiveWindow(w.window());
  QCoreApplication::processEvents();
  if (!action || !action->isEnabled() || nativeForm(w)) return nullptr;
  action->click();
  QElapsedTimer elapsed;elapsed.start();
  do {
    QCoreApplication::processEvents();
    if (w.settled() && w.isActiveWindow() && nativeForm(w)) return nativeForm(w);
    QThread::msleep(2);
  } while (elapsed.elapsed()<10000 && !QApplication::activeModalWidget());
  return nullptr;
}
inline bool formClick(QWidget *form,QDialogButtonBox::StandardButton action) {
  auto box=form ? form->findChild<QDialogButtonBox*>() : nullptr;
  auto button=box ? box->button(action) : nullptr;
  if (!button || !button->isVisible() || !button->isEnabled()) return false;
  button->click();return true;
}
inline bool renderForm(Window &w,const QString &kind) {
  const auto dir=qEnvironmentVariable("MYPASS_RENDER_DIR");
  if (dir.isEmpty()) return true;
  QCoreApplication::processEvents();
  return nativeForm(w) && w.grab().save(QDir(dir).filePath("mypass-desktop-"+kind+"-editor.png"));
}
inline bool uiTest(Window &w) {
  w.resize(510, 420);
  w.show();
  auto button = [&](const char *n) { return w.findChild<QPushButton *>(n); };
  auto pw = w.findChild<QLineEdit *>("password");
  auto tree = w.findChild<QTreeWidget *>();
  auto category = w.findChild<QComboBox *>("types");
  auto wait = [&] {
    QElapsedTimer elapsed;
    elapsed.start();
    do {
      QCoreApplication::processEvents();
      QThread::msleep(2);
    } while (!w.settled() && elapsed.elapsed() < 65000);
    QCoreApplication::processEvents();
    qInfo() << "view" << w.message();
    return w.settled();
  };
  CHECK(wait() && pw && tree && category && category->findText("Trash")>=0);
  CHECK(fixtureSetMaster(pw,"synthetic-view-only-passphrase"));
  auto confirmation = w.findChild<QLineEdit *>("confirmation");
  CHECK(confirmation && confirmation->isVisible());
  CHECK(fixtureSetMaster(confirmation,"synthetic-view-only-passphrase"));
  button("enter")->click();
  CHECK(wait() && w.fixtureBusyProofDenial());
  CHECK(wait() && button("new")->isEnabled() && pw->text().isEmpty() &&
        confirmation->text().isEmpty());
  auto column=w.findChild<QStackedWidget*>("detailColumn");
  auto back=w.findChild<QToolButton*>("backToList");
  auto listPane=w.findChild<QWidget*>("listPane");
  auto nav=w.findChild<QListWidget*>("vaultNavigation");
  CHECK(column && back && listPane && nav && listPane->isVisible() && !column->isVisible());
  w.resize(1100,640);
  QCoreApplication::processEvents();
  CHECK(nav->isVisible() && listPane->isVisible() && column->isVisible() && column->currentIndex()==0);
  const auto priorWarning=w.message();
  auto *hint=w.findChild<QLabel*>("emptyVaultList");
  auto *emptyIcon=w.findChild<QLabel*>("emptyVaultGlyph");
  CHECK(emptyIcon);
  auto *plus=w.findChild<QToolButton*>("newItem");
  CHECK(hint && plus && plus->menu() && plus->menu()->actions().size()==6);
  CHECK(button("newLogin") && !button("newLogin")->isVisible() && !button("new")->isVisible());
  for (int i=0;i<category->count();++i) {
    if (category->itemText(i)=="Trash") continue;
    category->setCurrentIndex(i);
    CHECK(plus->isVisible() && plus->isEnabled() && hint->isVisible() && tree->isVisible());
  }
  category->setCurrentIndex(0);
  for (auto *action:plus->menu()->actions()) {
    QApplication::setActiveWindow(&w);
    QCoreApplication::processEvents();
    action->trigger();
    CHECK(wait() && nativeForm(w));
    CHECK(formClick(nativeForm(w),QDialogButtonBox::Cancel) && wait() && !nativeForm(w));
  }
  CHECK(!tree->topLevelItemCount() && hint->isVisible());
  auto note = [&](bool editing,bool cancel) {
    auto form=startForm(w,button(editing?"edit":"new"));
    CHECK(form);
    auto name=form->findChild<QLineEdit*>("noteTitle");
    auto body=form->findChild<QPlainTextEdit*>("noteBody");
    CHECK(name && body);
    if (editing) CHECK(name->text()=="UI note" && body->toPlainText()=="Synthetic body");
    name->setText(cancel?"discard":editing?"UI updated":"UI note");
    body->setPlainText(cancel?"discard draft":"Synthetic body");
    if (!editing && !cancel) CHECK(renderForm(w,"note"));
    CHECK(formClick(form,cancel?QDialogButtonBox::Cancel:QDialogButtonBox::Save));
    return wait() && !nativeForm(w);
  };
  CHECK(note(false,true) && !tree->topLevelItemCount());
  CHECK(note(false,false));
  CHECK(wait() && tree->topLevelItemCount() == 1 && !hint->isVisible());
  category->setCurrentIndex(1);
  CHECK(tree->isVisible() && hint->isVisible() && hint->text()=="No items in this folder");
  category->setCurrentIndex(0);
  CHECK(!hint->isVisible());
  tree->setCurrentItem(tree->topLevelItem(0));
  CHECK(wait() && w.findChild<QLabel*>("detailInformation")->text()=="Synthetic body");
  CHECK(button("attachFile") && button("attachFile")->isVisible() && !QApplication::activeModalWidget());
  CHECK(column->currentIndex()==1 && column->isVisible() && tree->isVisible());
  w.resize(510,420);
  QCoreApplication::processEvents();
  CHECK(!column->isVisible() && tree->isVisible());
  tree->itemClicked(tree->currentItem(),0);
  CHECK(column->isVisible() && !tree->isVisible() && back->isVisible());
  back->click();
  CHECK(tree->isVisible() && !column->isVisible() && !back->isVisible());
  w.resize(1100,640);
  QCoreApplication::processEvents();
  qInfo() << "PASS persistent empty details and narrow list/detail navigation";
  const auto oldNote=w.fixtureSelected();
  CHECK(oldNote.id!=Id{});
  // The editor opens only after the explicit read reply has arrived.
  CHECK(note(true,true) && w.fixtureSelected().revision==oldNote.revision);
  CHECK(note(true,false) && tree->topLevelItemCount()==1);
  tree->setCurrentItem(tree->topLevelItem(0));
  CHECK(wait());
  const auto editedNote=w.fixtureSelected();
  CHECK(editedNote.id==oldNote.id && editedNote.revision!=oldNote.revision);
  auto *staleClipboard=QApplication::clipboard();
  staleClipboard->setText("owned stale selection sentinel",QClipboard::Clipboard);
  const auto staleMessage=withRetirementWarning("Entry changed. Open it again.",priorWarning);
  for (int op : { MYPASS_READ_LOCAL, MYPASS_DELETE }) {
    w.fixtureOldItem(op,oldNote);
    CHECK(wait() && w.message()==staleMessage &&
          tree->topLevelItemCount()==1 && button("new")->isEnabled() &&
          !button("resolve")->isVisible() && !pw->isVisible() &&
          staleClipboard->text(QClipboard::Clipboard)=="owned stale selection sentinel");
    tree->setCurrentItem(tree->topLevelItem(0));
    CHECK(wait() && w.fixtureSelected().revision==editedNote.revision);
  }
  staleClipboard->clear(QClipboard::Clipboard);
  button("move")->click();
  CHECK(wait() && tree->topLevelItemCount() == 0);
  CHECK(hint->isVisible() && plus->isVisible());
  category->setCurrentIndex(category->findText("Trash"));
  CHECK(wait() && tree->topLevelItemCount() == 1 && !plus->isVisible() && !hint->isVisible());
  button("lock")->click();
  CHECK(tree->topLevelItemCount() == 0 && wait() && pw->isVisible() &&
        button("enter")->isEnabled());
  CHECK(fixtureSetMaster(pw,"synthetic-view-only-passphrase"));
  button("enter")->click();
  CHECK(wait() && tree->topLevelItemCount() == 1 && category->isEnabled());
  CHECK(category->currentText()=="Trash" && nav->currentRow()==category->currentIndex());
  CHECK(w.fixtureFailedCleanup() && wait() && w.message().contains("Cleanup did not run") && tree->topLevelItemCount()==1);
  tree->setCurrentItem(tree->topLevelItem(0));
  button("move")->click();
  CHECK(wait() && tree->topLevelItemCount() == 0);
  CHECK(!plus->isVisible() && hint->isVisible() && hint->text()=="Trash is empty");
  category->setCurrentIndex(0);
  CHECK(wait() && tree->topLevelItemCount() == 1);
  // Client validation must preserve the draft without submitting a write.
  {
    auto form=startForm(w,button("new"));
    CHECK(form);
    auto name=form->findChild<QLineEdit*>("noteTitle");
    auto body=form->findChild<QPlainTextEdit*>("noteBody");
    auto warning=form->findChild<QLabel*>("nativeWarning");
    CHECK(name && body && warning);
    name->setText("Synthetic denied note");
    body->setPlainText(QString(65537,QChar('a')));
    CHECK(formClick(form,QDialogButtonBox::Save) && wait() && nativeForm(w)==form);
    CHECK(warning->isVisible() && !warning->text().isEmpty() && body->toPlainText().size()==65537);
    CHECK(formClick(form,QDialogButtonBox::Cancel) && wait() && !nativeForm(w));
    CHECK(tree->topLevelItemCount()==1 && button("new")->isEnabled() && !button("resolve")->isVisible());
  }
  auto ids = [&] {
    QSet<QString> result;
    for (int i = 0; i < tree->topLevelItemCount(); ++i)
      result.insert(tree->topLevelItem(i)->data(0, Qt::UserRole + 1).toString());
    return result;
  };
  auto find = [&](const QString &id) -> QTreeWidgetItem * {
    for (int i = 0; i < tree->topLevelItemCount(); ++i)
      if (tree->topLevelItem(i)->data(0, Qt::UserRole + 1).toString() == id)
        return tree->topLevelItem(i);
    return nullptr;
  };
  const auto initial = ids();
  CHECK(button("newLogin") && button("newLogin")->isEnabled());
  QString first, second;
  bool revealed = true, inactiveDenied = true;
  auto addLogin = [&](const QString &name, const QString &secret, QString &id,
                      const QString &website = QStringLiteral("https://example.invalid"), bool extras=false) {
    const auto before = ids();
    auto dialog=startForm(w,button("newLogin"));
    if (!dialog) return false;
    {
      auto title = dialog->findChild<QLineEdit *>("loginTitle");
      auto site = dialog->findChild<QLineEdit *>("loginOrigin");
      auto user = dialog->findChild<QLineEdit *>("loginUsername");
      auto pass = dialog->findChild<QLineEdit *>("loginPassword");
      auto reveal = dialog->findChild<QPushButton *>("loginReveal");
      auto shownText = dialog->findChild<QLabel *>("loginRevealedPassword");
      auto actions = dialog->findChild<QDialogButtonBox *>();
      if (!title || title->isVisible() || !site || !user || !pass || !reveal || !shownText || !actions) {
        return false;
      }
      site->setText(website);
      user->setText(name);
      auto generate = dialog->findChild<QPushButton *>("generatePassword");
      if (!generate) { return false; }
      generate->click();
      if (pass->text().size() != 24 || pass->echoMode() != QLineEdit::Password) {
        return false;
      }
      if(first.isEmpty()){
        auto length=dialog->findChild<QSpinBox*>("generatorLength");
        auto options=dialog->findChild<QPushButton*>("generatorOptions");
        CHECK(length&&options&&options->menu()&&options->menu()->actions().size()==5);
        const auto choices=options->menu()->actions();
        CHECK(length->value()==24&&choices[0]->isChecked()&&choices[1]->isChecked()&&choices[2]->isChecked()&&choices[3]->isChecked()&&!choices[4]->isChecked());
        length->setValue(32);choices[1]->trigger();choices[4]->trigger();
        auto saved=generatorSettings();CHECK(saved&&saved->length==32&&saved->classes==13&&saved->avoid);
        generate->click();CHECK(pass->text().size()==32&&pass->echoMode()==QLineEdit::Password);
        for(QChar c:pass->text())CHECK(!c.isUpper()&&!QStringLiteral("01IlO").contains(c));
        // The same canonical owner API is used by the actual browser host.
        CHECK(generatorSettings("class0",false)&&generatorSettings("class3",false)&&generatorSettings("length",48)&&generatorSettings("avoid",false));
        generate->click();CHECK(length->value()==48&&pass->text().size()==48&&pass->echoMode()==QLineEdit::Password);
        for(QChar c:pass->text())CHECK(c>='0'&&c<='9');
        CHECK(!choices[0]->isChecked()&&!choices[1]->isChecked()&&choices[2]->isChecked()&&!choices[3]->isChecked()&&!choices[4]->isChecked());
        for(int i=0;i<4;++i)CHECK(generatorSettings(QString("class%1").arg(i),true));
        CHECK(generatorSettings("length",24)&&generatorSettings("avoid",false));
        generate->click();saved=generatorSettings();CHECK(saved&&saved->length==24&&saved->classes==15&&!saved->avoid&&length->value()==24&&pass->text().size()==24);
        std::fputs("Actual login editor generator controls and canonical external settings passed\n",stderr);
      }
      pass->setText(secret);
      if (extras) {
        auto notes=dialog->findChild<QPlainTextEdit*>("loginNotes");
        auto key=dialog->findChild<QLineEdit*>("loginTotp");
        if (!notes || !key || key->echoMode()!=QLineEdit::Password) { return false; }
        notes->setPlainText("Linked fixture notes");
        key->setText("JBSWY3DPEHPK3PXP");
      }
      const bool masked = pass->echoMode() == QLineEdit::Password &&
                          !shownText->isVisible() && fixtureDisplay(shownText).isEmpty();
      // Only an active window may reveal a masked draft.
      QApplication::setActiveWindow(nullptr);
      const bool inactive = !dialog->isActiveWindow();
      QMetaObject::invokeMethod(reveal, "pressed");
      inactiveDenied = inactiveDenied && inactive && !shownText->isVisible() && fixtureDisplay(shownText).isEmpty();
      QMetaObject::invokeMethod(reveal, "released");
      QApplication::setActiveWindow(&w);
      const bool active = dialog->isActiveWindow();
      QMetaObject::invokeMethod(reveal, "pressed");
      const bool shown = active && shownText->isVisible() && shownText->text().isEmpty() && fixtureDisplay(shownText) == secret &&
                         shownText->textInteractionFlags() == Qt::NoTextInteraction &&
                         pass->echoMode() == QLineEdit::Password;
      QMetaObject::invokeMethod(reveal, "released");
      revealed = revealed && (masked && shown && !shownText->isVisible() &&
                               fixtureDisplay(shownText).isEmpty());
      CHECK(masked && pass->echoMode()==QLineEdit::Password);
      if (extras) CHECK(renderForm(w,"login"));
      CHECK(formClick(dialog,QDialogButtonBox::Save));
    }
    if (!wait() || nativeForm(w)) return false;
    const auto added = ids() - before;
    if (added.size() != 1)
      return false;
    id = *added.begin();
    return true;
  };
  CHECK(addLogin("synthetic-one", "test-only-password-one", first));
  CHECK(addLogin("synthetic-two", "test-only-password-two", second));
  CHECK(inactiveDenied);
  CHECK(revealed);
  CHECK(first != second && !initial.contains(first) &&
        !initial.contains(second) && ids().size() == 3);
  CHECK(find(first)->text(0) == "example.invalid" && find(second)->text(0) == "example.invalid");
  CHECK(find(first)->text(2) == "synthetic-one" && find(second)->text(2) == "synthetic-two");
  CHECK(find(first)->data(0,smallthingz::SummaryDelegate::Subtitle).toString() ==
        QStringLiteral("synthetic-one"));
  CHECK(find(second)->data(0,smallthingz::SummaryDelegate::Subtitle).toString() ==
        QStringLiteral("synthetic-two"));
  auto search = w.findChild<QLineEdit *>("searchVault");
  auto types = w.findChild<QComboBox *>("types");
  CHECK(search && types);
  search->setText("no matching fixture");
  CHECK(hint->isVisible() && hint->text()=="No matching items" && tree->isVisible());
  CHECK(emptyIcon->isVisible() && emptyIcon->property("symbol").toString()=="edit-find");
  CHECK(!emptyIcon->geometry().intersects(hint->geometry()) || emptyIcon->geometry().bottom()<hint->geometry().center().y()-hint->fontMetrics().height()/2);
  if (qEnvironmentVariableIsSet("MYPASS_SEARCH_TIMING")) {
    QElapsedTimer elapsed;elapsed.start();
    for (int i=0;i<100;++i) search->setText(i%2 ? "synthetic-one" : "synthetic-noe");
    std::fprintf(stderr,"Qt search %d rows, %lld us per edit\n",tree->topLevelItemCount(),static_cast<long long>(elapsed.nsecsElapsed()/100000));
  }
  search->setText("synthetic-one");
  CHECK(!hint->isVisible());
  CHECK(!find(first)->isHidden() && find(second)->isHidden());
  auto fuzzy=w.findChild<QAction *>("fuzzySearch");
  CHECK(fuzzy && fuzzy->isCheckable());
  if (!fuzzy->isChecked()) fuzzy->trigger();
  types->setCurrentIndex(2);
  search->setText("synthetic-noe");
  CHECK(find(first)->isHidden());
  types->setCurrentIndex(1);
  CHECK(!find(first)->isHidden());
  fuzzy->trigger();
  CHECK(find(first)->isHidden());
  fuzzy->trigger();
  CHECK(!find(first)->isHidden());
  CHECK(mp::searchRank<char16_t>(u"cbhs",u"chbs",true)==3);
  CHECK(mp::searchRank<char16_t>(u"cbhs",u"chbs",false)==4);
  // One-edit windows at either boundary and a shortest suffix.
  for (const auto key : {u"xbc",u"bc",u"bac",u"axbc",u"ac",u"zzbc",u"zzbac"})
    CHECK(mp::searchRank<char16_t>(key,u"abc",true)==3);
  for (const auto key : {u"zz",u"zzz",u"xxc",u"c"})
    CHECK(mp::searchRank<char16_t>(key,u"abc",true)==4);
  CHECK(mp::searchRank<char16_t>(u"zzé中b",u"中éb",true)==3);
  CHECK(mp::searchRank<char16_t>(u"xé",u"bé",true)==4);
  std::u16string capped(128,u'a'), longer(129,u'a');
  CHECK(mp::searchRank<char16_t>(std::u16string(127,u'a'),capped,true)==3);
  CHECK(mp::searchRank<char16_t>(capped,longer,true)==4);
  CHECK(mp::searchRank<char16_t>(std::u16string(u"z")+longer,longer,true)==2);
  for (int best=0; best<=4; ++best)
    for (const auto key : {u"cbhs",u"cbhs.test",u"x.cbhs",u"chbs",u"other"})
      CHECK(mp::searchRank<char16_t>(key,u"cbhs",true,best)==
            std::min(best,mp::searchRank<char16_t>(key,u"cbhs",true)));
  search->clear();
  types->setCurrentIndex(1);
  CHECK(!find(first)->isHidden() && !find(second)->isHidden());
  for (const auto &id : initial) CHECK(find(id)->isHidden());
  types->setCurrentIndex(0);
  {
    const auto origin=QStringLiteral("https://example.invalid");
    CHECK(websiteMatches(origin+"/login?next=/",origin));
    for (auto bad : {"http://example.invalid","https://other.example.invalid",
                     "https://example.invalid:8443","https://example.invalid.other",
                     "https://a@example.invalid","https://example.invalid@example.org","example.invalid"})
      CHECK(!websiteMatches(bad,origin));
    auto fill=button("browserFill");
    auto cancel=button("cancelBrowser");
    CHECK(fill && cancel && !fill->isVisible());
    int responses=0;
    bool approved=false;
    auto receive=[&](const LoginData *entry){
      ++responses;
      approved=entry && entry->username=="synthetic-two" && entry->password=="test-only-password-two";
    };
    QApplication::setActiveWindow(&w);
    CHECK(w.offerBrowser("https://other.invalid",receive));
    CHECK(!tree->currentItem() && !fill->isEnabled());
    tree->setCurrentItem(find(first));
    CHECK(!fill->isEnabled() && !responses);
    cancel->click();
    CHECK(responses==1 && !approved && !fill->isVisible());
    CHECK(w.offerBrowser(origin,receive));
    CHECK(!w.offerBrowser(origin,receive));
    // Two eligible accounts: never preselect an arbitrary first login.
    CHECK(!tree->currentItem() && tree->selectedItems().isEmpty() && !fill->isEnabled());
    tree->setCurrentItem(find(second));
    CHECK(fill->isEnabled() && responses==1);
    fill->click();
    CHECK(wait() && responses==2 && approved && !fill->isVisible());
    CHECK(QApplication::clipboard()->text()!="test-only-password-two");
  }
  // Exercise the actual linked detail read and explicit export through Qt's
  // private offscreen clipboard. The offscreen platform need not report native
  // ownership; the ownership predicate below tests BOTH branches explicitly.
  CHECK(QApplication::platformName() == "offscreen");
  auto *clipboard = QApplication::clipboard();
  clipboard->setText("synthetic-before-copy", QClipboard::Clipboard);
  const bool primary = clipboard->supportsSelection();
  if (primary) clipboard->setText("synthetic-primary", QClipboard::Selection);
  auto *detail = w.findChild<QLabel *>("detailInformation");
  auto *detailSecret = w.findChild<QLabel *>("detailRevealedPassword");
  CHECK(detail && detailSecret);
  QApplication::setActiveWindow(&w);
  QCoreApplication::processEvents();
  CHECK(w.isActiveWindow());
  tree->setCurrentItem(find(first));
  CHECK(detail->text().contains("synthetic-one") &&
        !detail->text().contains("test-only-password-one") &&
        fixtureDisplay(detailSecret).isEmpty());
  CHECK(!button("details"));
  CHECK(wait() && detail->text().contains("https://example.invalid") &&
        !detail->text().contains("test-only-password-one"));
  button("revealPassword")->click();
  CHECK(wait() && detailSecret->text().isEmpty() && fixtureDisplay(detailSecret)=="test-only-password-one" &&
        detailSecret->textInteractionFlags()==Qt::NoTextInteraction &&
        clipboard->text(QClipboard::Clipboard)=="synthetic-before-copy");
  QElapsedTimer revealTime; revealTime.start();
  while (!fixtureDisplay(detailSecret).isEmpty() && revealTime.elapsed()<6500) {
    QCoreApplication::processEvents(); QThread::msleep(15);
  }
  CHECK(fixtureDisplay(detailSecret).isEmpty());
  button("revealPassword")->click();
  CHECK(wait() && fixtureDisplay(detailSecret)=="test-only-password-one");
  tree->setCurrentItem(find(second));
  CHECK(fixtureDisplay(detailSecret).isEmpty());
  tree->setCurrentItem(find(first));
  button("copyPassword")->click();
  CHECK(wait() && clipboard->text(QClipboard::Clipboard)=="test-only-password-one" &&
        fixtureDisplay(detailSecret).isEmpty());
  const auto marker = clipboard->mimeData(QClipboard::Clipboard)->data("application/x-mypass-copy-lease");
  CHECK(marker.size()==16 && ownsCopyLease(true,marker,marker) &&
        !ownsCopyLease(false,marker,marker) && !ownsCopyLease(true,marker,{}) &&
        !ownsCopyLease(true,{},{}));
  // Replacement by newer clipboard content must survive the original lease.
  clipboard->setText("synthetic-newer-owner", QClipboard::Clipboard);
  ClipboardLease::instance().fixtureExpire();
  CHECK(clipboard->text(QClipboard::Clipboard)=="synthetic-newer-owner");
  button("copyPassword")->click();
  CHECK(wait() && clipboard->text(QClipboard::Clipboard)=="test-only-password-one");
  const auto marker2 = clipboard->mimeData(QClipboard::Clipboard)->data("application/x-mypass-copy-lease");
  CHECK(marker2.size()==16 && marker2!=marker && !ownsCopyLease(true,marker,marker2));
  button("revealPassword")->click();
  CHECK(wait() && fixtureDisplay(detailSecret)=="test-only-password-one");
  button("lock")->click();
  CHECK(wait() && !detailSecret->isVisible() && fixtureDisplay(detailSecret).isEmpty() &&
        clipboard->text(QClipboard::Clipboard)=="test-only-password-one");
  const bool reportsOwnership = clipboard->ownsClipboard();
  ClipboardLease::instance().fixtureExpire();
  CHECK(reportsOwnership ? clipboard->text(QClipboard::Clipboard).isEmpty()
                         : clipboard->text(QClipboard::Clipboard)=="test-only-password-one");
  if (primary) CHECK(clipboard->text(QClipboard::Selection)=="synthetic-primary");
  // This is a private synthetic clipboard. Clear fixture content regardless
  // of offscreen ownership limitations, never claim native compositor proof.
  clipboard->clear(QClipboard::Clipboard);
  if (primary) clipboard->clear(QClipboard::Selection);
  CHECK(fixtureSetMaster(pw,"synthetic-view-only-passphrase"));
  button("enter")->click();
  CHECK(wait() && ids().contains(first) && ids().contains(second));
  std::fprintf(stderr, "PASS linked details, reveal timeout/selection/lock, copy lease and replacement\n");
  bool editedLogin = false, lockRemasked = false;
  auto openLogin = [&](const QString &id, const QString &name,
                       const QString &before, bool lockDuringReveal) {
    auto row = find(id);
    if (!row)
      return false;
    tree->setCurrentItem(row);
    if (!wait()) return false;
    auto dialog=startForm(w,button("edit"));
    if (!dialog) return false;
    {
      auto site = dialog->findChild<QLineEdit *>("loginOrigin");
      auto user = dialog->findChild<QLineEdit *>("loginUsername");
      auto pass = dialog->findChild<QLineEdit *>("loginPassword");
      auto reveal = dialog->findChild<QPushButton *>("loginReveal");
      auto shownText = dialog->findChild<QLabel *>("loginRevealedPassword");
      auto actions = dialog->findChild<QDialogButtonBox *>();
      if (!site || !user || !pass || !reveal || !shownText || !actions ||
          site->text() != "https://example.invalid" || user->text() != name ||
          pass->text() != before || pass->echoMode() != QLineEdit::Password) {
        return false;
      }
      if (lockDuringReveal) {
        pass->setText("must-not-commit");
        QMetaObject::invokeMethod(reveal, "pressed");
        const bool shown = shownText->isVisible() && fixtureDisplay(shownText) == "must-not-commit";
        button("lock")->click();
        lockRemasked = shown && pass->echoMode() == QLineEdit::Password &&
                       !shownText->isVisible() && fixtureDisplay(shownText).isEmpty();
      } else {
        pass->setText("test-only-password-updated");
        editedLogin = true;
        actions->button(QDialogButtonBox::Save)->click();
      }
    }
    return wait() && !nativeForm(w);
  };
  CHECK(openLogin(first, "synthetic-one", "test-only-password-one", false) &&
        editedLogin && ids().contains(first) && ids().contains(second));
  CHECK(openLogin(second, "synthetic-two", "test-only-password-two", true) &&
        lockRemasked && tree->topLevelItemCount() == 0 && pw->isVisible() &&
        !button("newLogin")->isEnabled());
  CHECK(fixtureSetMaster(pw,"synthetic-view-only-passphrase"));
  button("enter")->click();
  CHECK(wait() && ids().size() == 3 && ids().contains(first) && ids().contains(second));
  QString cardId, identityId;
  auto createExtra = [&](const char *action,
                         const std::function<bool(QWidget *)> &fill, QString &id) {
    if (!button(action) || !button(action)->isEnabled()) return false;
    const auto before = ids();
    auto dialog=startForm(w,button(action));
    if (!dialog || !fill(dialog) || !wait() || nativeForm(w)) return false;
    const auto added = ids() - before;
    if (added.size() != 1) return false;
    id = *added.begin();
    return true;
  };
  CHECK(createExtra("newCard", [&](QWidget *dialog) {
    auto title = dialog->findChild<QLineEdit *>("supplementalTitle");
    auto holder = dialog->findChild<QLineEdit *>("cardHolder");
    auto number = dialog->findChild<QLineEdit *>("cardNumber");
    auto cvv = dialog->findChild<QLineEdit *>("cardCvv");
    auto month = dialog->findChild<QSpinBox *>("cardMonth");
    auto year = dialog->findChild<QSpinBox *>("cardYear");
    auto revealNumber = dialog->findChild<QPushButton *>("cardRevealNumber");
    auto revealCvv = dialog->findChild<QPushButton *>("cardRevealCvv");
    auto shown = dialog->findChild<QLabel *>("cardRevealed");
    auto actions = dialog->findChild<QDialogButtonBox *>();
    if (!title || !holder || !number || !cvv || !month || !year ||
        !revealNumber || !revealCvv || !shown || !actions) return false;
    title->setText("Synthetic card");
    holder->setText("Fixture holder");
    number->setText("１２３４５６７８");
    cvv->setText("000");
    month->setValue(12);
    year->setValue(2030);
    actions->button(QDialogButtonBox::Save)->click();
    if (!dialog->isVisible()) return false; // non-ASCII digits rejected
    number->setText("0000000000000000");
    if (number->echoMode() != QLineEdit::Password || cvv->echoMode() != QLineEdit::Password ||
        shown->isVisible() || !fixtureDisplay(shown).isEmpty()) return false;
    CHECK(renderForm(w,"card"));
    QMetaObject::invokeMethod(revealNumber, "pressed");
    const bool pan = shown->isVisible() && fixtureDisplay(shown) == number->text() &&
                     shown->textInteractionFlags() == Qt::NoTextInteraction;
    QMetaObject::invokeMethod(revealCvv, "pressed");
    const bool code = shown->isVisible() && fixtureDisplay(shown) == cvv->text();
    QEvent inactive(QEvent::WindowDeactivate);
    QCoreApplication::sendEvent(dialog, &inactive);
    const bool remasked = !shown->isVisible() && fixtureDisplay(shown).isEmpty();
    QMetaObject::invokeMethod(revealCvv, "released");
    if (!pan || !code || !remasked || shown->isVisible() || !fixtureDisplay(shown).isEmpty()) return false;
    actions->button(QDialogButtonBox::Save)->click();
    return true;
  }, cardId));
  CHECK(createExtra("newIdentity", [&](QWidget *dialog) {
    auto title = dialog->findChild<QLineEdit *>("supplementalTitle");
    auto name = dialog->findChild<QLineEdit *>("identityName");
    auto email = dialog->findChild<QLineEdit *>("identityEmail");
    auto phone = dialog->findChild<QLineEdit *>("identityPhone");
    auto address = dialog->findChild<QPlainTextEdit *>("identityAddress");
    auto actions = dialog->findChild<QDialogButtonBox *>();
    if (!title || !name || !email || !phone || !address || !actions) return false;
    title->setText("Synthetic identity");
    name->setText("Fixture person");
    email->setText("fixture@example.invalid");
    phone->setText("000");
    address->setPlainText("Synthetic line one\nSynthetic line two");
    actions->button(QDialogButtonBox::Save)->click();
    return true;
  }, identityId));
  CHECK(ids().size() == 5 && cardId != identityId);
  auto openExtra = [&](const QString &id,
                       const std::function<bool(QWidget *)> &edit) {
    auto row = find(id);
    if (!row) return false;
    tree->setCurrentItem(row);
    if (!wait()) return false;
    auto dialog=startForm(w,button("edit"));
    return dialog && edit(dialog) && wait() && !nativeForm(w);
  };
  CHECK(openExtra(cardId, [&](QWidget *dialog) {
    auto holder = dialog->findChild<QLineEdit *>("cardHolder");
    auto number = dialog->findChild<QLineEdit *>("cardNumber");
    auto cvv = dialog->findChild<QLineEdit *>("cardCvv");
    auto actions = dialog->findChild<QDialogButtonBox *>();
    auto nm=dialog->findChild<QComboBox *>("cardNumberMode"),cm=dialog->findChild<QComboBox *>("cardCvvMode");
    if (!holder || !number || !cvv || !actions || !nm || !cm || holder->text() != "Fixture holder" ||
        !number->text().isEmpty() || !cvv->text().isEmpty() || number->isVisible() || cvv->isVisible() ||
        nm->currentIndex()!=0 || cm->currentIndex()!=0 || !nm->currentText().contains("0000") ||
        number->echoMode() != QLineEdit::Password || cvv->echoMode() != QLineEdit::Password) return false;
    holder->setText("Updated fixture holder");
    actions->button(QDialogButtonBox::Save)->click();
    return true;
  }));
  // Actual ordinary detail controls read only an explicit selected field.
  QApplication::setActiveWindow(&w);QCoreApplication::processEvents();CHECK(w.isActiveWindow());
  tree->setCurrentItem(find(cardId));
  auto panValue=w.findChild<QLabel *>("supplementalValue2"),cvvValue=w.findChild<QLabel *>("supplementalValue4");
  CHECK(panValue&&cvvValue&&panValue->isVisible()&&cvvValue->isVisible()&&
        fixtureDisplay(panValue)=="••••••••"&&fixtureDisplay(cvvValue)=="••••••••");
  CHECK(button("supplementalReveal2")&&button("supplementalCopy4"));
  button("supplementalReveal2")->click();
  CHECK(wait()&&fixtureDisplay(panValue)=="0000000000000000"&&fixtureDisplay(cvvValue)=="••••••••");
  button("supplementalCopy4")->click();
  CHECK(wait()&&clipboard->text()=="000"&&fixtureDisplay(panValue)=="••••••••"&&fixtureDisplay(cvvValue)=="••••••••");
  clipboard->setText("owned supplemental sentinel",QClipboard::Clipboard);
  // The real pending native copy may complete, but the original Window
  // focus epoch is retired before its queued UI receipt can disclose.
  button("supplementalCopy2")->click();
  QEvent supplementalInactive(QEvent::WindowDeactivate);
  QCoreApplication::sendEvent(&w,&supplementalInactive);
  CHECK(wait()&&clipboard->text()=="owned supplemental sentinel"&&fixtureDisplay(panValue)=="••••••••");
  QApplication::setActiveWindow(&w);QCoreApplication::processEvents();CHECK(w.isActiveWindow());
  CHECK(openExtra(cardId,[&](QWidget *dialog){
    auto number=dialog->findChild<QLineEdit *>("cardNumber"),cvv=dialog->findChild<QLineEdit *>("cardCvv");
    auto mode=dialog->findChild<QComboBox *>("cardCvvMode");auto actions=dialog->findChild<QDialogButtonBox *>();
    if(!number||!cvv||!mode||!actions||!number->text().isEmpty()||!cvv->text().isEmpty())return false;
    mode->setCurrentIndex(2);if(cvv->isVisible()||!cvv->text().isEmpty())return false;
    actions->button(QDialogButtonBox::Save)->click();return true;
  }));
  QApplication::setActiveWindow(&w);QCoreApplication::processEvents();CHECK(w.isActiveWindow());
  tree->setCurrentItem(find(cardId));button("supplementalReveal2")->click();
  CHECK(wait()&&fixtureDisplay(panValue)=="0000000000000000");
  button("supplementalCopy4")->click();
  CHECK(wait()&&clipboard->text()=="owned supplemental sentinel"&&fixtureDisplay(panValue)=="••••••••");
  // Model a valid imported identity with presentation-normalized fields.
  // This test-only request uses the same production actor/receipt path.
  tree->setCurrentItem(find(identityId));
  const auto priorIdentity = w.fixtureSelected();
  SupplementalData imported(SupplementalKind::Identity);
  imported.title = "Synthetic identity";
  imported.name = "Fixture person";
  imported.email = "fixture@example.invalid";
  imported.phone = QString::fromUtf8("000\r\n000");
  imported.address = QString::fromUtf8("Synthetic line one\r\nSynthetic\xc2\xa0line two");
  CHECK(imported.valid());
  w.fixtureReplace(priorIdentity, imported.encoded());
  CHECK(wait() && find(identityId));
  // Replacing an entry also reloads the list. Keep the same entry selected
  // with its fresh revision, without revealing any value or reselecting it.
  CHECK(tree->currentItem() == find(identityId));
  const auto importedRef = w.fixtureSelected();
  CHECK(importedRef.id == priorIdentity.id && importedRef.revision != priorIdentity.revision);
  CHECK(openExtra(identityId, [&](QWidget *dialog) {
    auto actions = dialog->findChild<QDialogButtonBox *>();
    if (!actions) return false;
    actions->button(QDialogButtonBox::Save)->click();
    return true;
  }));
  tree->setCurrentItem(find(identityId));
  const auto noOp = w.fixtureSelected();
  CHECK(noOp.id == importedRef.id && noOp.revision == importedRef.revision);
  CHECK(openExtra(identityId, [&](QWidget *dialog) {
    auto name = dialog->findChild<QLineEdit *>("identityName");
    auto address = dialog->findChild<QPlainTextEdit *>("identityAddress");
    auto actions = dialog->findChild<QDialogButtonBox *>();
    if (!name || !address || !actions || name->text() != "Fixture person" ||
        address->toPlainText() != "Synthetic line one\nSynthetic line two") return false;
    name->setText("Updated fixture person");
    actions->button(QDialogButtonBox::Save)->click();
    return true;
  }));
  CHECK(tree->currentItem() == find(identityId));
  const auto editedIdentity = w.fixtureSelected();
  CHECK(editedIdentity.id == importedRef.id && editedIdentity.revision != importedRef.revision);
  CHECK(openExtra(cardId, [&](QWidget *dialog) {
    auto number = dialog->findChild<QLineEdit *>("cardNumber");
    auto reveal = dialog->findChild<QPushButton *>("cardRevealNumber");
    auto shown = dialog->findChild<QLabel *>("cardRevealed");
    auto mode=dialog->findChild<QComboBox *>("cardNumberMode");
    if (!number || !reveal || !shown || !mode || !number->text().isEmpty()||number->isVisible()) return false;
    mode->setCurrentIndex(1);if(!number->isVisible()||!number->text().isEmpty())return false;
    number->setText("1111111111111111");
    QMetaObject::invokeMethod(reveal, "pressed");
    if (!shown->isVisible() || fixtureDisplay(shown) != number->text()) return false;
    button("lock")->click();
    return number->echoMode() == QLineEdit::Password && !shown->isVisible() && fixtureDisplay(shown).isEmpty();
  }));
  CHECK(tree->topLevelItemCount() == 0 && pw->isVisible() &&
        !button("newCard")->isEnabled() && !button("newIdentity")->isEnabled());
  CHECK(fixtureSetMaster(pw,"synthetic-view-only-passphrase"));
  button("enter")->click();
  CHECK(wait() && ids().size() == 5 && ids().contains(cardId) && ids().contains(identityId));
  QString other;
  CHECK(addLogin("synthetic-one", "test-only-password-three", other,
                 QStringLiteral("https://other.invalid")));
  CHECK(other != first && ids().size() == 6);
  CHECK(find(first)->text(0)=="example.invalid" && find(other)->text(0)=="other.invalid");
  CHECK(find(first)->data(0,smallthingz::SummaryDelegate::Subtitle).toString() ==
        QStringLiteral("synthetic-one"));
  CHECK(find(other)->data(0,smallthingz::SummaryDelegate::Subtitle).toString() ==
        QStringLiteral("synthetic-one"));
  CHECK(find(second)->data(0,smallthingz::SummaryDelegate::Subtitle).toString() ==
        QStringLiteral("synthetic-two"));
  CHECK(find(other)->data(0,Qt::AccessibleDescriptionRole).toString() ==
        find(other)->data(0,smallthingz::SummaryDelegate::Subtitle).toString());
  {
    QString blank;
    CHECK(addLogin("", "test-only-blank-password", blank, QStringLiteral("https://other.invalid")));
    CHECK(ids().size()==7 && find(blank) && find(blank)->text(2).isEmpty());
    auto fill=button("browserFill");
    int responses=0;
    bool approved=false;
    auto receive=[&](const LoginData *entry){
      ++responses;
      approved=entry && entry->username=="synthetic-one" && entry->password=="test-only-password-three";
    };
    QApplication::setActiveWindow(&w);
    QCoreApplication::processEvents();
    CHECK(w.isActiveWindow());
    CHECK(w.offerBrowser("https://other.invalid",receive));
    // Exactly one eligible account despite another same-origin entry with
    // no username; the latter is never authorized for browser fill.
    CHECK(tree->currentItem()==find(other) && fill->isEnabled() && !responses);
    tree->setCurrentItem(find(blank));
    CHECK(!fill->isEnabled() && !responses);
    tree->setCurrentItem(find(other));
    CHECK(fill->isEnabled());
    fill->click();
    CHECK(wait() && responses==1 && approved && !fill->isVisible());
    tree->setCurrentItem(find(blank));
    button("move")->click();
    CHECK(wait() && ids().size()==6 && !ids().contains(blank));
    category->setCurrentIndex(category->findText("Trash"));
    CHECK(wait() && !w.offerBrowser("https://other.invalid",receive));
    category->setCurrentIndex(0);
    CHECK(wait() && ids().size()==6);
    std::fprintf(stderr,"PASS browser explicit multiple, unique eligible, blank username and trash refusal\n");
  }
  // The existing private clipboard test explicitly activates w after
  // modal closure; do the same here without weakening Copy's real predicate.
  QApplication::setActiveWindow(&w);
  QCoreApplication::processEvents();
  CHECK(w.isActiveWindow());
  tree->setCurrentItem(find(other));
  CHECK(tree->currentItem() == find(other) && button("copyPassword")->isEnabled());
  button("copyPassword")->click();
  CHECK(wait() && clipboard->text(QClipboard::Clipboard)=="test-only-password-three");
  tree->setCurrentItem(find(first));
  CHECK(w.isActiveWindow() && tree->currentItem() == find(first) && button("copyPassword")->isEnabled());
  button("copyPassword")->click();
  CHECK(wait() && clipboard->text(QClipboard::Clipboard)=="test-only-password-updated");
  // A selection change before an asynchronous reply must suppress the old disclosure.
  clipboard->setText("untouched",QClipboard::Clipboard);
  button("copyPassword")->click();
  CHECK(tree->isEnabled() && category->isEnabled());
  // The pending read must not swallow keyboard navigation or leak its result.
  tree->setFocus();
  QKeyEvent findKey(QEvent::KeyPress,Qt::Key_F,Qt::ControlModifier);
  QApplication::sendEvent(tree,&findKey);
  CHECK(search->isVisible() && search->hasFocus());
  QKeyEvent escapeKey(QEvent::KeyPress,Qt::Key_Escape,Qt::NoModifier);
  QApplication::sendEvent(search,&escapeKey);
  CHECK(!search->isVisible() && tree->hasFocus());
  tree->setCurrentItem(find(second));
  CHECK(wait() && clipboard->text(QClipboard::Clipboard)=="untouched");
  CHECK(tree->selectionMode()==QAbstractItemView::ExtendedSelection);
  auto *toggle=w.findChild<QToolButton*>("toggleSearch");
  CHECK(toggle && !toggle->isChecked());
  auto pressDelete=[](QWidget *widget){
    QKeyEvent press(QEvent::KeyPress,Qt::Key_Delete,Qt::NoModifier);
    QKeyEvent release(QEvent::KeyRelease,Qt::Key_Delete,Qt::NoModifier);
    QApplication::sendEvent(widget,&press);
    QApplication::sendEvent(widget,&release);
  };
  auto *listing=w.findChild<QWidget *>("listHeader");
  auto *brand=w.findChild<QWidget *>("brandHeader");
  auto *details=w.findChild<QWidget *>("detailHeader");
  CHECK(listing && brand && details && listing->isAncestorOf(search));
  CHECK(brand->y()==listing->y() && listing->y()==details->y());
  toggle->click();
  CHECK(search->isVisible() && listing->isAncestorOf(toggle));
  search->setText("s");search->setCursorPosition(0);
  pressDelete(search);
  CHECK(wait() && search->text().isEmpty() && ids().size()==6);
  toggle->click();
  tree->setCurrentItem(find(first),0,QItemSelectionModel::ClearAndSelect|QItemSelectionModel::Rows);
  find(second)->setSelected(true);
  CHECK(tree->selectedItems().size()==2);
  tree->scrollToItem(find(first));
  QCoreApplication::processEvents();
  tree->customContextMenuRequested(tree->visualItemRect(find(first)).center());
  auto *menu=tree->findChild<QMenu*>("entryMenu");
  CHECK(menu && !menu->actions().isEmpty() && menu->actions().last()->text()=="Move 2 items to Trash");
  menu->close();
  QCoreApplication::sendPostedEvents(nullptr,QEvent::DeferredDelete);
  QCoreApplication::processEvents();
  w.activateWindow();
  QCoreApplication::processEvents();
  QApplication::setActiveWindow(&w);
  tree->setFocus(Qt::OtherFocusReason);
  CHECK(tree->hasFocus());
  QElapsedTimer trashTimer;
  auto confirmTrash=[&](QMessageBox::StandardButton choice){
    QTimer::singleShot(0,&w,[choice,&trashTimer]{
      auto *box=qobject_cast<QMessageBox*>(QApplication::activeModalWidget());
      if (box && box->objectName()=="confirmTrash") { trashTimer.start();box->button(choice)->click(); }
    });
    pressDelete(tree);
  };
  confirmTrash(QMessageBox::Cancel);
  CHECK(wait() && ids().size()==6);
  QApplication::setActiveWindow(&w);tree->setFocus();
  confirmTrash(QMessageBox::Yes);
  CHECK(wait() && ids().size()==4 && !find(first) && !find(second));
  category->setCurrentIndex(category->findText("Trash"));
  CHECK(wait() && find(first) && find(second));
  tree->setCurrentItem(find(first),0,QItemSelectionModel::ClearAndSelect|QItemSelectionModel::Rows);
  find(second)->setSelected(true);
  button("move")->click();
  CHECK(wait() && !find(first) && !find(second));
  category->setCurrentIndex(0);
  CHECK(wait() && ids().size()==6 && find(first) && find(second));
  QString sameLogin;
  CHECK(addLogin("synthetic-two","test-only-password-two",sameLogin,"https://example.invalid/another/path",true));
  tree->setCurrentItem(find(sameLogin));
  CHECK(wait());
  auto *noteDetail=w.findChild<QLabel*>("loginNotesDetail");
  auto *linkedCode=w.findChild<QLabel*>("linkedTotpCode");
  CHECK(noteDetail && noteDetail->text()=="Linked fixture notes" && linkedCode &&
        button("edit")->isEnabled() && !button("replaceTotpSeed")->isVisible());
  QApplication::setActiveWindow(&w);
  for(int retry=0;retry<2 && fixtureDisplay(linkedCode).isEmpty();++retry) {
    button("showTotpCode")->click(); CHECK(wait());
  }
  CHECK(fixtureDisplay(linkedCode).size()==6 && fixtureDisplay(detailSecret).isEmpty());
  button("copyPassword")->click();
  CHECK(wait() && clipboard->text()=="test-only-password-two" && fixtureDisplay(linkedCode).isEmpty());
  for(int retry=0;retry<2 && clipboard->text().size()!=6;++retry) {
    button("copyTotpCode")->click(); CHECK(wait());
  }
  CHECK(clipboard->text().size()==6 && fixtureDisplay(detailSecret).isEmpty());
  clipboard->clear();
  {
    auto dialog=startForm(w,button("edit"));
    CHECK(dialog);
    auto *notes=dialog->findChild<QPlainTextEdit*>("loginNotes");
    auto *key=dialog->findChild<QLineEdit*>("loginTotp");
    auto *mode=dialog->findChild<QComboBox*>("loginTotpMode");
    CHECK(notes && notes->toPlainText()=="Linked fixture notes" && key && key->text().isEmpty() &&
          mode && mode->currentIndex()==0);
    notes->clear();mode->setCurrentIndex(2);
    CHECK(formClick(dialog,QDialogButtonBox::Save) && wait() && !nativeForm(w));
  }
  tree->setCurrentItem(find(sameLogin));
  CHECK(wait() && noteDetail->text().isEmpty() && !button("showTotpCode")->isVisible());
  const auto beforeReview=ids();
  auto *review=w.findChild<QAction*>("reviewDuplicates");
  CHECK(review && review->isEnabled());
  {
    auto *groups=w.findChild<QToolButton*>("groupVault");
    auto *settings=w.findChild<QToolButton*>("vaultSettings");
    CHECK(groups && groups->menu() && !groups->menu()->actions().contains(review));
    CHECK(settings && settings->menu() && settings->menu()->actions().contains(review));
  }
  review->trigger();
  CHECK(wait() && tree->topLevelItemCount()==1 && category->currentIndex()==1);
  auto *group=tree->topLevelItem(0);
  CHECK(group->childCount()==2 && group->isExpanded() && tree->selectedItems().isEmpty());
  QSet<QString> members;
  for(int i=0;i<2;++i) members.insert(group->child(i)->data(0,Qt::UserRole+1).toString());
  CHECK(members.contains(second) && members.contains(sameLogin));
  CHECK(button("finishDuplicateReview")->isVisible());
  button("finishDuplicateReview")->click();
  category->setCurrentIndex(0);
  CHECK(wait() && ids()==beforeReview);
  QStringList batch;
  for (int n=0;n<10;++n) {
    QString id;
    CHECK(addLogin(QString("bulk-%1").arg(n),"synthetic-bulk-password",id));
    batch.append(id);
  }
  tree->setCurrentItem(find(batch.first()),0,QItemSelectionModel::ClearAndSelect|QItemSelectionModel::Rows);
  for (const auto &id:batch) find(id)->setSelected(true);
  CHECK(tree->selectedItems().size()==10);
  QApplication::setActiveWindow(&w);
  tree->setFocus(Qt::OtherFocusReason);
  QCoreApplication::processEvents();
  CHECK(tree->hasFocus());
  QPersistentModelIndex survivor(tree->indexFromItem(find(first)));
  confirmTrash(QMessageBox::Yes);
  CHECK(trashTimer.isValid());
  const auto hiddenUs=trashTimer.nsecsElapsed()/1000;
  // Before processing any worker callbacks, no requested row or highlight remains.
  CHECK(!w.settled() && tree->isEnabled() && category->isEnabled());
  CHECK(!tree->currentItem() && tree->selectedItems().isEmpty());
  for (const auto &id:batch) CHECK(find(id) && find(id)->isHidden());
  category->setCurrentIndex(1);
  category->setCurrentIndex(0);
  for (const auto &id:batch) CHECK(find(id)->isHidden());
  tree->setCurrentItem(find(first));
  CHECK(wait() && ids()==beforeReview && tree->currentItem()==find(first));
  CHECK(survivor.isValid() && survivor==tree->indexFromItem(find(first)));
  std::fprintf(stderr,"PASS ten-item hide %lld us, settled %lld us, survivor retained\n",
               (long long)hiddenUs,(long long)(trashTimer.nsecsElapsed()/1000));
  category->setCurrentIndex(category->findText("Trash"));
  CHECK(wait());
  for (const auto &id:batch) CHECK(find(id) && !find(id)->isHidden());
  category->setCurrentIndex(0);
  CHECK(wait() && ids()==beforeReview);
  for (const auto &id:{first,second}) {
    tree->setCurrentItem(find(id),0,QItemSelectionModel::ClearAndSelect|QItemSelectionModel::Rows);
    button("move")->click();
    CHECK(find(id)->isHidden() && tree->selectedItems().isEmpty());
  }
  tree->setCurrentItem(find(sameLogin));
  CHECK(wait() && !find(first) && !find(second) && tree->currentItem()==find(sameLogin));
  category->setCurrentIndex(category->findText("Trash"));
  CHECK(wait() && find(first) && find(second));
  tree->setCurrentItem(find(first),0,QItemSelectionModel::ClearAndSelect|QItemSelectionModel::Rows);
  find(second)->setSelected(true);
  button("move")->click();
  CHECK(wait() && !find(first) && !find(second));
  category->setCurrentIndex(0);
  CHECK(wait() && ids()==beforeReview);
  std::fprintf(stderr,"PASS ten-item Trash hides immediately, stays hidden across filter changes and preserves browsing\n");
  {
    QAction *addCode=nullptr;
    for(auto *action:w.findChildren<QAction*>())
      if(action->text()=="New barcode" && action->isEnabled()){addCode=action;break;}
    CHECK(addCode);
    QApplication::setActiveWindow(&w);
    addCode->trigger();
    CHECK(wait() && nativeForm(w));
    auto barcode=[&](QWidget *form,bool edit){
      CHECK(form && form->findChild<QToolButton*>("barcodeFormat"));
      auto title=form->findChild<QLineEdit*>("noteTitle");
      auto body=form->findChild<QPlainTextEdit*>("noteBody");
      CHECK(title && body);
      if(edit) CHECK(title->text()=="Test card" && body->toPlainText()=="4006381333931");
      title->setText(edit?"Updated card":"Test card");
      body->setPlainText("4006381333931");
      return formClick(form,QDialogButtonBox::Save) && wait() && !nativeForm(w);
    };
    CHECK(barcode(nativeForm(w),false));
    const auto added=ids()-beforeReview;
    CHECK(added.size()==1);
    const auto codeId=*added.begin();
    tree->setCurrentItem(find(codeId),0,QItemSelectionModel::ClearAndSelect|QItemSelectionModel::Rows);
    CHECK(wait());
    const auto prior=w.fixtureSelected();
    CHECK(barcode(startForm(w,button("edit")),true));
    tree->setCurrentItem(find(codeId),0,QItemSelectionModel::ClearAndSelect|QItemSelectionModel::Rows);
    CHECK(wait() && w.fixtureSelected().id==prior.id && w.fixtureSelected().revision!=prior.revision);
    button("move")->click();
    CHECK(wait() && ids()==beforeReview);
  }
  clipboard->clear(QClipboard::Clipboard);
  button("lock")->click();
  CHECK(wait() && w.message().isEmpty() && pw->isVisible() && pw->text().isEmpty() && tree->topLevelItemCount() == 0);
  qInfo() << "PASS offscreen Qt create, add, edit, trash, lock, unlock, "
             "restore, rejected write, same-site login identities, masked reveal, locked draft and relock, card/identity revisions";
  return true;
}
inline bool siteIconTest(const QString &root) {
  using namespace site_icons;
  const QUrl origin("https://example.com/favicon.ico");
  CHECK(redirect(origin,"https://www.example.com/favicon.ico").host()=="www.example.com");
  CHECK(redirect(origin,"/static/icon.png").host()=="example.com");
  CHECK(hostname("android://invalid\nhttps://example.com/private?q=no")=="example.com");
  CHECK(hostname("http://example.com")=="example.com");
  for (const auto *primary:{"localhost","https://private.test","https://example.org:8443"}) {
    const auto origins=QString::fromLatin1(primary)+"\nhttps://example.com/";
    CHECK(loginDisplay(origins,{})!="example.com");
    CHECK(hostname(origins).isEmpty());
  }
  CHECK(declared(origin,"<link href='/static/icon.png' rel='shortcut icon'>").path()=="/static/icon.png");
  CHECK(declared(origin,"<link href='https://unrelated.org/icon.png' rel='icon'>").isEmpty());
  CHECK(declared(origin,"<link href='/static/icon.png?secret' rel='icon'>").isEmpty());
  for (const auto *bad:{"http://example.com/favicon.ico","//other.example.com/favicon.ico",
                        "//user@example.com/icon","//127.0.0.1/icon","//example.com:444/icon","/account"})
    CHECK(redirect(origin,bad).isEmpty());
  CHECK(!publicAddress(QHostAddress("127.0.0.1")) && !publicAddress(QHostAddress("fd00::1")));
  CHECK(qputenv("XDG_CACHE_HOME",QFile::encodeName(root+"/cache")));
  const auto cache=cacheRoot();
  CHECK(cache.startsWith(root+"/cache/"));
  const auto key=QCryptographicHash::hash("example.com",QCryptographicHash::Sha256).toHex();
  QImage fixture(16,16,QImage::Format_ARGB32);
  fixture.fill(Qt::green);
  store(cache+"/"+QString::fromLatin1(key),fixture);
  const auto canceledPath=cache+"/cancelled-stage";
  QImage old(16,16,QImage::Format_ARGB32);old.fill(Qt::red);
  const auto stopped=std::make_shared<Cancellation>();
  auto stale=stageIcon(canceledPath,old);
  CHECK(stale);
  stopped->store(true); // after PNG encoding/flush, before final atomic rename
  CHECK(!commitIcon(*stale,canceledPath,stopped) && !QFileInfo::exists(canceledPath));
  auto replacement=stageIcon(canceledPath,fixture);
  CHECK(replacement && commitIcon(*replacement,canceledPath,std::make_shared<Cancellation>()));
  CHECK(!commitIcon(*stale,canceledPath,stopped));
  const auto verified=cached(canceledPath);
  CHECK(!verified.image.isNull() && verified.image.pixelColor(0,0)==QColor(Qt::green));
  QFile::remove(canceledPath);
  QTreeWidget tree;
  tree.resize(320,240);tree.show();
  auto item=new QTreeWidgetItem(&tree);
  item->setData(0,Qt::UserRole+1,"synthetic");
  QCoreApplication::processEvents();
  // A full pool of misses must not delay a disk cache hit. The GUI
  // services the bounded dispatcher callbacks just as the actual app does.
  QSemaphore started,release;
  auto &icons=loader();
  auto drive=[](auto predicate){
    QElapsedTimer timer;timer.start();
    while(!predicate() && timer.elapsed()<5000){
      QCoreApplication::processEvents();
      QThread::msleep(1);
    }
    return predicate();
  };
  icons.syntheticMiss=[&]{started.release();release.acquire();};
  for(int i=0;i<=Parallel;++i)favicon(&tree,item,QString("site%1.example.com").arg(i));
  const bool saturated=drive([&]{return started.available()==Parallel;});
  started.tryAcquire(Parallel);
  favicon(&tree,item,"example.com");
  const bool diskReady=drive([&]{return !item->icon(0).isNull();});
  const bool independent=started.available()==0 && icons.networkCount==Parallel;
  release.release(Parallel+2);
  const bool drained=drive([&]{return icons.diskCount==0 && icons.networkCount==0 && icons.waiting.isEmpty();});
  icons.disk.waitForDone();icons.network.waitForDone();
  icons.syntheticMiss={};
  CHECK(saturated && diskReady && independent && drained);
  CHECK(started.available()==1 && icons.network.maxThreadCount()==Parallel);
  CHECK(item->icon(0).pixmap(16,16).toImage().pixelColor(0,0)==QColor(Qt::green));
  clearFavicons();
  QSemaphore cancelledStarted,cancelledRelease;
  icons.syntheticMiss=[&]{cancelledStarted.release();cancelledRelease.acquire();};
  favicon(&tree,item,"cancel.example.com");
  const bool admitted=drive([&]{return cancelledStarted.available()==1;});
  const auto cancelled=icons.waiting.value("cancel.example.com").cancel;
  icons.beginVisible();icons.endVisible(&tree);
  const bool retired=cancelled && cancelled->load() && icons.waiting.isEmpty();
  cancelledRelease.release();
  const bool cancelDrained=drive([&]{return icons.diskCount==0 && icons.networkCount==0 && icons.waiting.isEmpty();});
  icons.disk.waitForDone();icons.network.waitForDone();QCoreApplication::processEvents();
  icons.syntheticMiss={};
  CHECK(admitted && retired && cancelDrained && !icons.memory.object("cancel.example.com"));
  clearFavicons();
  QSemaphore overflowStarted,overflowRelease;
  icons.syntheticMiss=[&]{overflowStarted.release();overflowRelease.acquire();};
  for(int i=0;i<Parallel;++i)favicon(&tree,item,QString("busy%1.example.com").arg(i));
  const bool busy=drive([&]{return overflowStarted.available()==Parallel;});
  for(int i=0;i<Pending*3;++i)favicon(&tree,item,QString("pending%1.example.com").arg(i));
  const bool bounded=icons.waiting.size()<=Pending && icons.diskCount<=icons.disk.maxThreadCount() &&
      icons.networkCount==Parallel;
  // A new viewport cancels the entire old inventory without enqueuing
  // its cancelled logical jobs in the network worker pool.
  icons.beginVisible();icons.visible.insert("replacement.example.com");icons.endVisible(&tree);
  favicon(&tree,item,"replacement.example.com");
  const bool replaced=icons.waiting.size()==1 && icons.waiting.contains("replacement.example.com");
  overflowRelease.release(Pending*3+Parallel+1);
  const bool overflowDrained=drive([&]{return icons.diskCount==0 && icons.networkCount==0 && icons.waiting.isEmpty();});
  icons.disk.waitForDone();icons.network.waitForDone();
  icons.syntheticMiss={};
  CHECK(busy && bounded && replaced && overflowDrained && overflowStarted.available()==Parallel+1);
  clearFavicons();
  return true;
}
// Production controller and actual core share the same private slot, while
// the UI coordinator has its own inode. No production user data is selected.
inline bool productPathTest(const QString &root) {
  auto xdg = QFile::encodeName(root + "/xdg");
  CHECK(qputenv("XDG_DATA_HOME", xdg));
  CHECK(QDir().mkdir(QString::fromLocal8Bit(xdg)));
  CHECK(chmod(xdg.constData(), 0700) == 0);
  auto location = std::make_unique<VaultDir>("personal");
  const auto path = location->path();
  CHECK(siteIconTest(root));
  // Keep the product-path fixture independent of a host session keyring.
  QSettings prefs("ItsMeSamey","MyPass");
  prefs.setValue("resume/stay/"+QString::fromLatin1(QCryptographicHash::hash(path,QCryptographicHash::Sha256).toHex()),false);
  prefs.sync();
  CHECK(prefs.status()==QSettings::NoError);
  {
    Window w(std::move(location));
    auto *icons=w.findChild<QAction*>("fetchSiteIcons");
    CHECK(icons && icons->isChecked());
    CHECK(uiTest(w));
    icons->trigger();
    CHECK(!icons->isChecked());
    VaultDir other("personal");
    Id origin{};
    PendingWrite p{};
    CHECK(other.inspect() == Presence::Existing);
    CHECK(!other.prepare(false, origin, p)); // Same UI slot, not a core lock.
  }
  {
    Window same(path), other(path+".other");
    auto *off=same.findChild<QAction*>("fetchSiteIcons");
    auto *on=other.findChild<QAction*>("fetchSiteIcons");
    CHECK(off && !off->isChecked() && on && on->isChecked());
  }
  VaultDir reopened("personal");
  Id origin{};
  PendingWrite p{};
  CHECK(reopened.prepare(false, origin, p) && origin != Id{} && p.id == Id{});
  CHECK(reopened.check(false));
  Session s;
  const QByteArray password = "synthetic-view-only-passphrase";
  CHECK(s.open(path) == MYPASS_OK && s.call(MYPASS_UNLOCK, password).status == MYPASS_OK);
  const auto proof = s.call(MYPASS_RECONCILE,
      QByteArray(reinterpret_cast<const char *>(origin.data()), 16));
  CHECK(receiptMatches({MYPASS_CREATE, origin, {}}, proof));
  const auto list = s.call(MYPASS_LIVE);
  QList<Row> rows;
  CHECK(list.status == MYPASS_OK && parseList(list.payload.bytes, false, rows) &&
        rows.size() == 7);
  int matchingNote = 0, matchingCards = 0, matchingIdentities = 0;
  QSet<QPair<QString,QString>> matchingLogins;
  for (const auto &row : rows) {
    auto item = s.call(MYPASS_READ_LOCAL, reference(row.ref));
    CHECK(item.status == MYPASS_OK);
    {
      const auto obj = QJsonDocument::fromJson(item.payload.bytes).object();
      const auto login = obj.value("login").toObject();
      if (!login.isEmpty()) {
        const auto site = login.value("origin").toString();
        const auto name = login.value("username").toString();
        const auto secret = login.value("password").toString();
        const auto key = qMakePair(site, name);
        CHECK(!matchingLogins.contains(key));
        CHECK((site == "https://example.invalid" && name == "synthetic-one" &&
               secret == "test-only-password-updated") ||
              ((site == "https://example.invalid" || site == "https://example.invalid/another/path") && name == "synthetic-two" &&
               secret == "test-only-password-two") ||
              (site == "https://other.invalid" && name == "synthetic-one" &&
               secret == "test-only-password-three"));
        matchingLogins.insert(key);
      } else if (obj.contains("card")) {
        const auto card = obj.value("card").toObject();
        CHECK(card.value("title").toString() == "Synthetic card" &&
              card.value("holder").toString() == "Updated fixture holder" &&
              card.value("number").toString() == "0000000000000000" &&
              card.value("cvv").toString().isEmpty() && card.value("expiry_month").toInt() == 12 &&
              card.value("expiry_year").toInt() == 2030);
        ++matchingCards;
      } else if (obj.contains("identity")) {
        const auto identity = obj.value("identity").toObject();
        CHECK(identity.value("title").toString() == "Synthetic identity" &&
              identity.value("name").toString() == "Updated fixture person" &&
              identity.value("email").toString() == "fixture@example.invalid" &&
              identity.value("phone").toString() == QString::fromUtf8("000\r\n000") &&
              identity.value("address").toString() == QString::fromUtf8("Synthetic line one\r\nSynthetic\xc2\xa0line two"));
        ++matchingIdentities;
      } else {
        CHECK(obj.value("secure_note").toObject().value("title") == "UI updated");
        ++matchingNote;
      }
    }
    wipe(item.payload.bytes);
  }
  CHECK(matchingNote == 1 && matchingLogins.size() == 4 && matchingCards == 1 && matchingIdentities == 1);
  PendingWrite rejected{};
  s.beforeWrite = [&](int op, Id id, Id target) {
    rejected = {op, id, target};
    return reopened.reserve(rejected);
  };
  // A real invalid wire submit is rejected before admission. The coordinator
  // owns only its sidecar: the original encrypted vault is not touched.
  const auto denial = s.call(MYPASS_INSERT, "not-json");
  s.beforeWrite = {};
  CHECK(denial.status == MYPASS_INVALID && denial.definitelyNotCommitted &&
        rejected.id != Id{});
  CHECK(reopened.rejected(rejected, denial));
  PendingWrite none{};
  Id sameOrigin{};
  CHECK(reopened.prepare(false, sameOrigin, none) &&
        sameOrigin == origin && none.id == Id{});
  const auto after = s.call(MYPASS_LIVE);
  CHECK(after.status == MYPASS_OK && parseList(after.payload.bytes, false, rows) &&
        rows.size() == 7);
  const auto cleaned=s.call(MYPASS_CLEAN_DUPLICATES);
  CHECK(cleaned.status==MYPASS_COMMITTED && cleaned.payload.bytes.size()==16);
  CHECK(qFromLittleEndian<quint32>(cleaned.payload.bytes.constData())==1);
  const auto repeated=s.call(MYPASS_CLEAN_DUPLICATES);
  CHECK((repeated.status==MYPASS_OK || repeated.status==MYPASS_COMMITTED) &&
        repeated.payload.bytes.left(8)==QByteArray(8,0));
  CHECK(s.lock() == MYPASS_OK && s.close() == MYPASS_OK);
  qInfo() << "PASS product VaultDir create, lock/reopen, origin, exclusive UI "
             "coordinator, actual rejected submit and intact history";
  return true;
}
// Synthetic valid 128-byte Base32 maximum followed by one extra symbol.
// Exercise actual Qt event admission, not just the final format helper.
inline bool seedOverflowTest() {
  CHECK(QApplication::platformName()=="offscreen");
  SeedLineEdit seed;seed.show();seed.setFocus();QCoreApplication::processEvents();
  const QString prefix(205,'A'),tooLong=prefix+"A";
  CHECK(canonicalSeed(prefix.toLatin1()));
  auto *clipboard=QApplication::clipboard();
  clipboard->setText(tooLong,QClipboard::Clipboard);
  QKeyEvent paste(QEvent::KeyPress,Qt::Key_V,Qt::ControlModifier);
  QApplication::sendEvent(&seed,&paste);
  CHECK(seed.text().isEmpty()&&seed.rejectedInput());
  seed.clearInput();CHECK(!seed.rejectedInput());
  // Inherited paste slot is also protected by the sentinel and validator.
  seed.paste();CHECK(seed.text()!=prefix||seed.rejectedInput());
  CHECK(seed.rejectedInput());seed.clearInput();
  seed.setText(prefix);seed.setCursorPosition(prefix.size());
  QKeyEvent type(QEvent::KeyPress,Qt::Key_A,Qt::NoModifier,"A");
  QApplication::sendEvent(&seed,&type);
  CHECK(seed.text()==prefix&&seed.rejectedInput());seed.clearInput();
  QInputMethodEvent ime;ime.setCommitString(tooLong);
  QApplication::sendEvent(&seed,&ime);
  CHECK(seed.text().isEmpty()&&seed.rejectedInput());seed.clearInput();
  QMimeData mime;mime.setText(tooLong);
  QDragEnterEvent drag(QPoint(2,2),Qt::CopyAction,&mime,Qt::LeftButton,Qt::NoModifier);
  QApplication::sendEvent(&seed,&drag);
  QDropEvent drop(QPointF(2,2),Qt::CopyAction,&mime,Qt::LeftButton,Qt::NoModifier);
  QApplication::sendEvent(&seed,&drop);
  CHECK(seed.text().isEmpty()&&seed.rejectedInput());seed.clearInput();
  // Programmatic setText may ignore validators; the sentinel/latch still
  // cannot yield a canonical valid prefix after truncation.
  seed.setText(tooLong);CHECK(seed.rejectedInput()&&seed.text()!=prefix);
  seed.clearInput();CHECK(seed.text().isEmpty()&&!seed.rejectedInput());
  clipboard->clear(QClipboard::Clipboard);
  return true;
}
inline bool totpReceiptWindowTest() {
  const TotpWindow w{120,150,145000,10000};
  CHECK(w.valid()&&w.remaining(145000,10000)==5000);
  CHECK(w.remaining(146000,11000)==4000);
  CHECK(w.remaining(145000,14999)==1&&w.remaining(145000,15000)==0);
  CHECK(w.remaining(144999,10001)==0&&w.remaining(150000,10001)==0);
  CHECK(w.remaining(145000,9999)==0&&w.remaining(-1,10000)==0);
  const TotpWindow before{120,150,119999,10000}, after{120,150,150000,10000};
  CHECK(before.remaining(145000,10001)==0&&after.remaining(150000,10001)==0);
  const TotpWindow period{600,900,600000,10}, malformed{601,901,601000,10};
  const TotpWindow tooLong{0,301,100,10}, overflow{0,std::numeric_limits<quint64>::max(),100,10};
  CHECK(period.remaining(600000,10)==300000&&period.remaining(600000,300010)==0);
  CHECK(!malformed.valid()&&!tooLong.valid()&&!overflow.valid());
  const TotpWindow one{12,13,12000,10};
  CHECK(one.remaining(12999,1009)==1&&one.remaining(13000,1010)==0);
  QByteArray frame(17,0);
  qToLittleEndian<quint64>(120,frame.data());
  qToLittleEndian<quint64>(150,frame.data()+8);
  frame[16]=6; frame.append("123456");
  CHECK(validTotpPayload(frame)&&!validTotpPayload(frame.chopped(1)));
  frame[16]=8; CHECK(!validTotpPayload(frame)); frame[16]=6;
  frame[17]='x'; CHECK(!validTotpPayload(frame)); frame[17]='1';
  qToLittleEndian<quint64>(121,frame.data()); CHECK(!validTotpPayload(frame));
  return true;
}
inline TotpWindow fixtureCodeWindow() {
  // Select a valid, comfortably open literal period without touching any
  // clock setting or opening a real account. All periods are accepted by core.
  const auto wall=QDateTime::currentMSecsSinceEpoch(), boot=bootMs();
  const auto sec=quint64(wall/1000);
  for (quint64 period=300;period>=3;--period) {
    const auto first=sec/period*period;
    TotpWindow w{first,first+period,wall,boot};
    const auto left=w.remaining(wall,boot);
    if (left>2000 && boot>left) return w;
  }
  return {};
}
inline bool totpClipboardTimerTest() {
  CHECK(QApplication::platformName()=="offscreen");
  auto &lease=ClipboardLease::instance();
  lease.fixtureUseOffscreenOwnership(true);
  auto *clipboard=QApplication::clipboard();
  auto wait=[&]{
    QElapsedTimer elapsed;elapsed.start();
    while(lease.fixturePending()&&elapsed.elapsed()<2000){
      QCoreApplication::processEvents();QThread::msleep(2);
    }
    return !lease.fixturePending();
  };
  lease.publish("123456",40);
  CHECK(clipboard->text(QClipboard::Clipboard)=="123456"&&lease.fixturePending());
  CHECK(wait());
  CHECK(clipboard->text(QClipboard::Clipboard).isEmpty());
  lease.publish("654321",40);
  CHECK(lease.fixturePending());
  clipboard->setText("synthetic external replacement",QClipboard::Clipboard);
  CHECK(wait());
  CHECK(clipboard->text(QClipboard::Clipboard)=="synthetic external replacement");
  auto anchored=fixtureCodeWindow();
  CHECK(anchored.valid());
  const auto original=anchored.remaining(anchored.wallAtCopy,anchored.bootAtCopy);
  CHECK(anchored.bootAtCopy>original);
  anchored.bootAtCopy-=original;
  CHECK(!lease.publishCode("345678",anchored));
  CHECK(clipboard->text(QClipboard::Clipboard)=="synthetic external replacement");
  anchored.bootAtCopy+=300;
  CHECK(lease.publishCode("345678",anchored));
  CHECK(clipboard->text(QClipboard::Clipboard)=="345678"&&lease.fixturePending());
  CHECK(wait()&&clipboard->text(QClipboard::Clipboard).isEmpty());
  auto fresh=fixtureCodeWindow();
  CHECK(fresh.valid());
  const auto life=fresh.remaining(fresh.wallAtCopy,fresh.bootAtCopy);
  CHECK(fresh.bootAtCopy>life);
  fresh.bootAtCopy-=life-300;
  CHECK(lease.publishCode("876543",fresh));
  clipboard->setText("newer synthetic owner",QClipboard::Clipboard);
  CHECK(wait()&&clipboard->text(QClipboard::Clipboard)=="newer synthetic owner");
  lease.fixtureUseOffscreenOwnership(false);
  clipboard->clear(QClipboard::Clipboard);
  return true;
}
// Actual native Qt workflow and Rust actor, using only a fresh test slot.
inline bool totpProductTest(const QString &root) {
  const auto xdg=QFile::encodeName(root+"/totp-xdg");
  CHECK(QDir().mkdir(QString::fromLocal8Bit(xdg)) && chmod(xdg.constData(),0700)==0);
  CHECK(qputenv("XDG_DATA_HOME",xdg));
  auto loc=std::make_unique<VaultDir>("personal");const auto path=loc->path();
  const QByteArray pass="synthetic-totp-only-passphrase";
  Ref live{};
  {
    Window w(std::move(loc));w.resize(1100,640);w.show();QApplication::setActiveWindow(&w);
    auto button=[&](const char *name){return w.findChild<QPushButton *>(name);};
    auto tree=w.findChild<QTreeWidget *>();auto pw=w.findChild<QLineEdit *>("password");
    auto conf=w.findChild<QLineEdit *>("confirmation");
    auto wait=[&]{QElapsedTimer t;t.start();while(!w.settled()&&t.elapsed()<65000){
      QCoreApplication::processEvents();QThread::msleep(2);}QCoreApplication::processEvents();return w.settled();};
    CHECK(wait()&&tree&&pw&&conf&&button("enter"));
    if(!fixtureSetMaster(pw,QString::fromLatin1(pass))||!fixtureSetMaster(conf,QString::fromLatin1(pass)))return false;button("enter")->click();
    CHECK(wait()&&button("newAuthenticator")->isEnabled());
    auto fill=[&](bool replacing){
        auto dialog=startForm(w,button(replacing?"replaceTotpSeed":"newAuthenticator"));
        CHECK(dialog);
        auto title=dialog->findChild<QLineEdit *>("totpTitle");
        auto account=dialog->findChild<QLineEdit *>("totpAccount");
        auto issuer=dialog->findChild<QLineEdit *>("totpIssuer");
        auto secret=dialog->findChild<QLineEdit *>("totpSeed");
        auto alg=dialog->findChild<QComboBox *>("totpAlgorithm");
        auto digits=dialog->findChild<QComboBox *>("totpDigits");
        auto period=dialog->findChild<QSpinBox *>("totpPeriod");
        auto actions=dialog->findChild<QDialogButtonBox *>();
        CHECK(title&&account&&issuer&&secret&&alg&&digits&&period&&actions);
        bool masked=secret->echoMode()==QLineEdit::Password && secret->text().isEmpty() &&
               secret->contextMenuPolicy()==Qt::NoContextMenu && !secret->dragEnabled();
        if(replacing){
          auto change=dialog->findChild<QCheckBox*>("replaceSetupKey");
          CHECK(change && !change->isChecked() && !secret->isEnabled());
          CHECK(title->text()=="Edited service" && issuer->text()=="Edited issuer" && account->text()=="Edited account");
          CHECK(alg->currentData().toInt()==3 && digits->currentData().toInt()==8 && period->value()==123);
          change->click();
          CHECK(secret->isEnabled());
        }
        title->setText("Test authenticator");account->setText("synthetic-account");issuer->setText("Synthetic issuer");
        if(!replacing){
          auto *clear=dialog->findChild<QPushButton *>("clearTotpSeed");
          QApplication::clipboard()->setText(QString(206,'A'));
          QKeyEvent paste(QEvent::KeyPress,Qt::Key_V,Qt::ControlModifier);
          QApplication::sendEvent(secret,&paste);
          masked=masked&&clear&&secret->text().isEmpty()&&!actions->button(QDialogButtonBox::Save)->isEnabled();
          if(clear)clear->click();
          masked=masked&&actions->button(QDialogButtonBox::Save)->isEnabled();
          QApplication::clipboard()->clear(QClipboard::Clipboard);
        }
        secret->setText(replacing?"BBBBBBBBBBBBBBBB":"AAAAAAAAAAAAAAAA");
        alg->setCurrentIndex(1);digits->setCurrentIndex(1);period->setValue(300);
        if(!replacing)CHECK(renderForm(w,"authenticator"));
        return masked&&formClick(dialog,QDialogButtonBox::Save)&&wait()&&!nativeForm(w);
    };
    CHECK(fill(false)&&tree->topLevelItemCount()==1);
    tree->setCurrentItem(tree->topLevelItem(0));live=w.fixtureSelected();
    CHECK(live.id!=Id{}&&tree->topLevelItem(0)->text(0)=="Test authenticator"&&
          tree->topLevelItem(0)->text(1)=="Authenticator"&&tree->topLevelItem(0)->text(2)=="synthetic-account");
    auto shown=w.findChild<QLabel *>("detailRevealedPassword");
    auto expiry=w.findChild<QLabel *>("totpCodeExpiry");
    CHECK(shown&&expiry&&button("showTotpCode")->isVisible()&&button("copyTotpCode")->isVisible());
    QApplication::setActiveWindow(&w);
    CHECK(w.isActiveWindow());
    button("showTotpCode")->click();
    CHECK(wait());
    // Rollover at disclosure is retriable; the step is 300 s and only
    // this synthetic fixture may be read.
    if(fixtureDisplay(shown).isEmpty()){button("showTotpCode")->click();CHECK(wait());}
    CHECK(fixtureDisplay(shown).size()==6&&expiry->isVisible()&&
          shown->textInteractionFlags()==Qt::NoTextInteraction);
    for(QChar c:fixtureDisplay(shown))CHECK(c.unicode()>='0'&&c.unicode()<='9');
    QEvent inactive(QEvent::WindowDeactivate);QApplication::sendEvent(&w,&inactive);
    CHECK(fixtureDisplay(shown).isEmpty()&&expiry->text().isEmpty());
    QApplication::setActiveWindow(&w);
    ClipboardLease::instance().fixtureUseOffscreenOwnership(true);
    button("copyTotpCode")->click();CHECK(wait());
    auto *clipboard=QApplication::clipboard();
    const auto *mime=clipboard->mimeData(QClipboard::Clipboard);
    CHECK(mime&&mime->hasFormat("application/x-mypass-copy-lease")&&mime->text().size()==6);
    for(QChar c:mime->text())CHECK(c.unicode()>='0'&&c.unicode()<='9');
    ClipboardLease::instance().fixtureExpire();
    CHECK(clipboard->text(QClipboard::Clipboard).isEmpty());
    // Actual receive() is exercised with a literal delayed worker reply.
    // The preceding Show/Copy buttons independently tested the real native path.
    auto literal=fixtureCodeWindow();
    CHECK(literal.valid());
    const auto life=literal.remaining(literal.wallAtCopy,literal.bootAtCopy);
    CHECK(literal.bootAtCopy>life);
    auto stale=literal; stale.bootAtCopy-=life;
    clipboard->setText("external literal sentinel",QClipboard::Clipboard);
    w.fixtureReceiveTotp(false,stale,"112233");
    CHECK(fixtureDisplay(shown).isEmpty()&&expiry->text().isEmpty());
    w.fixtureReceiveTotp(true,stale,"112233");
    CHECK(clipboard->text(QClipboard::Clipboard)=="external literal sentinel");
    auto rollback=literal; rollback.wallAtCopy=qint64(rollback.end*1000)-1;
    w.fixtureReceiveTotp(false,rollback,"445566");
    CHECK(fixtureDisplay(shown).isEmpty()&&expiry->text().isEmpty());
    w.fixtureReceiveTotp(true,rollback,"445566");
    CHECK(clipboard->text(QClipboard::Clipboard)=="external literal sentinel");
    // A valid current-window code can nevertheless miss its original
    // admission deadline in the UI queue. Discard it without locking.
    w.fixtureReceiveTotp(false,literal,"991122",true);
    CHECK(fixtureDisplay(shown).isEmpty()&&expiry->text().isEmpty()&&w.fixtureSelected().id==live.id);
    CHECK(button("showTotpCode")->isEnabled()&&button("copyTotpCode")->isEnabled());
    w.fixtureReceiveTotp(true,literal,"991122",true);
    CHECK(clipboard->text(QClipboard::Clipboard)=="external literal sentinel"&&w.fixtureSelected().id==live.id);
    w.fixtureReceiveTotp(false,literal,"778899");
    CHECK(fixtureDisplay(shown)=="778899"&&expiry->isVisible());
    w.fixtureReceiveTotp(true,literal,"778899");
    CHECK(clipboard->text(QClipboard::Clipboard)=="778899"&&ClipboardLease::instance().fixturePending());
    ClipboardLease::instance().fixtureExpire();
    CHECK(clipboard->text(QClipboard::Clipboard).isEmpty());
    ClipboardLease::instance().fixtureUseOffscreenOwnership(false);
    // Switching windows preserves a masked draft. Cancel still discards it.
    {
      auto dialog=startForm(w,button("replaceTotpSeed"));
      CHECK(dialog);
      auto *secret=w.findChild<QLineEdit *>("totpSeed");
      auto change=dialog->findChild<QCheckBox*>("replaceSetupKey");
      CHECK(change && secret && secret->text().isEmpty() && !secret->isEnabled());
      change->click();
      secret->setText("CCCCCCCCCCCCCCCC");
      QWidget other;other.show();QApplication::setActiveWindow(&other);
      QCoreApplication::processEvents();
      CHECK(!w.isActiveWindow() && nativeForm(w)==dialog && secret->text()=="CCCCCCCCCCCCCCCC" &&
            secret->echoMode()==QLineEdit::Password);
      QApplication::setActiveWindow(&w);
      CHECK(formClick(dialog,QDialogButtonBox::Cancel) && wait() && !nativeForm(w) &&
            w.fixtureSelected().revision==live.revision);
    }
    // Saving only metadata reads the current options and never requests the original key.
    {
      auto dialog=startForm(w,button("replaceTotpSeed"));
      CHECK(dialog);
      auto title=dialog->findChild<QLineEdit*>("totpTitle");
      auto issuer=dialog->findChild<QLineEdit*>("totpIssuer");
      auto account=dialog->findChild<QLineEdit*>("totpAccount");
      auto seed=dialog->findChild<QLineEdit*>("totpSeed");
      auto change=dialog->findChild<QCheckBox*>("replaceSetupKey");
      auto alg=dialog->findChild<QComboBox*>("totpAlgorithm");
      auto digits=dialog->findChild<QComboBox*>("totpDigits");
      auto period=dialog->findChild<QSpinBox*>("totpPeriod");
      CHECK(title&&issuer&&account&&seed&&change&&alg&&digits&&period);
      CHECK(alg->currentData().toInt()==1 && digits->currentData().toInt()==6 && period->value()==300);
      CHECK(!seed->isEnabled() && seed->text().isEmpty());
      change->click();seed->setText("CCCCCCCCCCCCCCCC");change->click();
      CHECK(!seed->isEnabled() && seed->text().isEmpty());
      title->setText("Edited service");issuer->setText("Edited issuer");account->setText("Edited account");
      alg->setCurrentIndex(alg->findData(3));digits->setCurrentIndex(digits->findData(8));period->setValue(123);
      CHECK(formClick(dialog,QDialogButtonBox::Save)&&wait()&&!nativeForm(w));
      tree->setCurrentItem(tree->topLevelItem(0));
      const auto updated=w.fixtureSelected();
      CHECK(updated.id==live.id && updated.revision!=live.revision);
      live=updated;
    }
    CHECK(fill(true));
    tree->setCurrentItem(tree->topLevelItem(0));const auto replacement=w.fixtureSelected();
    CHECK(replacement.id==live.id&&replacement.revision!=live.revision);live=replacement;
    button("lock")->click();CHECK(wait()&&fixtureDisplay(shown).isEmpty()&&!button("newAuthenticator")->isEnabled());
  }
  VaultDir reopened("personal");Id origin{};PendingWrite pending{};
  CHECK(reopened.prepare(false,origin,pending)&&origin!=Id{}&&pending.id==Id{});
  Session s;CHECK(s.open(path)==MYPASS_OK&&s.call(MYPASS_UNLOCK,pass).status==MYPASS_OK);
  auto legacy=s.call(MYPASS_PREVIEW_LIVE,previewOffset(0));
  QList<Row> rows;quint32 total=0;
  CHECK(legacy.status==MYPASS_OK&&parsePreview(legacy.payload.bytes,false,0,total,rows)&&rows.size()==1&&rows[0].kind==0);
  rows.clear();total=0;
  auto typed=s.call(MYPASS_PREVIEW_TOTP_LIVE,previewOffset(0));
  CHECK(typed.status==MYPASS_OK&&parsePreview(typed.payload.bytes,false,0,total,rows,true)&&rows.size()==1&&rows[0].kind==5&&rows[0].ref.revision==live.revision);
  CHECK(!typed.payload.bytes.contains("BBBBBBBBBBBBBBBB")&&!typed.payload.bytes.contains("AAAAAAAAAAAAAAAA"));
  CHECK(s.call(MYPASS_READ_LOCAL,reference(live)).status==MYPASS_UNAVAILABLE);
  // Actual native copied/released code, with only its completed reply's
  // controller deadline made late. A rollover before copy may reject first.
  const auto owner=s.current();
  s.fixtureExpireNextCompletedTotp();
  for (int attempt=0;attempt<3&&s.fixtureLateTotpPending();++attempt) {
    auto expired=s.call(MYPASS_TOTP_CODE,reference(live));
    CHECK(expired.status==MYPASS_TOO_LATE&&expired.payload.bytes.isEmpty());
  }
  CHECK(!s.fixtureLateTotpPending()&&s.current()==owner);
  bool fresh=false;
  for (int attempt=0;attempt<3&&!fresh;++attempt) {
    auto reply=s.call(MYPASS_TOTP_CODE,reference(live));
    if (reply.status==MYPASS_TOO_LATE) { CHECK(reply.payload.bytes.isEmpty()); continue; }
    CHECK(reply.status==MYPASS_OK&&validTotpPayload(reply.payload.bytes));
    fresh=true;
  }
  CHECK(fresh&&s.current()==owner);
  CHECK(s.lock()==MYPASS_OK&&s.close()==MYPASS_OK);
  return true;
}
#undef CHECK
} // namespace mp
