#pragma once
#include "../window.hpp"
#include <QSet>
#include <cstdio>
namespace mp {
#define CHECK(expr)                                                            \
  do {                                                                         \
    if (!(expr)) {                                                             \
      qCritical() << "Check failed at" << __LINE__ << #expr;                   \
      return false;                                                            \
    }                                                                          \
  } while (false)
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

inline bool uiTest(Window &w) {
  w.resize(510, 420);
  w.show();
  auto button = [&](const char *n) { return w.findChild<QPushButton *>(n); };
  auto pw = w.findChild<QLineEdit *>("password");
  auto tree = w.findChild<QTreeWidget *>();
  auto tabs = w.findChild<QTabBar *>();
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
  CHECK(wait() && pw && tree && tabs);
  pw->setText("synthetic-view-only-passphrase");
  auto confirmation = w.findChild<QLineEdit *>("confirmation");
  CHECK(confirmation && confirmation->isVisible());
  confirmation->setText("synthetic-view-only-passphrase");
  button("enter")->click();
  CHECK(wait() && button("new")->isEnabled() && pw->text().isEmpty() &&
        confirmation->text().isEmpty());
  bool edited = false;
  auto fill = [&](bool editing) {
    QTimer::singleShot(0, &w, [&, editing] {
      auto dialog = qobject_cast<QDialog *>(QApplication::activeModalWidget());
      if (!dialog)
        return;
      auto name = dialog->findChild<QLineEdit *>();
      auto body = dialog->findChild<QPlainTextEdit *>();
      if (!name || !body) {
        dialog->reject();
        return;
      }
      if (editing)
        edited = name->text() == "UI note" &&
                 body->toPlainText() == "Synthetic body";
      name->setText(editing ? "UI updated" : "UI note");
      body->setPlainText("Synthetic body");
      dialog->accept();
    });
  };
  fill(false);
  button("new")->click();
  CHECK(wait() && tree->topLevelItemCount() == 1);
  tree->setCurrentItem(tree->topLevelItem(0));
  const auto oldNote=w.fixtureSelected();
  CHECK(oldNote.id!=Id{});
  // The editor opens only after the explicit read reply has arrived.
  QTimer watcher;
  QObject::connect(&watcher, &QTimer::timeout, &w, [&] {
    if (QApplication::activeModalWidget()) {
      watcher.stop();
      fill(true);
    }
  });
  watcher.start(5);
  button("edit")->click();
  CHECK(wait() && edited && tree->topLevelItemCount() == 1);
  tree->setCurrentItem(tree->topLevelItem(0));
  const auto editedNote=w.fixtureSelected();
  CHECK(editedNote.id==oldNote.id && editedNote.revision!=oldNote.revision);
  auto *staleClipboard=QApplication::clipboard();
  staleClipboard->setText("owned stale selection sentinel",QClipboard::Clipboard);
  const auto priorWarning=w.message();
  const auto staleMessage=withRetirementWarning("Entry changed. Open it again.",priorWarning);
  for (int op : { MYPASS_READ_LOCAL, MYPASS_DELETE }) {
    w.fixtureOldItem(op,oldNote);
    CHECK(wait() && w.message()==staleMessage &&
          tree->topLevelItemCount()==1 && button("new")->isEnabled() &&
          !button("resolve")->isVisible() && !pw->isVisible() &&
          staleClipboard->text(QClipboard::Clipboard)=="owned stale selection sentinel");
    tree->setCurrentItem(tree->topLevelItem(0));
    CHECK(w.fixtureSelected().revision==editedNote.revision);
  }
  staleClipboard->clear(QClipboard::Clipboard);
  button("move")->click();
  CHECK(wait() && tree->topLevelItemCount() == 0);
  tabs->setCurrentIndex(1);
  CHECK(wait() && tree->topLevelItemCount() == 1);
  button("lock")->click();
  CHECK(tree->topLevelItemCount() == 0 && wait() && pw->isVisible() &&
        button("enter")->isEnabled());
  pw->setText("synthetic-view-only-passphrase");
  button("enter")->click();
  CHECK(wait() && tree->topLevelItemCount() == 0 && tabs->isEnabled());
  tabs->setCurrentIndex(1);
  CHECK(wait() && tree->topLevelItemCount() == 1);
  tree->setCurrentItem(tree->topLevelItem(0));
  button("move")->click();
  CHECK(wait() && tree->topLevelItemCount() == 0);
  tabs->setCurrentIndex(0);
  CHECK(wait() && tree->topLevelItemCount() == 1);
  // The actual product UI reserves the sidecar before submitting. This
  // validly framed but oversized note is rejected by core item validation.
  QTimer::singleShot(0, &w, [&] {
    auto dialog = qobject_cast<QDialog *>(QApplication::activeModalWidget());
    if (!dialog)
      return;
    auto name = dialog->findChild<QLineEdit *>();
    auto body = dialog->findChild<QPlainTextEdit *>();
    if (!name || !body) {
      dialog->reject();
      return;
    }
    name->setText("Synthetic denied note");
    body->setPlainText(QString(65537, QChar('a')));
    dialog->accept();
  });
  button("new")->click();
  CHECK(wait() && button("enter")->isEnabled() && !button("resolve")->isVisible());
  pw->setText("synthetic-view-only-passphrase");
  button("enter")->click();
  CHECK(wait() && tree->topLevelItemCount() == 1 && button("new")->isEnabled());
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
                      const QString &website = QStringLiteral("https://example.invalid")) {
    const auto before = ids();
    bool filled = false;
    QTimer waiter;
    QElapsedTimer activation;
    activation.start();
    QObject::connect(&waiter, &QTimer::timeout, &w, [&] {
      auto dialog = qobject_cast<QDialog *>(QApplication::activeModalWidget());
      if (!dialog || dialog->objectName() != "loginEditor") return;
      if (!dialog->isVisible() || !dialog->isActiveWindow()) {
        if (activation.elapsed() >= 2000) { waiter.stop(); dialog->reject(); }
        return;
      }
      waiter.stop();
      auto title = dialog->findChild<QLineEdit *>("loginTitle");
      auto site = dialog->findChild<QLineEdit *>("loginOrigin");
      auto user = dialog->findChild<QLineEdit *>("loginUsername");
      auto pass = dialog->findChild<QLineEdit *>("loginPassword");
      auto reveal = dialog->findChild<QPushButton *>("loginReveal");
      auto shownText = dialog->findChild<QLabel *>("loginRevealedPassword");
      auto actions = dialog->findChild<QDialogButtonBox *>();
      if (!title || !site || !user || !pass || !reveal || !shownText || !actions) {
        dialog->reject();
        return;
      }
      title->setText("Synthetic login");
      site->setText(website);
      user->setText(name);
      auto generate = dialog->findChild<QPushButton *>("generatePassword");
      if (!generate) { dialog->reject(); return; }
      generate->click();
      if (pass->text().size() != 24 || pass->echoMode() != QLineEdit::Password) {
        dialog->reject(); return;
      }
      pass->setText(secret);
      const bool masked = pass->echoMode() == QLineEdit::Password &&
                          !shownText->isVisible() && shownText->text().isEmpty();
      // Exercise the actual Qt active-window predicate after a real modal
      // activation. Explicit synthetic deactivation must not expose the text.
      QApplication::setActiveWindow(nullptr);
      const bool inactive = !dialog->isActiveWindow();
      QMetaObject::invokeMethod(reveal, "pressed");
      inactiveDenied = inactiveDenied && inactive && !shownText->isVisible() && shownText->text().isEmpty();
      QMetaObject::invokeMethod(reveal, "released");
      QApplication::setActiveWindow(dialog);
      const bool active = dialog->isActiveWindow();
      QMetaObject::invokeMethod(reveal, "pressed");
      const bool shown = active && shownText->isVisible() && shownText->text() == secret &&
                         shownText->textInteractionFlags() == Qt::NoTextInteraction &&
                         pass->echoMode() == QLineEdit::Password;
      QMetaObject::invokeMethod(reveal, "released");
      revealed = revealed && (masked && shown && !shownText->isVisible() &&
                               shownText->text().isEmpty());
      filled = masked && pass->echoMode() == QLineEdit::Password;
      actions->button(QDialogButtonBox::Save)->click();
    });
    waiter.start(5);
    button("newLogin")->click();
    waiter.stop();
    if (!wait() || !filled)
      return false;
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
  CHECK(find(first)->text(0) == "Synthetic login" && find(second)->text(0) == "Synthetic login");
  CHECK(find(first)->text(2) == "synthetic-one" && find(second)->text(2) == "synthetic-two");
  CHECK(find(first)->data(0,smallthingz::SummaryDelegate::Subtitle).toString() ==
        QStringLiteral("synthetic-one · https://example.invalid"));
  CHECK(find(second)->data(0,smallthingz::SummaryDelegate::Subtitle).toString() ==
        QStringLiteral("synthetic-two · https://example.invalid"));
  auto search = w.findChild<QLineEdit *>("searchVault");
  auto types = w.findChild<QComboBox *>("types");
  CHECK(search && types);
  search->setText("synthetic-one");
  CHECK(!find(first)->isHidden() && find(second)->isHidden());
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
        detailSecret->text().isEmpty());
  button("details")->click();
  CHECK(wait() && detail->text().contains("https://example.invalid") &&
        !detail->text().contains("test-only-password-one"));
  button("revealPassword")->click();
  CHECK(wait() && detailSecret->text()=="test-only-password-one" &&
        detailSecret->textInteractionFlags()==Qt::NoTextInteraction &&
        clipboard->text(QClipboard::Clipboard)=="synthetic-before-copy");
  QElapsedTimer revealTime; revealTime.start();
  while (!detailSecret->text().isEmpty() && revealTime.elapsed()<6500) {
    QCoreApplication::processEvents(); QThread::msleep(15);
  }
  CHECK(detailSecret->text().isEmpty());
  button("revealPassword")->click();
  CHECK(wait() && detailSecret->text()=="test-only-password-one");
  tree->setCurrentItem(find(second));
  CHECK(detailSecret->text().isEmpty());
  tree->setCurrentItem(find(first));
  button("copyPassword")->click();
  CHECK(wait() && clipboard->text(QClipboard::Clipboard)=="test-only-password-one" &&
        detailSecret->text().isEmpty());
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
  CHECK(wait() && detailSecret->text()=="test-only-password-one");
  button("lock")->click();
  CHECK(wait() && !detailSecret->isVisible() && detailSecret->text().isEmpty() &&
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
  pw->setText("synthetic-view-only-passphrase");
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
    QTimer waiter;
    QElapsedTimer activation;
    activation.start();
    QObject::connect(&waiter, &QTimer::timeout, &w, [&] {
      auto dialog = qobject_cast<QDialog *>(QApplication::activeModalWidget());
      if (!dialog || dialog->objectName() != "loginEditor") return;
      if (!dialog->isVisible() || !dialog->isActiveWindow()) {
        if (activation.elapsed() >= 2000) { waiter.stop(); dialog->reject(); }
        return;
      }
      waiter.stop();
      auto site = dialog->findChild<QLineEdit *>("loginOrigin");
      auto user = dialog->findChild<QLineEdit *>("loginUsername");
      auto pass = dialog->findChild<QLineEdit *>("loginPassword");
      auto reveal = dialog->findChild<QPushButton *>("loginReveal");
      auto shownText = dialog->findChild<QLabel *>("loginRevealedPassword");
      auto actions = dialog->findChild<QDialogButtonBox *>();
      if (!site || !user || !pass || !reveal || !shownText || !actions ||
          site->text() != "https://example.invalid" || user->text() != name ||
          pass->text() != before || pass->echoMode() != QLineEdit::Password) {
        dialog->reject();
        return;
      }
      if (lockDuringReveal) {
        pass->setText("must-not-commit");
        QMetaObject::invokeMethod(reveal, "pressed");
        const bool shown = shownText->isVisible() && shownText->text() == "must-not-commit";
        button("lock")->click();
        lockRemasked = shown && pass->echoMode() == QLineEdit::Password &&
                       !shownText->isVisible() && shownText->text().isEmpty();
      } else {
        pass->setText("test-only-password-updated");
        editedLogin = true;
        actions->button(QDialogButtonBox::Save)->click();
      }
    });
    waiter.start(5);
    button("edit")->click();
    const bool settled = wait();
    waiter.stop();
    return settled;
  };
  CHECK(openLogin(first, "synthetic-one", "test-only-password-one", false) &&
        editedLogin && ids().contains(first) && ids().contains(second));
  CHECK(openLogin(second, "synthetic-two", "test-only-password-two", true) &&
        lockRemasked && tree->topLevelItemCount() == 0 && pw->isVisible() &&
        !button("newLogin")->isEnabled());
  pw->setText("synthetic-view-only-passphrase");
  button("enter")->click();
  CHECK(wait() && ids().size() == 3 && ids().contains(first) && ids().contains(second));
  QString cardId, identityId;
  auto createExtra = [&](const char *action, const char *editorName,
                         const std::function<bool(QDialog *)> &fill, QString &id) {
    if (!button(action) || !button(action)->isEnabled()) return false;
    const auto before = ids();
    bool filled = false;
    QTimer waiter;
    QElapsedTimer activation; activation.start();
    QObject::connect(&waiter, &QTimer::timeout, &w, [&] {
      auto dialog = qobject_cast<QDialog *>(QApplication::activeModalWidget());
      if (!dialog || dialog->objectName() != editorName) return;
      if (!dialog->isVisible() || !dialog->isActiveWindow()) {
        if (activation.elapsed() >= 2000) { waiter.stop(); dialog->reject(); }
        return;
      }
      waiter.stop();
      filled = fill(dialog);
      if (!filled) dialog->reject();
    });
    waiter.start(5);
    button(action)->click();
    waiter.stop();
    if (!wait() || !filled) return false;
    const auto added = ids() - before;
    if (added.size() != 1) return false;
    id = *added.begin();
    return true;
  };
  CHECK(createExtra("newCard", "cardEditor", [&](QDialog *dialog) {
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
        shown->isVisible() || !shown->text().isEmpty()) return false;
    QMetaObject::invokeMethod(revealNumber, "pressed");
    const bool pan = shown->isVisible() && shown->text() == number->text() &&
                     shown->textInteractionFlags() == Qt::NoTextInteraction;
    QMetaObject::invokeMethod(revealCvv, "pressed");
    const bool code = shown->isVisible() && shown->text() == cvv->text();
    QEvent inactive(QEvent::WindowDeactivate);
    QCoreApplication::sendEvent(dialog, &inactive);
    const bool remasked = !shown->isVisible() && shown->text().isEmpty();
    QMetaObject::invokeMethod(revealCvv, "released");
    if (!pan || !code || !remasked || shown->isVisible() || !shown->text().isEmpty()) return false;
    actions->button(QDialogButtonBox::Save)->click();
    return true;
  }, cardId));
  CHECK(createExtra("newIdentity", "identityEditor", [&](QDialog *dialog) {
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
  auto openExtra = [&](const QString &id, const char *editorName,
                       const std::function<bool(QDialog *)> &edit) {
    auto row = find(id);
    if (!row) return false;
    // Offscreen after a previous modal, explicitly restore the ordinary
    // Window's actual active state before invoking its foreground-only edit.
    const bool previouslyActive=w.isActiveWindow();
    QApplication::setActiveWindow(&w);
    QCoreApplication::processEvents();
    qInfo() << "supplemental edit focus" << previouslyActive << w.isActiveWindow();
    if (!w.isActiveWindow()) return false;
    tree->setCurrentItem(row);
    bool edited = false;
    QTimer waiter;
    QElapsedTimer activation; activation.start();
    QObject::connect(&waiter, &QTimer::timeout, &w, [&] {
      auto dialog = qobject_cast<QDialog *>(QApplication::activeModalWidget());
      if (!dialog || dialog->objectName() != editorName) return;
      if (!dialog->isVisible() || !dialog->isActiveWindow()) {
        if (activation.elapsed() >= 2000) { waiter.stop(); dialog->reject(); }
        return;
      }
      waiter.stop();
      edited = edit(dialog);
      if (!edited) dialog->reject();
    });
    waiter.start(5);
    button("edit")->click();
    const bool settled = wait();
    waiter.stop();
    qInfo() << "supplemental edit result" << settled << edited;
    return settled && edited;
  };
  CHECK(openExtra(cardId, "cardEditor", [&](QDialog *dialog) {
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
        panValue->text()=="••••••••"&&cvvValue->text()=="••••••••");
  CHECK(button("supplementalReveal2")&&button("supplementalCopy4"));
  button("supplementalReveal2")->click();
  CHECK(wait()&&panValue->text()=="0000000000000000"&&cvvValue->text()=="••••••••");
  button("supplementalCopy4")->click();
  CHECK(wait()&&clipboard->text()=="000"&&panValue->text()=="••••••••"&&cvvValue->text()=="••••••••");
  clipboard->setText("owned supplemental sentinel",QClipboard::Clipboard);
  // The real pending native copy may complete, but the original Window
  // focus epoch is retired before its queued UI receipt can disclose.
  button("supplementalCopy2")->click();
  QEvent supplementalInactive(QEvent::WindowDeactivate);
  QCoreApplication::sendEvent(&w,&supplementalInactive);
  CHECK(wait()&&clipboard->text()=="owned supplemental sentinel"&&panValue->text()=="••••••••");
  QApplication::setActiveWindow(&w);QCoreApplication::processEvents();CHECK(w.isActiveWindow());
  CHECK(openExtra(cardId,"cardEditor",[&](QDialog *dialog){
    auto number=dialog->findChild<QLineEdit *>("cardNumber"),cvv=dialog->findChild<QLineEdit *>("cardCvv");
    auto mode=dialog->findChild<QComboBox *>("cardCvvMode");auto actions=dialog->findChild<QDialogButtonBox *>();
    if(!number||!cvv||!mode||!actions||!number->text().isEmpty()||!cvv->text().isEmpty())return false;
    mode->setCurrentIndex(2);if(cvv->isVisible()||!cvv->text().isEmpty())return false;
    actions->button(QDialogButtonBox::Save)->click();return true;
  }));
  QApplication::setActiveWindow(&w);QCoreApplication::processEvents();CHECK(w.isActiveWindow());
  tree->setCurrentItem(find(cardId));button("supplementalReveal2")->click();
  CHECK(wait()&&panValue->text()=="0000000000000000");
  button("supplementalCopy4")->click();
  CHECK(wait()&&clipboard->text()=="owned supplemental sentinel"&&panValue->text()=="••••••••");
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
  CHECK(openExtra(identityId, "identityEditor", [&](QDialog *dialog) {
    auto actions = dialog->findChild<QDialogButtonBox *>();
    if (!actions) return false;
    actions->button(QDialogButtonBox::Save)->click();
    return true;
  }));
  tree->setCurrentItem(find(identityId));
  const auto noOp = w.fixtureSelected();
  CHECK(noOp.id == importedRef.id && noOp.revision == importedRef.revision);
  CHECK(openExtra(identityId, "identityEditor", [&](QDialog *dialog) {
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
  CHECK(openExtra(cardId, "cardEditor", [&](QDialog *dialog) {
    auto number = dialog->findChild<QLineEdit *>("cardNumber");
    auto reveal = dialog->findChild<QPushButton *>("cardRevealNumber");
    auto shown = dialog->findChild<QLabel *>("cardRevealed");
    auto mode=dialog->findChild<QComboBox *>("cardNumberMode");
    if (!number || !reveal || !shown || !mode || !number->text().isEmpty()||number->isVisible()) return false;
    mode->setCurrentIndex(1);if(!number->isVisible()||!number->text().isEmpty())return false;
    number->setText("1111111111111111");
    QMetaObject::invokeMethod(reveal, "pressed");
    if (!shown->isVisible() || shown->text() != number->text()) return false;
    button("lock")->click();
    return number->echoMode() == QLineEdit::Password && !shown->isVisible() && shown->text().isEmpty();
  }));
  CHECK(tree->topLevelItemCount() == 0 && pw->isVisible() &&
        !button("newCard")->isEnabled() && !button("newIdentity")->isEnabled());
  pw->setText("synthetic-view-only-passphrase");
  button("enter")->click();
  CHECK(wait() && ids().size() == 5 && ids().contains(cardId) && ids().contains(identityId));
  QString other;
  CHECK(addLogin("synthetic-one", "test-only-password-three", other,
                 QStringLiteral("https://other.invalid")));
  CHECK(other != first && ids().size() == 6);
  CHECK(find(first)->data(0,smallthingz::SummaryDelegate::Subtitle).toString() ==
        QStringLiteral("https://example.invalid · synthetic-one"));
  CHECK(find(other)->data(0,smallthingz::SummaryDelegate::Subtitle).toString() ==
        QStringLiteral("https://other.invalid · synthetic-one"));
  CHECK(find(second)->data(0,smallthingz::SummaryDelegate::Subtitle).toString() ==
        QStringLiteral("synthetic-two · https://example.invalid"));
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
    tabs->setCurrentIndex(1);
    CHECK(wait() && !w.offerBrowser("https://other.invalid",receive));
    tabs->setCurrentIndex(0);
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
  clipboard->clear(QClipboard::Clipboard);
  button("lock")->click();
  CHECK(wait() && w.message().isEmpty() && pw->isVisible() && pw->text().isEmpty() && tree->topLevelItemCount() == 0);
  qInfo() << "PASS offscreen Qt create, add, edit, trash, lock, unlock, "
             "restore, rejected write, same-site login identities, masked reveal, locked draft and relock, card/identity revisions";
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
  {
    Window w(std::move(location));
    CHECK(uiTest(w));
    VaultDir other("personal");
    Id origin{};
    PendingWrite p{};
    CHECK(other.inspect() == Presence::Existing);
    CHECK(!other.prepare(false, origin, p)); // Same UI slot, not a core lock.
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
        rows.size() == 6);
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
              (site == "https://example.invalid" && name == "synthetic-two" &&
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
  CHECK(matchingNote == 1 && matchingLogins.size() == 3 && matchingCards == 1 && matchingIdentities == 1);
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
        rows.size() == 6);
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
    Window w(std::move(loc));w.show();QApplication::setActiveWindow(&w);
    auto button=[&](const char *name){return w.findChild<QPushButton *>(name);};
    auto tree=w.findChild<QTreeWidget *>();auto pw=w.findChild<QLineEdit *>("password");
    auto conf=w.findChild<QLineEdit *>("confirmation");
    auto wait=[&]{QElapsedTimer t;t.start();while(!w.settled()&&t.elapsed()<65000){
      QCoreApplication::processEvents();QThread::msleep(2);}QCoreApplication::processEvents();return w.settled();};
    CHECK(wait()&&tree&&pw&&conf&&button("enter"));
    pw->setText(QString::fromLatin1(pass));conf->setText(QString::fromLatin1(pass));button("enter")->click();
    CHECK(wait()&&button("newAuthenticator")->isEnabled());
    bool masked=false;
    auto fill=[&](bool replacing){
      QTimer::singleShot(0,&w,[&,replacing]{
        auto *dialog=qobject_cast<QDialog *>(QApplication::activeModalWidget());
        if(!dialog||dialog->objectName()!="authenticatorEditor")return;
        auto title=dialog->findChild<QLineEdit *>("totpTitle");
        auto account=dialog->findChild<QLineEdit *>("totpAccount");
        auto issuer=dialog->findChild<QLineEdit *>("totpIssuer");
        auto secret=dialog->findChild<QLineEdit *>("totpSeed");
        auto alg=dialog->findChild<QComboBox *>("totpAlgorithm");
        auto digits=dialog->findChild<QComboBox *>("totpDigits");
        auto period=dialog->findChild<QSpinBox *>("totpPeriod");
        auto actions=dialog->findChild<QDialogButtonBox *>();
        if(!title||!account||!issuer||!secret||!alg||!digits||!period||!actions){
          dialog->reject();return;
        }
        masked=secret->echoMode()==QLineEdit::Password && secret->text().isEmpty() &&
               secret->contextMenuPolicy()==Qt::NoContextMenu && !secret->dragEnabled();
        if(replacing)masked=masked&&alg->currentData().toInt()==0&&digits->currentData().toInt()==0&&period->value()==0;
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
        actions->button(QDialogButtonBox::Save)->click();
      });
    };
    fill(false);button("newAuthenticator")->click();
    CHECK(masked&&wait()&&tree->topLevelItemCount()==1);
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
    if(shown->text().isEmpty()){button("showTotpCode")->click();CHECK(wait());}
    CHECK(shown->text().size()==6&&expiry->isVisible()&&
          shown->textInteractionFlags()==Qt::NoTextInteraction);
    for(QChar c:shown->text())CHECK(c.unicode()>='0'&&c.unicode()<='9');
    QEvent inactive(QEvent::WindowDeactivate);QApplication::sendEvent(&w,&inactive);
    CHECK(shown->text().isEmpty()&&expiry->text().isEmpty());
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
    CHECK(shown->text().isEmpty()&&expiry->text().isEmpty());
    w.fixtureReceiveTotp(true,stale,"112233");
    CHECK(clipboard->text(QClipboard::Clipboard)=="external literal sentinel");
    auto rollback=literal; rollback.wallAtCopy=qint64(rollback.end*1000)-1;
    w.fixtureReceiveTotp(false,rollback,"445566");
    CHECK(shown->text().isEmpty()&&expiry->text().isEmpty());
    w.fixtureReceiveTotp(true,rollback,"445566");
    CHECK(clipboard->text(QClipboard::Clipboard)=="external literal sentinel");
    // A valid current-window code can nevertheless miss its original
    // admission deadline in the UI queue. Discard it without locking.
    w.fixtureReceiveTotp(false,literal,"991122",true);
    CHECK(shown->text().isEmpty()&&expiry->text().isEmpty()&&w.fixtureSelected().id==live.id);
    CHECK(button("showTotpCode")->isEnabled()&&button("copyTotpCode")->isEnabled());
    w.fixtureReceiveTotp(true,literal,"991122",true);
    CHECK(clipboard->text(QClipboard::Clipboard)=="external literal sentinel"&&w.fixtureSelected().id==live.id);
    w.fixtureReceiveTotp(false,literal,"778899");
    CHECK(shown->text()=="778899"&&expiry->isVisible());
    w.fixtureReceiveTotp(true,literal,"778899");
    CHECK(clipboard->text(QClipboard::Clipboard)=="778899"&&ClipboardLease::instance().fixturePending());
    ClipboardLease::instance().fixtureExpire();
    CHECK(clipboard->text(QClipboard::Clipboard).isEmpty());
    ClipboardLease::instance().fixtureUseOffscreenOwnership(false);
    // Losing same-app window activation with a partial masked seed rejects
    // the draft; a fresh modal must start empty and preserve the revision.
    bool draft=false;
    QTimer::singleShot(0,&w,[&]{
      auto *dialog=qobject_cast<QDialog *>(QApplication::activeModalWidget());
      if(!dialog)return;
      auto *secret=dialog->findChild<QLineEdit *>("totpSeed");
      if(!secret){dialog->reject();return;}
      secret->setText("CCCCCCCCCCCCCCCC");
      QApplication::setActiveWindow(&w);
      draft=QApplication::applicationState()==Qt::ApplicationActive&&!dialog->isActiveWindow();
      if(!draft){dialog->reject();return;}
      QEvent lost(QEvent::WindowDeactivate);QApplication::sendEvent(dialog,&lost);
    });
    button("replaceTotpSeed")->click();
    CHECK(draft&&wait()&&w.fixtureSelected().revision==live.revision);
    QApplication::setActiveWindow(&w);
    masked=false;fill(true);button("replaceTotpSeed")->click();CHECK(masked&&wait());
    tree->setCurrentItem(tree->topLevelItem(0));const auto replacement=w.fixtureSelected();
    CHECK(replacement.id==live.id&&replacement.revision!=live.revision);live=replacement;
    button("lock")->click();CHECK(wait()&&shown->text().isEmpty()&&!button("newAuthenticator")->isEnabled());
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
