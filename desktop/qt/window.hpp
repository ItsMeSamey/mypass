#pragma once
#include "vault_dir.hpp"
#include <QtWidgets>
#include <QDate>
#include <QFileSystemWatcher>
#include <memory>
#include <functional>
#include <optional>
#include <smallthingz/desktop_ui.hpp>
#include <smallthingz/widgets.hpp>
#include <QRandomGenerator>
#include <QClipboard>
#include <QMimeData>
#include <QDateTime>
#include <QElapsedTimer>
#include <QInputMethodEvent>
#include <QDragEnterEvent>
#include <QDragMoveEvent>
#include <QDropEvent>
#include <QMouseEvent>
#include <QValidator>
#include <limits>
namespace mp {
inline QByteArray note(const QString &title, const QString &body) {
  return QJsonDocument(
             QJsonObject{{"secure_note",
                          QJsonObject{{"title", title}, {"body", body}}}})
      .toJson(QJsonDocument::Compact);
}
inline void wipeText(QString &text) {
  if (!text.isEmpty() && text.isDetached()) {
    volatile char *p = reinterpret_cast<volatile char *>(text.data());
    for (qsizetype i = 0; i < text.size() * qsizetype(sizeof(QChar)); ++i)
      p[i] = 0;
  }
  text.clear();
}
// Qt editors can normalize imported CRLF, NBSP or separator characters.
// Preserve a field byte-for-byte when its displayed value was not changed.
inline QString unchangedField(const QString &value, const QString &displayed,
                              const QString &original) {
  return value == displayed ? original : value;
}
inline QString editablePlainText(const QPlainTextEdit &field) {
  // Unlike toPlainText(), raw text retains NBSP. Qt's document represents
  // paragraph boundaries as U+2029; the editable representation uses LF.
  auto value = field.document()->toRawText();
  value.replace(QChar::ParagraphSeparator, QLatin1Char('\n'));
  return value;
}
struct LoginData {
  QString title, origin, username, password;
  LoginData() = default;
  LoginData(const LoginData &) = delete;
  LoginData &operator=(const LoginData &) = delete;
  ~LoginData() {
    for (auto *field : {&title, &origin, &username, &password})
      wipeText(*field);
  }
  bool same(const LoginData &other) const {
    return title == other.title && origin == other.origin &&
           username == other.username && password == other.password;
  }
  bool valid() const {
    auto fits = [](const QString &s, qsizetype limit) {
      Buffer b;
      b.bytes = s.toUtf8();
      return b.bytes.size() <= limit;
    };
    return !title.trimmed().isEmpty() && !password.isEmpty() &&
           fits(title, 512) && fits(origin, 2048) && fits(username, 1024) &&
           fits(password, 4096);
  }
  QByteArray encoded() const {
    return QJsonDocument(QJsonObject{{"login", QJsonObject{
        {"title", title}, {"origin", origin}, {"username", username},
        {"password", password}}}}).toJson(QJsonDocument::Compact);
  }
};
// No password clipboard action, including while an explicit reveal is held.
class SecretLineEdit final : public QLineEdit {
public:
  explicit SecretLineEdit(const QString &initial) : QLineEdit(initial) {
    setEchoMode(QLineEdit::Password);
    setDragEnabled(false);
    setContextMenuPolicy(Qt::NoContextMenu);
    setInputMethodHints(Qt::ImhHiddenText | Qt::ImhNoPredictiveText |
                        Qt::ImhSensitiveData);
  }
protected:
  void keyPressEvent(QKeyEvent *event) override {
    if (event->matches(QKeySequence::Copy) || event->matches(QKeySequence::Cut)) {
      event->accept();
      return;
    }
    QLineEdit::keyPressEvent(event);
  }
};
// Authenticator seeds are input-only. No reveal, undo/redo, context menu,
// drag, or clipboard output is offered. QLineEdit clears its undo history on
// setText; the short-lived modal owns the field and destroys it on exit.
class SeedValidator final : public QValidator {
public:
  explicit SeedValidator(QObject *parent):QValidator(parent){}
  static bool symbols(QStringView value) {
    for(QChar c:value) {
      const auto n=c.unicode();
      if(!((n>='A'&&n<='Z')||(n>='2'&&n<='7')))return false;
    }
    return true;
  }
  State validate(QString &input,int &) const override {
    return input.size()<=205 && symbols(input) ? Acceptable : Invalid;
  }
};
class SeedLineEdit final : public QLineEdit {
  bool rejected=false;
  void deny(){rejected=true;emit inputRejected();}
  bool fits(QStringView value) const {
    return value.size()<=205 && SeedValidator::symbols(value) &&
        text().size()-selectionLength()+value.size()<=205;
  }
  void pasteExact(QClipboard::Mode mode) {
    auto value=QApplication::clipboard()->text(mode);
    if(!fits(value))deny();else insert(value);
    wipeText(value);
  }
public:
  SeedLineEdit() {
    setEchoMode(QLineEdit::Password);
    setDragEnabled(false);setAcceptDrops(true);
    setContextMenuPolicy(Qt::NoContextMenu);
    setInputMethodHints(Qt::ImhHiddenText | Qt::ImhNoPredictiveText | Qt::ImhSensitiveData);
    // One invalid sentinel beyond the canonical maximum ensures even a
    // Qt-internal truncation cannot turn an oversized input into a valid key.
    // The validator rejects that sentinel; the latch prevents submitting any
    // previously retained prefix until the user explicitly clears the field.
    setMaxLength(206);
    setValidator(new SeedValidator(this));
    connect(this,&QLineEdit::inputRejected,this,[this]{rejected=true;});
    connect(this,&QLineEdit::textChanged,this,[this](const QString &v){
      // Latch only clears via Clear key, even if Qt rolls a failed
      // insertion back to an empty field after emitting inputRejected.
      if(v.size()>205||!SeedValidator::symbols(v))rejected=true;
    });
  }
  bool rejectedInput() const {return rejected;}
  void clearInput(){auto previous=text();setText({});wipeText(previous);rejected=false;}
protected:
  void keyPressEvent(QKeyEvent *e) override {
    if (e->matches(QKeySequence::Copy) || e->matches(QKeySequence::Cut) ||
        e->matches(QKeySequence::Undo) || e->matches(QKeySequence::Redo)) {
      e->accept(); return;
    }
    if(e->matches(QKeySequence::Paste)){pasteExact(QClipboard::Clipboard);e->accept();return;}
    QLineEdit::keyPressEvent(e);
  }
  void mousePressEvent(QMouseEvent *e) override {
    if(e->button()==Qt::MiddleButton){e->accept();return;}
    QLineEdit::mousePressEvent(e);
  }
  void mouseReleaseEvent(QMouseEvent *e) override {
    if(e->button()==Qt::MiddleButton){
      if(QApplication::clipboard()->supportsSelection())pasteExact(QClipboard::Selection);
      e->accept();return;
    }
    QLineEdit::mouseReleaseEvent(e);
  }
  void inputMethodEvent(QInputMethodEvent *e) override {
    const auto commit=e->commitString(),preedit=e->preeditString();
    if(commit.size()>205 || preedit.size()>205 || !SeedValidator::symbols(commit)){
      deny();e->accept();return;
    }
    QLineEdit::inputMethodEvent(e);
  }
  void dragEnterEvent(QDragEnterEvent *e) override {
    if(e->mimeData()->hasText())e->acceptProposedAction();else e->ignore();
  }
  void dragMoveEvent(QDragMoveEvent *e) override {
    if(e->mimeData()->hasText())e->acceptProposedAction();else e->ignore();
  }
  void dropEvent(QDropEvent *e) override {
    if(!e->mimeData()->hasText()){e->ignore();return;}
    auto value=e->mimeData()->text();
    // A drop can insert at its own cursor rather than replace the current
    // selection. Use the conservative length bound before forwarding.
    if(value.size()>205||!SeedValidator::symbols(value)||text().size()+value.size()>205){
      deny();e->ignore();wipeText(value);return;
    }
    wipeText(value);QLineEdit::dropEvent(e);
  }
};
inline bool canonicalSeed(QByteArrayView b) {
  if (b.size() < 16 || b.size() > 205) return false;
  int last = 0;
  for (const char c : b) {
    if (c >= 'A' && c <= 'Z') last = c - 'A';
    else if (c >= '2' && c <= '7') last = c - '2' + 26;
    else return false;
  }
  const auto unused = int((b.size() * 5) % 8);
  return unused < 5 && (last & ((1 << unused)-1)) == 0;
}
inline bool encodeTotp(Buffer &out, const QString &title, const QString &issuer,
                       const QString &account, QByteArrayView seed, int algorithm,
                       int digits, int period, const Ref *expected=nullptr) {
  wipe(out.bytes);
  if (title.trimmed().isEmpty() || account.trimmed().isEmpty() ||
      !canonicalSeed(seed) || algorithm < 1 || algorithm > 3 ||
      (digits != 6 && digits != 8) || period < 1 || period > 300) return false;
  Buffer t,i,a;
  t.bytes = title.toUtf8(); i.bytes = issuer.toUtf8(); a.bytes = account.toUtf8();
  if (t.bytes.size() > 512 || i.bytes.size() > 512 || a.bytes.size() > 512) return false;
  // Reserve exact length before ever copying the seed; no append-induced
  // reallocation can leave behind a previous heap copy of seed bytes.
  const int prefix=expected?32:0;
  out.bytes.resize(prefix + 6 + 8 + t.bytes.size() + i.bytes.size() + a.bytes.size() + seed.size());
  char *p = out.bytes.data();
  if (expected) {
    std::memcpy(p,expected->id.data(),16); std::memcpy(p+16,expected->revision.data(),16); p+=32;
  }
  p[0]=char(algorithm); p[1]=char(digits);
  qToLittleEndian<quint32>(quint32(period),p+2); p+=6;
  for (const auto field : {QByteArrayView(t.bytes),QByteArrayView(i.bytes),QByteArrayView(a.bytes),seed}) {
    qToLittleEndian<quint16>(quint16(field.size()),p); p+=2;
    if (!field.isEmpty()) { std::memcpy(p,field.data(),size_t(field.size())); p+=field.size(); }
  }
  return true;
}
struct TotpCode {
  quint64 start=0,end=0;
  QString digits;
  ~TotpCode() { wipeText(digits); }
  int remaining(qint64 now) const {
    if (now < 0 || end <= start || end-start > 300 ||
        end > quint64(std::numeric_limits<qint64>::max()/1000)) return 0;
    const auto n = quint64(now);
    if (n < start*1000 || n >= end*1000) return 0;
    return int(end*1000-n);
  }
  bool decode(const QByteArray &b) {
    if (b.size()!=23 && b.size()!=25) return false;
    start=qFromLittleEndian<quint64>(b.constData());
    end=qFromLittleEndian<quint64>(b.constData()+8);
    const int n=quint8(b[16]);
    if ((n!=6 && n!=8) || b.size()!=17+n || end<=start ||
        end-start>300 || start%(end-start)!=0) return false;
    for (int j=0;j<n;++j) if (b[17+j]<'0'||b[17+j]>'9') return false;
    digits=QString::fromLatin1(b.constData()+17,n);
    return true;
  }
};
enum class SupplementalKind { Card, Identity };
struct SupplementalData {
  SupplementalKind kind;
  QString title, holder, number, cvv, name, email, phone, address;
  int month = 1, year = QDate::currentDate().year();
  explicit SupplementalData(SupplementalKind k) : kind(k) {}
  SupplementalData(const SupplementalData &) = delete;
  SupplementalData &operator=(const SupplementalData &) = delete;
  ~SupplementalData() {
    for (auto *field : {&title, &holder, &number, &cvv, &name, &email, &phone, &address})
      wipeText(*field);
  }
  bool card() const { return kind == SupplementalKind::Card; }
  static bool fits(const QString &s, qsizetype limit) {
    Buffer b;
    b.bytes = s.toUtf8();
    return b.bytes.size() <= limit;
  }
  static bool digits(const QString &s) {
    for (auto c : s)
      if (c.unicode() < '0' || c.unicode() > '9')
        return false;
    return true;
  }
  bool valid() const {
    if (title.trimmed().isEmpty() || !fits(title, 512))
      return false;
    if (card())
      return fits(holder, 512) && number.size() >= 8 && number.size() <= 19 &&
             digits(number) && month >= 1 && month <= 12 && year >= 1000 &&
             year <= 9999 && (cvv.isEmpty() || cvv.size() == 3 || cvv.size() == 4) &&
             digits(cvv);
    return fits(name, 512) && fits(email, 512) && fits(phone, 128) && fits(address, 4096);
  }
  bool same(const SupplementalData &other) const {
    return kind == other.kind && title == other.title &&
           (card() ? holder == other.holder && number == other.number &&
                     cvv == other.cvv && month == other.month && year == other.year
                   : name == other.name && email == other.email &&
                     phone == other.phone && address == other.address);
  }
  bool decode(const QJsonObject &value) {
    if (card()) {
      if (value.size() != 6 || !value.value("title").isString() ||
          !value.value("holder").isString() || !value.value("number").isString() ||
          !value.value("cvv").isString() || !value.value("expiry_month").isDouble() ||
          !value.value("expiry_year").isDouble())
        return false;
      month = value.value("expiry_month").toInt(-1);
      year = value.value("expiry_year").toInt(-1);
      if (value.value("expiry_month").toDouble() != month ||
          value.value("expiry_year").toDouble() != year)
        return false;
      holder = value.value("holder").toString();
      number = value.value("number").toString();
      cvv = value.value("cvv").toString();
    } else {
      if (value.size() != 5 || !value.value("title").isString() ||
          !value.value("name").isString() || !value.value("email").isString() ||
          !value.value("phone").isString() || !value.value("address").isString())
        return false;
      name = value.value("name").toString();
      email = value.value("email").toString();
      phone = value.value("phone").toString();
      address = value.value("address").toString();
    }
    title = value.value("title").toString();
    return valid();
  }
  QByteArray encoded() const {
    QJsonObject object;
    if (card())
      object.insert("card", QJsonObject{{"title", title}, {"holder", holder},
          {"number", number}, {"expiry_month", month}, {"expiry_year", year}, {"cvv", cvv}});
    else
      object.insert("identity", QJsonObject{{"title", title}, {"name", name},
          {"email", email}, {"phone", phone}, {"address", address}});
    return QJsonDocument(object).toJson(QJsonDocument::Compact);
  }
};
// Mask on deactivation/hidden dialogs, even if the application remains active.
class MaskOnDeactivate final : public QObject {
  std::function<void()> mask;
public:
  explicit MaskOnDeactivate(std::function<void()> fn) : mask(std::move(fn)) {}
protected:
  bool eventFilter(QObject *, QEvent *event) override {
    if (event->type() == QEvent::WindowDeactivate || event->type() == QEvent::Hide ||
        event->type() == QEvent::Close)
      mask();
    return false;
  }
};
class SeedDialogGuard final : public QObject {
  std::function<void(QEvent::Type)> action;
public:
  explicit SeedDialogGuard(std::function<void(QEvent::Type)> f):action(std::move(f)){}
protected:
  bool eventFilter(QObject *,QEvent *e) override {
    if(e->type()==QEvent::WindowDeactivate||e->type()==QEvent::Hide||e->type()==QEvent::Close)
      action(e->type());
    return false;
  }
};
inline bool receiptMatches(const PendingWrite &w, const Answer &a) {
  const auto &b = a.payload.bytes;
  if (w.id == Id{} || a.queried != w.id || a.status != MYPASS_OK)
    return false;
  if (w.op == MYPASS_CREATE)
    return b.isEmpty();
  return b.size() == 49 && readId(b.constData()) == w.id &&
         quint8(b[48]) <= 1 && readId(b.constData() + 16) != Id{} &&
         readId(b.constData() + 32) != Id{} &&
         (w.target == Id{} || readId(b.constData() + 16) == w.target);
}
// Only an explicit user Copy creates this transient clipboard lease. It
// belongs to QApplication, not to a vault window, so locking/switching does
// not accidentally cancel expiry. Never touch PRIMARY or external content.
inline bool ownsCopyLease(bool owns, const QByteArray &expected,
                          const QByteArray &current) {
  return owns && !expected.isEmpty() && expected == current;
}
class ClipboardLease final : public QObject {
  QTimer timer;
  QByteArray marker;
#ifdef MYPASS_TEST_HARNESS
  bool fixtureOffscreenOwner=false;
  QPointer<QMimeData> fixturePublished;
#endif
  ClipboardLease() : QObject(qApp) {
    timer.setSingleShot(true);
    connect(&timer,&QTimer::timeout,this,[this]{ expire(); });
    connect(qApp,&QCoreApplication::aboutToQuit,this,[this]{ expire(); });
  }
  void expire() {
    timer.stop();
    if (marker.isEmpty()) return;
    auto *c = QApplication::clipboard();
    const auto *m = c->mimeData(QClipboard::Clipboard);
    bool owns=c->ownsClipboard();
#ifdef MYPASS_TEST_HARNESS
    // Offscreen Qt may not implement native clipboard ownership. Only the
    // linked fixture can supply it, and only for the exact MIME object it
    // published. Real clear/expiry logic still runs; replacement is excluded.
    owns=owns||(fixtureOffscreenOwner&&QApplication::platformName()=="offscreen"&&
                fixturePublished&&fixturePublished.data()==m);
#endif
    if (m && ownsCopyLease(owns, marker,
                          m->data("application/x-mypass-copy-lease")))
      c->clear(QClipboard::Clipboard);
    marker.clear();
#ifdef MYPASS_TEST_HARNESS
    fixturePublished.clear();
#endif
  }
public:
  static ClipboardLease &instance() {
    static auto *owner = new ClipboardLease;
    return *owner;
  }
#ifdef MYPASS_TEST_HARNESS
  void fixtureExpire() { expire(); }
  void fixtureUseOffscreenOwnership(bool active) { fixtureOffscreenOwner=active; }
  bool fixturePending() const {return !marker.isEmpty();}
#endif
  void publish(const QString &password, int duration = 30000) {
    if (duration <= 0) return;
    QElapsedTimer publishing; publishing.start();
    marker = QUuid::createUuid().toRfc4122();
    auto *mime = new QMimeData;
    mime->setText(password);
    mime->setData("application/x-mypass-copy-lease",marker);
#ifdef MYPASS_TEST_HARNESS
    if(fixtureOffscreenOwner&&QApplication::platformName()=="offscreen")fixturePublished=mime;
#endif
    QApplication::clipboard()->setMimeData(mime,QClipboard::Clipboard);
    const auto left=qint64(qMin(30000,duration))-publishing.elapsed();
    if(left<=0)expire();else timer.start(int(left));
  }
};
class Window final : public QWidget {
  QThread thread;
  QObject *worker = new QObject;
  Session core;
  std::unique_ptr<VaultDir> directory;
  const QByteArray path;
  const bool createOnly = false;
  Id expectedOrigin{}; // worker only
  bool unsafe = false, recoveryOnly = false, requiresUnlock = false;
  QTimer idle, codeTimer, syncWake;
  QFileSystemWatcher changes;
  QByteArray linked;
  bool pendingSync = false;
  QString syncWarning;
  QElapsedTimer codeElapsed;
  quint64 codeStart=0, codeEnd=0, revealEpoch=0, codeIntentEpoch=0;
  int codeLifetime=0;
  std::atomic_bool stop{false};
  quint64 generation = 0;
  bool active = false, busy = false, created = false, opened = false,
       failed = false;
  // The immutable path and the original operation ID identify the recovery
  // destination. No pending request bytes or credentials are retained.
  Id uncertain{}, target{};
  int uncertainOp = 0;
  bool recovering() const { return uncertain != Id{}; }
  void remember(int op, const Answer &a) {
    if (recovering() || a.durable == Id{} || a.definitelyNotCommitted)
      return;
    if (a.status != MYPASS_UNCERTAIN && a.status != MYPASS_IO &&
        a.status != MYPASS_CONFLICT && a.status != MYPASS_TOO_LATE)
      return;
    uncertain = a.durable;
    target = a.target;
    uncertainOp = op;
    if (op == MYPASS_CREATE)
      requiresUnlock = true;
  }
  QList<Row> rows;
  quint32 previewTotal = 0;
  enum class ReadIntent { Edit, View, Reveal, Copy };
  ReadIntent intent = ReadIntent::Edit;
  QWidget vaultPanel, gatePanel;
  QVBoxLayout *gateForm = nullptr;
  QLabel vaultName, gateTitle, gateHint, detailTitle, detailInfo, revealed, codeTime;
  QComboBox kinds;
  QPushButton view{"View details"}, reveal{"Reveal password"}, copy{"Copy password"};
  QPushButton showCode{"Show one-time code"}, copyCode{"Copy one-time code"}, replaceSeed{"Replace authenticator…"};
  QByteArray revealLease;
  QLineEdit password, confirmation, search;
  QLabel status;
  QPushButton sync{"Sync passwords via Centeral…"};
  QPushButton enter{"&Create vault"}, lock{"&Lock"}, add{"&New note…"},
      addLogin{"New &login…"}, addCard{"New &card…"},
      addIdentity{"New &identity…"}, addTotp{"New &authenticator…"}, edit{"&Open entry…"}, move{"Move to &Trash"}, resolve{"Check receipt"};
  QTabBar tabs;
  QTreeWidget tree;
  QPointer<QDialog> editor;
  int index() const {
    auto item = tree.currentItem();
    return item && !item->isHidden() ? item->data(0, Qt::UserRole).toInt() : -1;
  }
  bool selectedRef(const Ref &expected) const {
    const auto i = index();
    return active && !busy && !recovering() && !failed && !stop &&
           tabs.currentIndex() == 0 && expected.id != Id{} &&
           expected.revision != Id{} && i >= 0 && i < rows.size() &&
           !rows.at(i).conflict && rows.at(i).ref.id == expected.id &&
           rows.at(i).ref.revision == expected.revision;
  }
  static QString kindName(quint8 kind) {
    switch (kind) {
    case 1: return "Login";
    case 2: return "Secure note";
    case 3: return "Card";
    case 4: return "Identity";
    case 5: return "Authenticator";
    default: return "Unsupported item";
    }
  }
  void hideReveal() {
    ++revealEpoch;
    revealed.clear();
    revealLease.clear();
    codeTimer.stop(); codeStart=codeEnd=0; codeLifetime=0;
    codeTime.clear(); codeTime.hide();
  }
  void updateCodeTime() {
    if (!codeEnd || !isActiveWindow() || !active || busy || stop) { hideReveal(); return; }
    TotpCode code; code.start=codeStart; code.end=codeEnd;
    const int left=qMin(code.remaining(QDateTime::currentMSecsSinceEpoch()),
                        qMax(0,codeLifetime-int(codeElapsed.elapsed())));
    if (left<=0) { hideReveal(); status.setText("Code expired. Show a new code."); return; }
    codeTime.setText(QString("Expires in %1 s").arg((left+999)/1000));
    codeTime.show();
    codeTimer.start(qMin(250,left));
  }
  void showDetail() {
    hideReveal();
    const int i = index();
    if (!active || i < 0 || i >= rows.size()) {
      detailTitle.setText(rows.isEmpty() ? (tabs.currentIndex() ? "Trash is empty" : "Your vault is empty")
                                         : "Select an item");
      detailInfo.setText(rows.isEmpty() ? (tabs.currentIndex() ? "Deleted items appear here." : "Use New login to save a password.")
                                        : "");
      return;
    }
    const auto &r = rows.at(i);
    detailTitle.setText(r.title.isEmpty() ? kindName(r.kind) : r.title);
    QString info = kindName(r.kind);
    if (r.kind == 1)
      info += "\n\nUsername: " + r.username + "\nWebsite: " + r.origin + "\nPassword: ••••••••";
    if (r.kind == 5) info += "\n\nAccount: " + r.username + "\nIssuer: " + r.origin + "\nSeed cannot be revealed.";
    if (r.conflict) info += "\nConflicting revisions — editing disabled";
    detailInfo.setText(info);
  }
  void clearRows() {
    tree.clear();
    for (auto &r : rows)
      for (auto *v : {&r.title, &r.username, &r.origin}) wipeText(*v);
    rows.clear();
    detailTitle.clear();
    detailInfo.clear();
    hideReveal();
    previewTotal = 0;
  }
  void readSelected(ReadIntent next) {
    const int i = index();
    if (i < 0 || i >= rows.size() || !selectedRef(rows.at(i).ref) ||
        !rows.at(i).kind || ((next == ReadIntent::Copy || next == ReadIntent::Reveal) && rows.at(i).kind != 1)) return;
    hideReveal();
    intent = next;
    if (rows.at(i).kind == 5) {
      if (next == ReadIntent::View) { codeIntentEpoch=revealEpoch; request(MYPASS_TOTP_CODE,reference(rows.at(i).ref)); }
      return;
    }
    request(MYPASS_READ_LOCAL, reference(rows.at(i).ref));
  }
  void requestCode(bool clipboard) {
    const int i=index();
    if (i<0 || i>=rows.size() || rows.at(i).kind!=5 ||
        !selectedRef(rows.at(i).ref) || !isActiveWindow()) return;
    hideReveal();
    intent=clipboard ? ReadIntent::Copy : ReadIntent::View;
    codeIntentEpoch=revealEpoch;
    request(MYPASS_TOTP_CODE,reference(rows.at(i).ref));
  }
  void copyPassword(const QString &password) {
    if (!isActiveWindow() || password.isEmpty()) return;
    ClipboardLease::instance().publish(password);
    status.setText("Password copied. MyPass clears its own clipboard copy after 30 seconds if still owned.");
  }
  void controls() {
    const bool authenticated = active && !busy && !failed;
    const bool ready = authenticated && !recovering();
    const bool gate = !active && !recoveryOnly && !unsafe;
    const bool trash = tabs.currentIndex() == 1;
    const int i = index();
    const bool selected = i >= 0 && i < rows.size() && !rows.at(i).conflict;
    gatePanel.setVisible(gate);
    vaultPanel.setVisible(active);
    const bool unlock = created || requiresUnlock;
    gateTitle.setText(vaultName.text());
    gateHint.setVisible(!unlock);
    vaultName.setVisible(active || recoveryOnly);
    status.setAlignment(active ? Qt::AlignLeft : Qt::AlignCenter);
    password.setVisible(gate);
    confirmation.setVisible(gate && directory && !created && !requiresUnlock);
    confirmation.setEnabled(gate && !busy && !failed);
    sync.setText(linked.isEmpty() ? "Sync passwords via Centeral…" : "Turn off automatic sync");
    sync.setVisible(gate && directory && requiresUnlock && !recovering());
    sync.setEnabled(gate && !busy && !failed && !stop);
    enter.setVisible(gate);
    enter.setEnabled(gate && !busy && !failed);
    password.setEnabled(gate && !busy && !failed);
    enter.setText((created || requiresUnlock) ? "&Unlock vault"
                                              : "&Create vault");
    lock.setVisible(active || recoveryOnly);
    lock.setEnabled((active || recoveryOnly) && !stop.load());
    tabs.setEnabled(ready);
    tree.setEnabled(ready);
    search.setEnabled(ready);
    add.setEnabled(ready && !trash);
    addLogin.setEnabled(ready && !trash);
    addCard.setEnabled(ready && !trash);
    addIdentity.setEnabled(ready && !trash);
    addTotp.setEnabled(ready && !trash);
    const auto kind = selected ? rows.at(i).kind : 0;
    edit.setEnabled(ready && !trash && selected && kind && kind!=5);
    view.setEnabled(ready && !trash && selected && kind && kind!=5);
    reveal.setEnabled(ready && !trash && selected && kind == 1);
    copy.setEnabled(reveal.isEnabled());
    const bool authenticator=selected && kind==5 && !trash;
    for(auto *b:{&showCode,&copyCode,&replaceSeed}) {
      b->setVisible(authenticator); b->setEnabled(ready&&authenticator);
    }
    for(auto *b:{&view,&edit}) b->setVisible(selected && !authenticator && !trash);
    for(auto *b:{&reveal,&copy}) b->setVisible(selected && kind == 1 && !trash);
    move.setVisible(selected);
    kinds.setEnabled(ready);
    move.setText(trash ? "&Restore" : "&Move to Trash");
    move.setEnabled(ready && selected);
    resolve.setVisible(recoveryOnly && recovering());
    resolve.setEnabled(recoveryOnly && !busy && !failed && recovering());
    if (switchState)
      switchState(canSwitch());
  }
  void filter() {
    int visible = 0;
    for (int i = 0; i < tree.topLevelItemCount(); ++i) {
      auto *it = tree.topLevelItem(i);
      const auto &r = rows.at(it->data(0, Qt::UserRole).toInt());
      const auto query = search.text();
      const bool match = r.title.contains(query, Qt::CaseInsensitive) ||
                         r.username.contains(query, Qt::CaseInsensitive) ||
                         r.origin.contains(query, Qt::CaseInsensitive) ||
                         (r.kind == 0 && kindName(0).contains(query, Qt::CaseInsensitive));
      it->setHidden(!match || (kinds.currentIndex() > 0 && r.kind != kinds.currentIndex()));
      if (!it->isHidden())
        ++visible;
    }
    if (active && !busy && !recovering()) {
      if (!syncWarning.isEmpty()) status.setText(syncWarning);
      else if (rows.isEmpty())
        status.clear();
      else if (!visible)
        status.setText("No matching items.");
      else
        status.setText(
            QString(visible == 1 ? "%1 item" : "%1 items")
                .arg(visible));
    }
    showDetail();
    controls();
  }
  void showRows() {
    tree.clear();
    for (int i = 0; i < rows.size(); ++i) {
      const auto &r = rows.at(i);
      auto hex = reference(r.ref).left(16).toHex();
      auto *item = new QTreeWidgetItem(
          &tree, {r.title.isEmpty() ? kindName(r.kind) : r.title,
                  r.conflict ? "Conflict" : kindName(r.kind), r.username});
      item->setData(0, Qt::UserRole, i);
      item->setData(0, Qt::UserRole + 1, QString::fromLatin1(hex));
    }
    tree.header()->setSectionResizeMode(0, QHeaderView::Stretch);
    tree.header()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    tree.header()->setStretchLastSection(false);
    filter();
  }
  void reload() {
    clearRows();
    request(tabs.currentIndex() == 1 ? MYPASS_PREVIEW_TOTP_TRASH : MYPASS_PREVIEW_TOTP_LIVE,
            previewOffset(0));
  }
  void seal() {
    if (active || recoveryOnly || busy)
      retire();
  }
  // This path also handles a failed promotion, when active was never true.
  void retire(bool afterFailure = false, bool missing = false) {
    if (stop.exchange(true))
      return;
    ++generation;
    active = false;
    recoveryOnly = false;
    idle.stop();
    syncWake.stop();
    pendingSync = false;
    syncWarning.clear();
    busy = true;
    controls();
    if (editor)
      editor->reject();
    clearRows();
    search.clear();
    password.setText({});
    confirmation.setText({});
    status.setText("Locking…");
    QMetaObject::invokeMethod(
        worker,
        [this, afterFailure, missing] {
          // A successful lock preserves Worker.bound. Never shed it merely
          // because the UI was locked. Only a failed barrier retires a client.
          int closed = MYPASS_OK;
          if (opened && core.lock() != MYPASS_OK) {
            closed = core.close();
            opened = false;
          }
          QMetaObject::invokeMethod(
              this,
              [this, closed, afterFailure, missing] {
                busy = false;
                failed = closed != MYPASS_OK;
                stop = false;
                if (failed)
                  status.setText("Shutdown unconfirmed. Quit MyPass.");
                else if (missing)
                  status.setText("Receipt or vault missing. Writes remain "
                                 "blocked. Restore the original vault before "
                                 "retrying verification.");
                else if (recovering())
                  status.setText("Locked. Unlock this vault to check the "
                                 "pending receipt.");
                else if (afterFailure)
                  status.setText("Request failed. Vault locked.");
                else
                  status.setText("Locked");
                controls();
                if (!failed && !unsafe) password.setFocus();
              },
              Qt::QueuedConnection);
        },
        Qt::QueuedConnection);
  }
  void editNote(bool fresh, QString title = {}, QString body = {},
                Ref expected = {}) {
    if (!active || recovering() || busy || (!fresh && !selectedRef(expected)))
      return;
    const int selected = index();
    const auto epoch = generation;
    QDialog dialog(this);
    editor = &dialog;
    dialog.setWindowTitle(fresh ? "New secure note" : "Edit secure note");
    QFormLayout layout(&dialog);
    QLineEdit name(title);
    name.setMaxLength(128);
    name.setInputMethodHints(Qt::ImhSensitiveData | Qt::ImhNoPredictiveText);
    QPlainTextEdit text;
    text.setUndoRedoEnabled(false);
    text.setInputMethodHints(Qt::ImhSensitiveData | Qt::ImhNoPredictiveText);
    text.setPlainText(body);
    QString displayedTitle = name.text(), displayedBody = editablePlainText(text);
    layout.addRow("&Title", &name);
    layout.addRow("&Body", &text);
    QDialogButtonBox buttons(QDialogButtonBox::Save | QDialogButtonBox::Cancel);
    layout.addRow(&buttons);
    connect(&buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    connect(&buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    QShortcut lockEditor(QKeySequence("Ctrl+L"), &dialog);
    connect(&lockEditor, &QShortcut::activated, this, [this] { seal(); });
    QTimer::singleShot(30000, &dialog, &QDialog::reject);
    dialog.resize(420, 300);
    bool ok = dialog.exec() == QDialog::Accepted;
    editor = nullptr;
    auto nextTitle = unchangedField(name.text(), displayedTitle, title);
    auto nextBody = unchangedField(editablePlainText(text), displayedBody, body);
    wipeText(displayedTitle);
    wipeText(displayedBody);
    name.setText({});
    text.clear();
    if (!ok || !active || epoch != generation || selected != index() ||
        (!fresh && !selectedRef(expected))) {
      wipeText(nextTitle); wipeText(nextBody);
      return;
    }
    if (nextTitle.trimmed().isEmpty()) {
      wipeText(nextTitle); wipeText(nextBody);
      status.setText("A title is required.");
      return;
    }
    if (!fresh && title == nextTitle && body == nextBody) {
      wipeText(nextTitle); wipeText(nextBody);
      return;
    }
    auto data = note(nextTitle, nextBody);
    wipeText(nextTitle); wipeText(nextBody);
    if (!fresh)
      data.prepend(reference(expected));
    request(fresh ? MYPASS_INSERT : MYPASS_REPLACE, std::move(data));
  }
  void editLogin(bool fresh, LoginData &original, Ref expected = {}) {
    if (!active || recovering() || busy || failed || stop ||
        tabs.currentIndex() != 0 || (!fresh && !selectedRef(expected)))
      return;
    const auto epoch = generation;
    auto current = [&] {
      return active && !busy && !recovering() && !failed && !stop &&
             epoch == generation && tabs.currentIndex() == 0 &&
             (fresh || selectedRef(expected));
    };
    QDialog dialog(this);
    editor = &dialog;
    dialog.setWindowTitle(fresh ? "New login" : "Edit login");
    dialog.setObjectName("loginEditor");
    QFormLayout layout(&dialog);
    QLineEdit title(original.title), origin(original.origin), user(original.username);
    SecretLineEdit secret(original.password);
    title.setObjectName("loginTitle");
    origin.setObjectName("loginOrigin");
    user.setObjectName("loginUsername");
    secret.setObjectName("loginPassword");
    title.setMaxLength(512);
    origin.setMaxLength(2048);
    user.setMaxLength(1024);
    secret.setMaxLength(4096);
    for (auto *field : {&title, &origin, &user}) {
      field->setInputMethodHints(Qt::ImhSensitiveData | Qt::ImhNoPredictiveText);
      field->setDragEnabled(false);
    }
    origin.setPlaceholderText("Site or app (descriptive only)");
    layout.addRow("&Title", &title);
    layout.addRow("&Site / app", &origin);
    layout.addRow("&Username", &user);
    auto *passwordRow = new QHBoxLayout;
    QPushButton reveal("Hold to reveal");
    reveal.setObjectName("loginReveal");
    reveal.setAutoDefault(false);
    reveal.setAutoRepeat(false);
    passwordRow->addWidget(&secret, 1);
    passwordRow->addWidget(&reveal);
    layout.addRow("&Password", passwordRow);
    QSpinBox length; length.setRange(16,64); length.setValue(24);
    QPushButton generate("Generate password");
    generate.setObjectName("generatePassword");
    auto *generatorRow = new QHBoxLayout;
    generatorRow->addWidget(&length); generatorRow->addWidget(&generate);
    layout.addRow("Length", generatorRow);
    connect(&generate, &QPushButton::clicked, &dialog, [&] {
      static constexpr char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
      QString generated; generated.reserve(length.value());
      for (int i=0; i<length.value(); ++i)
        generated.append(QLatin1Char(alphabet[QRandomGenerator::system()->generate() & 63]));
      secret.setText(generated);
      wipeText(generated);
    });
    // Never switch the editable field to Normal: on some native platforms
    // selecting revealed text would claim the primary clipboard. The temporary
    // plain label cannot select, drag, open links, or copy the password.
    QLabel revealed;
    revealed.setObjectName("loginRevealedPassword");
    revealed.setTextFormat(Qt::PlainText);
    revealed.setTextInteractionFlags(Qt::NoTextInteraction);
    revealed.setOpenExternalLinks(false);
    revealed.setWordWrap(true);
    revealed.setMaximumWidth(450);
    revealed.hide();
    layout.addRow(&revealed);
    QTimer hide;
    hide.setSingleShot(true);
    hide.setInterval(5000);
    auto mask = [&] {
      hide.stop();
      revealed.clear();
      revealed.hide();
    };
    MaskOnDeactivate revealGuard(mask);
    dialog.installEventFilter(&revealGuard);
    connect(&hide, &QTimer::timeout, &dialog, mask);
    connect(&reveal, &QPushButton::released, &dialog, mask);
    connect(&secret, &QLineEdit::textChanged, &dialog, [&](const QString &) { mask(); });
    connect(&dialog, &QDialog::finished, &dialog, [&](int) { mask(); });
    connect(&reveal, &QPushButton::pressed, &dialog, [&] {
      if (current() && dialog.isActiveWindow()) {
        revealed.setText(secret.text());
        revealed.show();
        hide.start();
      }
    });
    QLabel warning;
    warning.setWordWrap(true);
    warning.setTextFormat(Qt::PlainText);
    layout.addRow(&warning);
    QDialogButtonBox buttons(QDialogButtonBox::Save | QDialogButtonBox::Cancel);
    layout.addRow(&buttons);
    LoginData accepted, displayed;
    displayed.title = title.text();
    displayed.origin = origin.text();
    displayed.username = user.text();
    displayed.password = secret.text();
    auto capture = [&] {
      accepted.title = unchangedField(title.text(), displayed.title, original.title);
      accepted.origin = unchangedField(origin.text(), displayed.origin, original.origin);
      accepted.username = unchangedField(user.text(), displayed.username, original.username);
      accepted.password = unchangedField(secret.text(), displayed.password, original.password);
    };
    connect(&buttons, &QDialogButtonBox::accepted, &dialog, [&] {
      mask();
      if (!current()) { dialog.reject(); return; }
      capture();
      if (!accepted.valid()) {
        warning.setText("Enter a title and password within the supported UTF-8 limits.");
        for (auto *field : {&accepted.title, &accepted.origin, &accepted.username,
                            &accepted.password})
          wipeText(*field);
        return;
      }
      dialog.accept();
    });
    connect(&buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    QShortcut lockEditor(QKeySequence("Ctrl+L"), &dialog);
    connect(&lockEditor, &QShortcut::activated, this, [this] { seal(); });
    connect(qApp, &QGuiApplication::applicationStateChanged, &dialog,
            [&](Qt::ApplicationState state) {
              if (state != Qt::ApplicationActive)
                mask();
            });
    QTimer::singleShot(30000, &dialog, &QDialog::reject);
    dialog.resize(500, 260);
    const bool ok = dialog.exec() == QDialog::Accepted;
    mask();
    for (auto *field : {&title, &origin, &user, static_cast<QLineEdit *>(&secret)})
      field->setText({});
    editor = nullptr;
    if (!ok || !current() || !accepted.valid() ||
        (!fresh && accepted.same(original)))
      return;
    auto data = accepted.encoded();
    if (!fresh)
      data.prepend(reference(expected));
    request(fresh ? MYPASS_INSERT : MYPASS_REPLACE, std::move(data));
  }
  void editSupplemental(bool fresh, SupplementalData &original, Ref expected = {}) {
    if (!active || recovering() || busy || failed || stop ||
        tabs.currentIndex() != 0 || (!fresh && !selectedRef(expected)))
      return;
    const auto epoch = generation;
    auto current = [&] {
      return active && !busy && !recovering() && !failed && !stop &&
             epoch == generation && tabs.currentIndex() == 0 &&
             (fresh || selectedRef(expected));
    };
    QDialog dialog(this);
    editor = &dialog;
    const bool card = original.card();
    dialog.setWindowTitle(card ? (fresh ? "New card" : "Edit card")
                               : (fresh ? "New identity" : "Edit identity"));
    dialog.setObjectName(card ? "cardEditor" : "identityEditor");
    QFormLayout layout(&dialog);
    QLineEdit title(original.title), holder(original.holder), name(original.name),
              email(original.email), phone(original.phone);
    SecretLineEdit number(original.number), cvv(original.cvv);
    QPlainTextEdit address;
    address.setUndoRedoEnabled(false);
    address.setPlainText(original.address);
    address.setInputMethodHints(Qt::ImhSensitiveData | Qt::ImhNoPredictiveText);
    title.setObjectName("supplementalTitle");
    holder.setObjectName("cardHolder");
    number.setObjectName("cardNumber");
    cvv.setObjectName("cardCvv");
    name.setObjectName("identityName");
    email.setObjectName("identityEmail");
    phone.setObjectName("identityPhone");
    address.setObjectName("identityAddress");
    for (auto *field : {&title, &holder, &name, &email, &phone}) {
      field->setMaxLength(field == &phone ? 128 : 512);
      field->setInputMethodHints(Qt::ImhSensitiveData | Qt::ImhNoPredictiveText);
      field->setDragEnabled(false);
    }
    number.setMaxLength(19);
    cvv.setMaxLength(4);
    QSpinBox month, year;
    month.setObjectName("cardMonth");
    year.setObjectName("cardYear");
    month.setRange(1, 12);
    year.setRange(1000, 9999);
    month.setValue(original.month);
    year.setValue(original.year);
    QPushButton revealNumber("Hold to reveal"), revealCvv("Hold to reveal");
    revealNumber.setObjectName("cardRevealNumber");
    revealCvv.setObjectName("cardRevealCvv");
    QLabel revealed;
    revealed.setObjectName("cardRevealed");
    revealed.setTextFormat(Qt::PlainText);
    revealed.setTextInteractionFlags(Qt::NoTextInteraction);
    revealed.setOpenExternalLinks(false);
    revealed.hide();
    QTimer hide;
    hide.setSingleShot(true);
    hide.setInterval(5000);
    auto mask = [&] {
      hide.stop();
      revealed.clear();
      revealed.hide();
    };
    MaskOnDeactivate revealGuard(mask);
    dialog.installEventFilter(&revealGuard);
    connect(&hide, &QTimer::timeout, &dialog, mask);
    connect(&dialog, &QDialog::finished, &dialog, [&](int) { mask(); });
    connect(qApp, &QGuiApplication::applicationStateChanged, &dialog,
            [&](Qt::ApplicationState state) {
              if (state != Qt::ApplicationActive)
                mask();
            });
    auto secretRow = [&](const QString &label, SecretLineEdit &field, QPushButton &reveal) {
      auto *row = new QHBoxLayout;
      reveal.setAutoDefault(false);
      reveal.setAutoRepeat(false);
      row->addWidget(&field, 1);
      row->addWidget(&reveal);
      layout.addRow(label, row);
      connect(&reveal, &QPushButton::released, &dialog, mask);
      connect(&field, &QLineEdit::textChanged, &dialog, [&](const QString &) { mask(); });
      auto *selected = &field;
      connect(&reveal, &QPushButton::pressed, &dialog, [&, selected] {
        mask();
        if (current() && dialog.isActiveWindow() && !selected->text().isEmpty()) {
          revealed.setText(selected->text());
          revealed.show();
          hide.start();
        }
      });
    };
    layout.addRow("&Title", &title);
    if (card) {
      layout.addRow("&Cardholder", &holder);
      secretRow("Card &number", number, revealNumber);
      auto *expiry = new QHBoxLayout;
      expiry->addWidget(&month);
      expiry->addWidget(&year);
      layout.addRow("&Expiry month / year", expiry);
      secretRow("Security &code (optional)", cvv, revealCvv);
      layout.addRow(&revealed);
    } else {
      layout.addRow("&Name", &name);
      layout.addRow("&Email", &email);
      layout.addRow("&Phone", &phone);
      layout.addRow("&Address", &address);
    }
    QLabel warning;
    warning.setTextFormat(Qt::PlainText);
    warning.setWordWrap(true);
    layout.addRow(&warning);
    QDialogButtonBox buttons(QDialogButtonBox::Save | QDialogButtonBox::Cancel);
    layout.addRow(&buttons);
    SupplementalData accepted(original.kind), displayed(original.kind);
    displayed.title = title.text();
    if (card) {
      displayed.holder = holder.text();
      displayed.number = number.text();
      displayed.cvv = cvv.text();
    } else {
      displayed.name = name.text();
      displayed.email = email.text();
      displayed.phone = phone.text();
      displayed.address = editablePlainText(address);
    }
    connect(&buttons, &QDialogButtonBox::accepted, &dialog, [&] {
      mask();
      if (!current()) { dialog.reject(); return; }
      accepted.title = unchangedField(title.text(), displayed.title, original.title);
      if (card) {
        accepted.holder = unchangedField(holder.text(), displayed.holder, original.holder);
        accepted.number = unchangedField(number.text(), displayed.number, original.number);
        accepted.cvv = unchangedField(cvv.text(), displayed.cvv, original.cvv);
        accepted.month = month.value();
        accepted.year = year.value();
      } else {
        accepted.name = unchangedField(name.text(), displayed.name, original.name);
        accepted.email = unchangedField(email.text(), displayed.email, original.email);
        accepted.phone = unchangedField(phone.text(), displayed.phone, original.phone);
        accepted.address = unchangedField(editablePlainText(address), displayed.address, original.address);
      }
      if (!accepted.valid()) {
        warning.setText(card ? "Enter a title, 8–19 ASCII digits, and an empty or 3–4 digit security code."
                             : "Enter a title and fields within supported UTF-8 limits.");
        for (auto *field : {&accepted.title, &accepted.holder, &accepted.number, &accepted.cvv,
                            &accepted.name, &accepted.email, &accepted.phone, &accepted.address})
          wipeText(*field);
        return;
      }
      dialog.accept();
    });
    connect(&buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    QShortcut lockEditor(QKeySequence("Ctrl+L"), &dialog);
    connect(&lockEditor, &QShortcut::activated, this, [this] { seal(); });
    QTimer::singleShot(30000, &dialog, &QDialog::reject);
    dialog.resize(520, card ? 310 : 350);
    const bool ok = dialog.exec() == QDialog::Accepted;
    mask();
    for (auto *field : {&title, &holder, &name, &email, &phone,
                        static_cast<QLineEdit *>(&number), static_cast<QLineEdit *>(&cvv)})
      field->setText({});
    address.clear();
    editor = nullptr;
    if (!ok || !current() || !accepted.valid() || (!fresh && accepted.same(original)))
      return;
    auto data = accepted.encoded();
    if (!fresh)
      data.prepend(reference(expected));
    request(fresh ? MYPASS_INSERT : MYPASS_REPLACE, std::move(data));
  }
  void editAuthenticator(bool fresh, Ref expected={}) {
    if (!active || busy || recovering() || failed || stop || tabs.currentIndex()!=0 ||
        (!fresh && !selectedRef(expected))) return;
    const auto epoch=generation;
    auto current=[&]{return active && !busy && !recovering() && !failed && !stop &&
        generation==epoch && tabs.currentIndex()==0 && (fresh || selectedRef(expected));};
    QDialog dialog(this); editor=&dialog;
    dialog.setObjectName("authenticatorEditor");
    dialog.setWindowTitle(fresh ? "New authenticator" : "Replace authenticator");
    QFormLayout layout(&dialog);
    QLineEdit title,issuer,account;
    title.setObjectName("totpTitle"); issuer.setObjectName("totpIssuer"); account.setObjectName("totpAccount");
    for(auto *field:{&title,&issuer,&account}) {
      field->setMaxLength(512); field->setDragEnabled(false);
      field->setInputMethodHints(Qt::ImhSensitiveData|Qt::ImhNoPredictiveText);
    }
    if(!fresh) {
      const auto &r=rows.at(index());
      title.setText(r.title); issuer.setText(r.origin); account.setText(r.username);
    }
    SeedLineEdit seed;
    seed.setObjectName("totpSeed");
    seed.setAccessibleName("Authenticator secret key");
    seed.setPlaceholderText("Uppercase Base32, without padding");
    QComboBox algorithm,digits;
    algorithm.setObjectName("totpAlgorithm"); digits.setObjectName("totpDigits");
    algorithm.addItem("Choose algorithm",0); algorithm.addItem("SHA-1",1);
    algorithm.addItem("SHA-256",2); algorithm.addItem("SHA-512",3);
    digits.addItem("Choose digits",0); digits.addItem("6",6); digits.addItem("8",8);
    QSpinBox period; period.setObjectName("totpPeriod"); period.setRange(0,300);
    period.setSpecialValueText("Choose period"); period.setSuffix(" s");
    if(fresh){algorithm.setCurrentIndex(1);digits.setCurrentIndex(1);period.setValue(30);}
    QLabel help(fresh ? "Enter the setup key supplied by the account. It is stored encrypted and cannot be revealed later."
                      : "Enter the complete new setup key and its settings. The old key cannot be revealed. Saving replaces this revision and retains encrypted history.");
    help.setTextFormat(Qt::PlainText);help.setWordWrap(true);
    layout.addRow(&help);
    layout.addRow("&Title",&title);layout.addRow("&Issuer (optional)",&issuer);
    layout.addRow("&Account",&account);
    auto *keyRow=new QHBoxLayout;QPushButton clearKey("Clear key");
    clearKey.setObjectName("clearTotpSeed");clearKey.setAutoDefault(false);
    keyRow->addWidget(&seed,1);keyRow->addWidget(&clearKey);
    layout.addRow("&Setup key",keyRow);
    layout.addRow("&Algorithm",&algorithm);layout.addRow("&Digits",&digits);
    layout.addRow("&Period",&period);
    QLabel warning;warning.setTextFormat(Qt::PlainText);warning.setWordWrap(true);layout.addRow(&warning);
    QDialogButtonBox buttons(QDialogButtonBox::Save|QDialogButtonBox::Cancel);
    buttons.button(QDialogButtonBox::Save)->setText(fresh?"Save authenticator":"Replace authenticator");
    layout.addRow(&buttons);
    Buffer accepted;bool accepting=false;
    auto clearSeed=[&]{seed.clearInput();};
    auto syncSave=[&]{
      const bool blocked=seed.rejectedInput();
      buttons.button(QDialogButtonBox::Save)->setEnabled(!blocked);
      if(blocked)warning.setText("Input rejected. Clear the key and enter at most 205 uppercase Base32 characters.");
      else warning.clear();
    };
    connect(&seed,&QLineEdit::inputRejected,&dialog,syncSave);
    connect(&seed,&QLineEdit::textChanged,&dialog,[&]{syncSave();});
    connect(&clearKey,&QPushButton::clicked,&dialog,[&]{clearSeed();syncSave();seed.setFocus();});
    SeedDialogGuard guard([&](QEvent::Type type){
      if(type!=QEvent::WindowDeactivate){clearSeed();return;}
      QTimer::singleShot(0,&dialog,[&]{
        auto *popup=QApplication::activePopupWidget();
        if(!accepting&&dialog.isVisible()&&!dialog.isActiveWindow()&&
           !(popup&&dialog.isAncestorOf(popup))){
          clearSeed();dialog.reject();
        }
      });
    });
    dialog.installEventFilter(&guard);
    connect(&buttons,&QDialogButtonBox::accepted,&dialog,[&]{
      if(!current()){dialog.reject();return;}
      if(seed.rejectedInput()){syncSave();return;}
      auto text=seed.text(); Buffer key;key.bytes=text.toUtf8();
      if(!encodeTotp(accepted,title.text(),issuer.text(),account.text(),key.bytes,
                     algorithm.currentData().toInt(),digits.currentData().toInt(),period.value(),
                     fresh?nullptr:&expected)) {
        wipeText(text);
        warning.setText("Enter a title, account, canonical Base32 setup key and valid settings.");
        return;
      }
      seed.setText({});wipeText(text);wipe(key.bytes);
      accepting=true;dialog.accept();
    });
    connect(&buttons,&QDialogButtonBox::rejected,&dialog,&QDialog::reject);
    connect(qApp,&QGuiApplication::applicationStateChanged,&dialog,[&](Qt::ApplicationState state){
      if(state!=Qt::ApplicationActive){clearSeed();dialog.reject();}
    });
    QShortcut lockEditor(QKeySequence("Ctrl+L"),&dialog);
    connect(&lockEditor,&QShortcut::activated,this,[this]{seal();});
    QTimer::singleShot(30000,&dialog,&QDialog::reject);
    dialog.resize(480,340);
    const bool ok=dialog.exec()==QDialog::Accepted;
    dialog.removeEventFilter(&guard);
    clearSeed();editor=nullptr;
    if(!ok || !current() || accepted.bytes.isEmpty()) return;
    request(fresh?MYPASS_INSERT_TOTP:MYPASS_REPLACE_TOTP,std::move(accepted.bytes));
  }
  void receive(int op, Answer &a) {
    if (op == MYPASS_EXCHANGE && a.status == MYPASS_UNAVAILABLE) {
      syncWarning = "Sync pending. Check Centeral and unlock again.";
      busy = false;
      return reload();
    }
    if (op == MYPASS_EXCHANGE) syncWarning.clear();
    // Expiry detected by a rejected code disclosure after releasing its
    // lease does not revoke the authenticated actor. Request a fresh code.
    if (op==MYPASS_TOTP_CODE && a.status==MYPASS_TOO_LATE) {
      wipe(a.payload.bytes);busy=false;hideReveal();controls();
      status.setText("Code expired. Show or copy a new code.");return;
    }
    // Never transiently re-enable the previous session on an error.
    if (a.status != MYPASS_OK && a.status != MYPASS_COMMITTED) {
      if (op == MYPASS_CREATE && directory &&
          directory->inspect() != Presence::Absent) {
        requiresUnlock = true;
        if (createOnly && (a.durable == Id{} || a.definitelyNotCommitted))
          unsafe = true;
      }
      remember(op, a);
      wipe(a.payload.bytes);
      retire(true, a.status == MYPASS_MISSING);
      return;
    }
    const bool expiringSuccess = op == MYPASS_CREATE || op == MYPASS_UNLOCK ||
                                 op == MYPASS_LIVE || op == MYPASS_TRASH ||
                                 op == MYPASS_PREVIEW_LIVE || op == MYPASS_PREVIEW_TRASH ||
                                 op == MYPASS_READ_LOCAL || op == MYPASS_RECONCILE || op == MYPASS_TOTP_CODE ||
                                 op == MYPASS_PREVIEW_TOTP_LIVE || op == MYPASS_PREVIEW_TOTP_TRASH;
    if (expiringSuccess && mypass_local_v2_now_ms() >= a.deadline) {
      wipe(a.payload.bytes);
      if (op == MYPASS_CREATE)
        requiresUnlock = true;
      retire(true);
      return;
    }
    busy = false;
    const auto &b = a.payload.bytes;
    switch (op) {
    case MYPASS_CREATE:
    case MYPASS_UNLOCK:
      requiresUnlock = true;
      idle.start();
      {
        QSignalBlocker block(&tabs);
        tabs.setCurrentIndex(0);
      }
      if (recovering()) {
        recoveryOnly = true;
        status.setText("Check the pending receipt before accessing entries.");
        controls();
        return;
      }
      active = created = true;
      if (authenticatedVault && a.verifiedOrigin != Id{}) authenticatedVault(a.verifiedOrigin);
      if (!linked.isEmpty() && op == MYPASS_UNLOCK) return exchange();
      reload();
      return;
    case MYPASS_PREVIEW_LIVE:
    case MYPASS_PREVIEW_TRASH:
    case MYPASS_PREVIEW_TOTP_LIVE:
    case MYPASS_PREVIEW_TOTP_TRASH:
      if (!parsePreview(b, op == MYPASS_PREVIEW_TRASH || op == MYPASS_PREVIEW_TOTP_TRASH, quint32(rows.size()), previewTotal, rows,
                        op == MYPASS_PREVIEW_TOTP_LIVE || op == MYPASS_PREVIEW_TOTP_TRASH)) {
        retire(true);
        return;
      }
      if (rows.size() < previewTotal) {
        request(op, previewOffset(quint32(rows.size())));
        return;
      }
      showRows();
      return;
    case MYPASS_TOTP_CODE: {
      const Ref expected{a.readItem,a.readRevision};
      TotpCode code;
      const bool decoded=code.decode(b);
      wipe(a.payload.bytes);
      controls();
      if(!decoded){retire(true);return;}
      if(codeIntentEpoch!=revealEpoch||!selectedRef(expected)||!isActiveWindow()||rows.at(index()).kind!=5){
        hideReveal();return;
      }
      const int left=code.remaining(QDateTime::currentMSecsSinceEpoch());
      if(!left){status.setText("Code expired. Show or copy a new code.");return;}
      if(intent==ReadIntent::Copy){
        ClipboardLease::instance().publish(code.digits,left);
        status.setText("One-time code copied. MyPass clears its own clipboard copy at expiry or after 30 seconds.");
      }else if(intent==ReadIntent::View){
        codeStart=code.start;codeEnd=code.end;codeLifetime=left;codeElapsed.start();
        revealed.setText(code.digits);updateCodeTime();
      }
      return;
    }
    case MYPASS_READ_LOCAL: {
      const Ref expected{a.readItem, a.readRevision};
      if (!selectedRef(expected)) {
        wipe(a.payload.bytes);
        controls();
        status.setText("Entry changed. Open it again.");
        return;
      }
      controls();
      LoginData login;
      SupplementalData card(SupplementalKind::Card), identity(SupplementalKind::Identity);
      QString title, body;
      bool isLogin = false, isNote = false, isCard = false, isIdentity = false;
      {
        QJsonParseError parse;
        const auto doc = QJsonDocument::fromJson(b, &parse);
        const auto object = doc.object();
        if (parse.error == QJsonParseError::NoError && object.size() == 1) {
          const auto value = object.value("login").toObject();
          if (value.size() == 4 && value.value("title").isString() &&
              value.value("origin").isString() && value.value("username").isString() &&
              value.value("password").isString()) {
            login.title = value.value("title").toString();
            login.origin = value.value("origin").toString();
            login.username = value.value("username").toString();
            login.password = value.value("password").toString();
            isLogin = login.valid();
          } else if (object.contains("card")) {
            isCard = card.decode(object.value("card").toObject());
          } else if (object.contains("identity")) {
            isIdentity = identity.decode(object.value("identity").toObject());
          } else {
            const auto note = object.value("secure_note").toObject();
            if (note.size() == 2 && note.value("title").isString() &&
                note.value("body").isString()) {
              title = note.value("title").toString();
              body = note.value("body").toString();
              isNote = true;
            }
          }
        }
      }
      wipe(a.payload.bytes);
      if (intent != ReadIntent::Edit) {
        if (isLogin && intent == ReadIntent::Copy) copyPassword(login.password);
        else if (isLogin && intent == ReadIntent::Reveal && isActiveWindow()) {
          const auto tag = QUuid::createUuid().toRfc4122();
          revealLease = tag;
          revealed.setText(login.password);
          QTimer::singleShot(5000, this, [this, tag] { if (revealLease == tag) hideReveal(); });
        } else if (intent == ReadIntent::View) {
          if (isLogin) detailInfo.setText("Login\n\nUsername: " + login.username + "\nWebsite: " + login.origin + "\nPassword: ••••••••");
          else if (isNote) detailInfo.setText("Secure note\n\n" + body);
          else if (isCard) detailInfo.setText("Card\n\nHolder: " + card.holder + "\nNumber: •••• " + card.number.right(4) +
              "\nExpires: " + QString::number(card.month) + "/" + QString::number(card.year) + "\nSecurity code: •••");
          else if (isIdentity) detailInfo.setText("Identity\n\nName: " + identity.name + "\nEmail: " + identity.email + "\nPhone: " + identity.phone + "\nAddress: " + identity.address);
        }
      } else if (isLogin)
        editLogin(false, login, expected);
      else if (isNote)
        editNote(false, title, body, expected);
      else if (isCard)
        editSupplemental(false, card, expected);
      else if (isIdentity)
        editSupplemental(false, identity, expected);
      else
        status.setText("This entry type is not editable here.");
      wipeText(title);
      wipeText(body);
      return;
    }
    case MYPASS_RECONCILE:
      if (!recoveryOnly ||
          !receiptMatches({uncertainOp, uncertain, target}, a)) {
        controls();
        status.setText("No confirmed receipt. Do not retry automatically.");
        return;
      }
      recoveryOnly = false;
      active = created = true;
      uncertain = {};
      target = {};
      uncertainOp = 0;
      if (authenticatedVault && a.verifiedOrigin != Id{}) authenticatedVault(a.verifiedOrigin);
      break;
    default:
      break;
    }
    if (!linked.isEmpty() && (op == MYPASS_INSERT || op == MYPASS_REPLACE ||
        op == MYPASS_DELETE || op == MYPASS_RESTORE || op == MYPASS_RECONCILE))
      return exchange();
    reload();
  }
  // Runtime files are hints only. The account and every frame are checked anew.
  void watchProvider() {
    if (linked.isEmpty()) return;
    const auto runtime = qEnvironmentVariable("XDG_RUNTIME_DIR");
    if (!runtime.startsWith('/')) return;
    const auto dir = runtime + "/centeral";
    const auto file = dir + "/passwords-changed";
    auto target = QFileInfo(file).isFile() ? file : QDir(dir).exists() ? dir : runtime;
    if (changes.files().contains(target) || changes.directories().contains(target)) return;
    const auto old = changes.files() + changes.directories();
    if (!old.isEmpty()) changes.removePaths(old);
    if (changes.addPath(target) && target == file && active) scheduleExchange();
  }
  void scheduleExchange() {
    if (linked.isEmpty() || !active || stop) return;
    pendingSync = true;
    syncWake.start(250);
  }
  void exchange() {
    if (!active || stop || failed || linked.isEmpty() || recovering()) return;
    if (busy || editor) return scheduleExchange();
    pendingSync = false;
    syncWake.stop();
    hideReveal();
    request(MYPASS_EXCHANGE);
  }
  QString helperDir = QCoreApplication::applicationDirPath();

  // Run on the vault worker. Retirement waits for the helper to exit.
  bool runSync(QString &account, Buffer &secret) {
    const bool identify = account.isEmpty();
    Id origin{};
    PendingWrite pending;
    if (stop || !directory->prepare(false, origin, pending) ||
        expectedOrigin == Id{} || origin != expectedOrigin || pending.id != Id{})
      return false;
    QProcess child;
    child.setStandardErrorFile(QProcess::nullDevice());
    if (identify)
      child.start(helperDir + "/centeral-passwords", {"--identity"}, QIODevice::ReadOnly);
    else
      child.start(helperDir + "/mypass-sync", {}, QIODevice::WriteOnly);
    if (!child.waitForStarted(3000) || stop) return false;
    if (!identify) {
      Buffer wire;
      auto pass = QString::fromUtf8(secret.bytes);
      wipe(secret.bytes);
      auto receipt = QByteArray(reinterpret_cast<const char *>(origin.data()), 16).toHex();
      wire.bytes = QJsonDocument(QJsonObject{
          {"path", QString::fromUtf8(path)}, {"password", pass}, {"account", account},
          {"origin", QString::fromLatin1(receipt)}}).toJson(QJsonDocument::Compact);
      wipeText(pass);
      if (stop || child.write(wire.bytes) != wire.bytes.size() || child.write("\n", 1) != 1)
        return false;
      child.closeWriteChannel();
    }
    QDeadlineTimer deadline(identify ? 5000 : 120000);
    while (child.state() != QProcess::NotRunning) {
      if (stop || deadline.hasExpired() || (identify && child.bytesAvailable() > 65)) {
        child.kill();
        child.waitForFinished();
        return false;
      }
      child.waitForFinished(50);
    }
    if (child.exitStatus() != QProcess::NormalExit || child.exitCode() != 0) return false;
    if (!identify) return directory->check(false);
    auto output = child.readAllStandardOutput();
    if (output.size() != 65 || !output.endsWith('\n')) return false;
    output.chop(1);
    if (QByteArray::fromHex(output).toHex() != output) return false;
    account = QString::fromLatin1(output);
    return true;
  }
  void finishSync(const QString &message) {
    password.setText({});
    busy = false;
    status.setText(message);
    controls();
    password.setFocus();
  }
  void syncPasswords(QString account = {}, bool automatic = false) {
    if (!linked.isEmpty()) {
      if (directory->setAccount(expectedOrigin, {})) {
        linked.clear();
        return finishSync("Automatic sync off.");
      }
      return finishSync("Could not turn off automatic sync.");
    }
    auto secret = std::make_shared<Buffer>();
    const bool identify = account.isEmpty();
    if (identify) {
      if (!sync.isVisible() || !sync.isEnabled()) return;
      for (const auto &name : {"centeral-passwords", "mypass-sync"}) {
        QFileInfo helper(helperDir + "/" + name);
        if (!helper.isFile() || !helper.isExecutable())
          return finishSync(QString("Sync unavailable. Install %1 beside MyPass.").arg(name));
      }
      Buffer check;
      check.bytes = password.text().toUtf8();
      if (check.bytes.isEmpty() || check.bytes.size() > 1024)
        return finishSync("Enter a password of 1 to 1024 UTF-8 bytes.");
      busy = true;
      controls();
    } else {
      secret->bytes = password.text().toUtf8();
      password.setText({});
    }
    status.setText(identify ? "Checking Centeral account…" : "Syncing passwords…");
    QMetaObject::invokeMethod(worker, [this, epoch = generation, identify, account, secret, automatic]() mutable {
      const bool ok = runSync(account, *secret);
      wipe(secret->bytes);
      QMetaObject::invokeMethod(this, [this, epoch, identify, account, ok, automatic] {
        if (epoch != generation) return;
        if (!identify && ok && automatic) {
          if (!directory->setAccount(expectedOrigin, account.toLatin1()))
            return finishSync("Synced once. Could not enable automatic sync.");
          linked = account.toLatin1();
          watchProvider();
          return finishSync("Automatic sync on.");
        }
        if (!identify)
          return finishSync(ok ? "Sync finished on this device." : "Sync did not finish. Check your master password and Centeral connection. Local changes may have been saved.");
        if (!ok) return finishSync("Could not verify the vault or account. Check Centeral and unlock the vault locally before retrying.");
        status.setText("Confirm the Centeral account before syncing.");
        auto box = new QMessageBox(QMessageBox::Warning, "Sync passwords via Centeral",
            "Sync login history from " + vaultName.text() + ", including Trash, with this Centeral account?\n" +
            account + "\n\nOne vault per account on this device. "
            "Use the same master password on all devices.", QMessageBox::Cancel, this);
        box->setAttribute(Qt::WA_DeleteOnClose);
        auto accept = box->addButton("Sync passwords", QMessageBox::AcceptRole);
        auto enable = box->addButton("Enable automatic sync", QMessageBox::ActionRole);
        box->setInformativeText("Automatic sync runs on unlock, after edits and when Centeral reports changes.");
        box->setDefaultButton(QMessageBox::Cancel);
        editor = box;
        connect(box, &QDialog::finished, this, [this, epoch, account, box, accept, enable] {
          editor = nullptr;
          if (generation != epoch) return;
          if (box->clickedButton() == accept) syncPasswords(account);
          else if (box->clickedButton() == enable) syncPasswords(account, true);
          else finishSync("Sync canceled. Vault locked.");
        });
        box->open();
      });
    });
  }
  void request(int op, QByteArray data = {}) {
    const bool permitted =
        recoveryOnly
            ? op == MYPASS_RECONCILE && recovering() && data.size() == 16 &&
                  readId(data.constData()) == uncertain
        : !active ? op == ((created || requiresUnlock) ? MYPASS_UNLOCK
                                                       : MYPASS_CREATE)
                  : !recovering() && op != MYPASS_UNLOCK &&
                        op != MYPASS_CREATE && op != MYPASS_RECONCILE;
    if (!permitted || busy || failed || unsafe || stop) {
      wipe(data);
      return;
    }
    busy = true;
    controls();
    status.setText("Working…");
    auto input = std::make_shared<Buffer>();
    input->bytes = std::move(data);
    auto epoch = generation;
    const PendingWrite prior{uncertainOp, uncertain, target};
    QMetaObject::invokeMethod(
        worker,
        [this, input, op, epoch, prior] {
          auto result = std::make_shared<Answer>();
          PendingWrite pending = prior;
          *result = perform(op, input->bytes, pending);
          wipe(input->bytes);
          QMetaObject::invokeMethod(
              this,
              [this, result, op, epoch, pending] {
                if (generation != epoch) {
                  // Only the single job being retired can contribute a receipt.
                  if (stop && generation == epoch + 1) {
                    if (op == MYPASS_CREATE &&
                        result->status == MYPASS_COMMITTED)
                      requiresUnlock = true;
                    remember(op, *result);
                  }
                  wipe(result->payload.bytes);
                  return;
                }
                if (pending.id != Id{} && !recovering()) {
                  uncertain = pending.id;
                  target = pending.target;
                  uncertainOp = pending.op;
                  if (pending.op == MYPASS_CREATE)
                    requiresUnlock = true;
                }
                receive(op, *result);
              },
              Qt::QueuedConnection);
        },
        Qt::QueuedConnection);
  }

  // Worker thread. The creation receipt is the identity anchor for clients
  // opened after process restart or a revoked lock. A path alone proves
  // nothing.
  Answer perform(int op, const QByteArray &data, PendingWrite &pending) {
    Answer fail;
    fail.status = MYPASS_UNAVAILABLE;
    if (stop)
      return fail;

    if (directory) {
      if (op == MYPASS_CREATE || op == MYPASS_UNLOCK) {
        if (op == MYPASS_UNLOCK && createOnly && expectedOrigin == Id{}) return fail;
        Id origin{};
        PendingWrite disk{};
        if (!directory->prepare(op == MYPASS_CREATE, origin, disk)) {
          fail.status = MYPASS_MISSING;
          return fail;
        }
        if (op == MYPASS_UNLOCK) {
          if (expectedOrigin != Id{} && expectedOrigin != origin)
            return fail;
          if (pending.id != Id{} &&
              (pending.op == MYPASS_CREATE
                   ? (pending.id != origin || disk.id != Id{})
                   : (disk.id != pending.id || disk.op != pending.op ||
                      disk.target != pending.target)))
            return fail;
          expectedOrigin = origin;
          if (pending.id == Id{})
            pending = disk;
        }
      } else if (!directory->check(false))
        return fail;
    }
    if (!opened) {
      if (op != MYPASS_CREATE && op != MYPASS_UNLOCK)
        return fail;
      fail.status = core.open(path);
      opened = fail.status == MYPASS_OK;
      if (!opened)
        return fail;
    }
    PendingWrite reserved{};
    if (directory)
      core.beforeWrite = [this, &reserved](int change, Id id, Id item) {
        PendingWrite w{change, id, item};
        if (!directory->reserve(w))
          return false;
        reserved = w;
        return true;
      };
    Answer result;
    if (op == MYPASS_UNLOCK && !linked.isEmpty()) {
      Buffer input;
      input.bytes.reserve(80 + data.size());
      input.bytes.append(linked).append(reinterpret_cast<const char *>(expectedOrigin.data()),16).append(data);
      result = core.call(MYPASS_UNLOCK_LINKED, input.bytes, &stop);
    } else if (op == MYPASS_EXCHANGE) {
      QString account;
      Buffer empty;
      if (directory->linkedAccount(expectedOrigin) == linked && runSync(account, empty) &&
          account.toLatin1() == linked && !stop)
        result = core.call(op, linked, &stop);
      else result.status = MYPASS_UNAVAILABLE;
    } else result = core.call(op, data, &stop);
    core.beforeWrite = {};
    if (op == MYPASS_CREATE && result.durable != Id{})
      expectedOrigin = result.durable;
    if (reserved.id != Id{} && op == MYPASS_CREATE &&
        result.status == MYPASS_COMMITTED && !directory->check(false)) {
      result.status = MYPASS_UNCERTAIN;
    }
    if (reserved.id != Id{}) {
      if (op == MYPASS_CREATE)
        expectedOrigin = reserved.id;
      if (result.definitelyNotCommitted &&
          directory->rejected(reserved, result)) {
        if (op == MYPASS_CREATE)
          expectedOrigin = {};
        return result;
      }
      if (result.status != MYPASS_COMMITTED ||
          (op != MYPASS_CREATE && !directory->confirmed(reserved))) {
        pending = reserved;
        result.definitelyNotCommitted = false;
        result.status = MYPASS_UNCERTAIN;
        result.durable = reserved.id;
        result.target = reserved.target;
        return result;
      }
    }
    if (result.status < 0)
      return result;
    if (directory && !directory->check(false))
      return fail;
    if (op == MYPASS_UNLOCK && pending.op != MYPASS_CREATE) {
      if (expectedOrigin == Id{})
        return fail;
      auto proof = core.call(
          MYPASS_RECONCILE,
          QByteArray(reinterpret_cast<const char *>(expectedOrigin.data()), 16),
          &stop);
      if (!receiptMatches({MYPASS_CREATE, expectedOrigin, {}}, proof)) {
        fail.status =
            proof.status == MYPASS_MISSING ? MYPASS_MISSING : MYPASS_CONFLICT;
        return fail;
      }
    }
    if (directory && op == MYPASS_RECONCILE && pending.op != MYPASS_CREATE &&
        receiptMatches(pending, result) && !directory->confirmed(pending))
      return fail;
    if (directory && (op == MYPASS_CREATE || op == MYPASS_UNLOCK || op == MYPASS_RECONCILE))
      result.verifiedOrigin = expectedOrigin;
    return result;
  }

protected:
  bool event(QEvent *e) override {
    if(e->type()==QEvent::WindowDeactivate || e->type()==QEvent::Hide)
      hideReveal();
    return QWidget::event(e);
  }
public:
  std::function<void(bool)> switchState;
  std::function<void(Id)> authenticatedVault;
#ifdef MYPASS_TEST_HARNESS
  explicit Window(QByteArray fixturePath) : path(std::move(fixturePath)) {
    setup();
  }
#endif
  explicit Window(std::unique_ptr<VaultDir> dir, std::optional<bool> allowCreate = std::nullopt, Id origin = {})
      : directory(std::move(dir)), path(directory->path()), createOnly(allowCreate.value_or(false)), expectedOrigin(origin) {
    const auto state = directory->inspect();
    unsafe = state == Presence::Unsafe || (allowCreate.has_value() &&
             (*allowCreate ? state != Presence::Absent : state != Presence::Existing || origin == Id{}));
    requiresUnlock = state == Presence::Existing;
    if (requiresUnlock && !unsafe) linked = directory->linkedAccount(origin);
    setup();
  }
  void addVaultActions(QWidget *actions) { gateForm->addWidget(actions); }
  void setVaultName(const QString &name) { vaultName.setText(name); controls(); }
  bool isCreating() const { return !requiresUnlock && !created && !unsafe && !recovering(); }
  bool canSwitch() const {
    return !active && !busy && !failed && !recoveryOnly;
  }
  void deactivate() {
    password.setText({});
    confirmation.setText({});
    seal();
  }

private:
  void setup() {
    setWindowTitle("MyPass");
    syncWake.setSingleShot(true);
    connect(&syncWake, &QTimer::timeout, this, [this] { if (pendingSync) exchange(); });
    connect(&changes, &QFileSystemWatcher::directoryChanged, this, [this] { watchProvider(); });
    connect(&changes, &QFileSystemWatcher::fileChanged, this, [this] {
      watchProvider();
      scheduleExchange();
    });
    watchProvider();
    idle.setSingleShot(true);
    idle.setInterval(5 * 60 * 1000);
    connect(&idle, &QTimer::timeout, this, [this] { seal(); });
    resize(760, 480);
    worker->moveToThread(&thread);
    connect(&thread, &QThread::finished, worker, &QObject::deleteLater);
    thread.start();
    auto root = new QVBoxLayout(this);
    root->setContentsMargins(0,0,0,0);

    auto bar = new QHBoxLayout;
    vaultName.setText("MyPass");
    auto nameFont = font(); nameFont.setBold(true);
    nameFont.setPointSizeF(nameFont.pointSizeF()*1.4);
    vaultName.setFont(nameFont);
    bar->addWidget(&vaultName,1);
    lock.setText("&Lock vault");
    lock.setToolTip("Lock vault (Ctrl+L)");
    bar->addWidget(&lock);
    root->addLayout(bar);
    tabs.addTab("&All items");
    tabs.addTab("&Trash");
    tabs.setShape(QTabBar::RoundedNorth);
    kinds.addItems({"All types", "Logins", "Secure notes", "Cards", "Identities", "Authenticators"});
    kinds.setObjectName("types");
    tree.setHeaderLabels({"Item", "Type", "Username"});
    tree.setRootIsDecorated(false);
    tree.setUniformRowHeights(true);
    tree.setAccessibleName("Vault entries");
    search.setObjectName("searchVault");
    search.setClearButtonEnabled(true);
    search.setPlaceholderText("Search vault");
    search.setAccessibleName("Search vault");
    password.setEchoMode(QLineEdit::Password);
    password.setPlaceholderText("Master password");
    password.setAccessibleName("Master password");
    confirmation.setEchoMode(QLineEdit::Password);
    confirmation.setPlaceholderText("Confirm master password");
    confirmation.setAccessibleName("Confirm master password");
    confirmation.setObjectName("confirmation");
    for (auto field : {&password, &confirmation}) {
      field->setMaxLength(1024);
      field->setDragEnabled(false);
      field->setInputMethodHints(Qt::ImhHiddenText | Qt::ImhNoPredictiveText |
                                 Qt::ImhSensitiveData);
    }
    password.setObjectName("password");
    enter.setObjectName("enter");
    lock.setObjectName("lock");
    add.setObjectName("new");
    addLogin.setObjectName("newLogin");
    addCard.setObjectName("newCard");
    addIdentity.setObjectName("newIdentity");
    addTotp.setObjectName("newAuthenticator");
    move.setObjectName("move");
    edit.setObjectName("edit");
    resolve.setObjectName("resolve");
    smallthingz::useFlatTabs(&tabs);
    smallthingz::useSlimBars(tree, "vault");
    auto gate = new QVBoxLayout(&gatePanel);
    auto form = new smallthingz::Panel(smallthingz::Surface::Content);
    form->setMinimumWidth(360);
    form->setMaximumWidth(460);
    auto formLayout = gateForm = new QVBoxLayout;
    form->box()->addLayout(formLayout);
    formLayout->setContentsMargins(14,14,14,14);
    formLayout->setSpacing(10);
    for (QWidget *control : QList<QWidget *>{&enter,&password,&confirmation,&sync,&lock,&search,&kinds})
      control->setMinimumHeight(fontMetrics().height()+12);
    password.setTextMargins(6,0,6,0);
    confirmation.setTextMargins(6,0,6,0);
    enter.setDefault(true);
    enter.setMinimumHeight(fontMetrics().height()+18);
    enter.setStyleSheet("QPushButton:enabled { background: palette(highlight); color: palette(highlighted-text); border: 0; font-weight: bold; } QPushButton:pressed { border: 2px solid palette(text); }");
    sync.setFlat(true);
    gateHint.setText("Keep your master password safe. It can’t be reset.");
    gateHint.setWordWrap(true);
    gateHint.setAlignment(Qt::AlignCenter);
    gateTitle.setAlignment(Qt::AlignCenter);
    auto titleFont = gateTitle.font(); titleFont.setPointSizeF(titleFont.pointSizeF()*1.35);
    titleFont.setBold(true); gateTitle.setFont(titleFont);
    formLayout->addWidget(&gateTitle);
    formLayout->addWidget(&gateHint);
    formLayout->addSpacing(6);
    formLayout->addWidget(&password);
    formLayout->addWidget(&confirmation);
    formLayout->addWidget(&enter);
    formLayout->addWidget(&sync);
    sync.setObjectName("syncPasswords");
    connect(&sync, &QPushButton::clicked, this, [this] { syncPasswords(); });
    gate->addStretch();
    gate->addWidget(form, 0, Qt::AlignHCenter);
    gate->addStretch();
    root->addWidget(&gatePanel, 1);
    auto layout = new QHBoxLayout(&vaultPanel);
    layout->setContentsMargins(0,0,0,0);
    auto splitter = new QSplitter;
    splitter->setChildrenCollapsible(false);
    auto nav = new smallthingz::Panel(smallthingz::Surface::Side);
    auto navLayout = nav->box();
    navLayout->setContentsMargins(10,10,10,10);
    navLayout->setSpacing(6);
    for (auto *b : {&addLogin,&add,&addCard,&addIdentity,&addTotp,&view,&edit,&reveal,&copy,&move,&showCode,&copyCode,&replaceSeed})
      b->setMinimumHeight(fontMetrics().height()+10);
    kinds.setAccessibleName("Filter by item type");
    navLayout->addWidget(&tabs); navLayout->addWidget(&kinds);
    navLayout->addSpacing(12); navLayout->addWidget(&addLogin);
    navLayout->addWidget(&add); navLayout->addWidget(&addCard);
    navLayout->addWidget(&addIdentity); navLayout->addWidget(&addTotp); navLayout->addStretch();
    auto list = new QWidget; auto listLayout = new QVBoxLayout(list);
    listLayout->addWidget(&search); listLayout->addWidget(&tree, 1);
    auto detail = new smallthingz::Panel(smallthingz::Surface::Content);
    auto detailLayout = detail->box();
    detailLayout->setContentsMargins(10,10,10,10);
    detailLayout->setSpacing(8);
    for (auto *label : {&detailTitle,&detailInfo,&revealed,&codeTime}) {
      label->setTextFormat(Qt::PlainText); label->setWordWrap(true);
      label->setTextInteractionFlags(Qt::NoTextInteraction);
      detailLayout->addWidget(label);
    }
    detailTitle.setFont(titleFont);
    detailInfo.setObjectName("detailInformation");
    revealed.setObjectName("detailRevealedPassword");
    view.setObjectName("details"); reveal.setObjectName("revealPassword");
    copy.setObjectName("copyPassword");
    showCode.setObjectName("showTotpCode");copyCode.setObjectName("copyTotpCode");
    replaceSeed.setObjectName("replaceTotpSeed");codeTime.setObjectName("totpCodeExpiry");
    codeTime.hide();
    codeTimer.setSingleShot(true);
    connect(&codeTimer,&QTimer::timeout,this,[this]{updateCodeTime();});
    detailLayout->addWidget(&view); detailLayout->addWidget(&edit);
    detailLayout->addWidget(&reveal); detailLayout->addWidget(&copy);
    detailLayout->addWidget(&showCode);detailLayout->addWidget(&copyCode);detailLayout->addWidget(&replaceSeed);
    detailLayout->addWidget(&move); detailLayout->addStretch();
    auto scroll = new QScrollArea; scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);
    smallthingz::useSlimBars(*scroll, "detail");
    scroll->setWidget(detail);
    splitter->addWidget(nav); splitter->addWidget(list); splitter->addWidget(scroll);
    splitter->setSizes({175,450,300});
    splitter->setStretchFactor(1, 1); splitter->setStretchFactor(2, 1);
    layout->addWidget(splitter);
    root->addWidget(&vaultPanel, 1);
    root->addWidget(&resolve);
    status.setText(
        unsafe ? "Unsafe or incomplete vault storage. Access disabled."
        : requiresUnlock ? "Vault locked"
                         : "");
    status.setWordWrap(true);
    status.setTextFormat(Qt::PlainText);
    root->addWidget(&status);

    connect(&enter, &QPushButton::clicked, this, [this] {
      const bool unlock = created || requiresUnlock;
      const bool match =
          unlock || !directory || confirmation.text() == password.text();
      auto b = password.text().toUtf8();
      password.setText({});
      confirmation.setText({});
      if (!match || b.isEmpty() || b.size() > 1024) {
        wipe(b);
        status.setText(!match ? "Passwords do not match."
                              : "Enter a password of 1 to 1024 UTF-8 bytes.");
        return;
      }
      request(unlock ? MYPASS_UNLOCK : MYPASS_CREATE, std::move(b));
    });
    connect(&password, &QLineEdit::returnPressed, this, [this] {
      if (confirmation.isVisible() && confirmation.text().isEmpty()) {
        confirmation.setFocus(Qt::OtherFocusReason);
      } else {
        enter.click();
      }
    });
    connect(&confirmation, &QLineEdit::returnPressed, &enter, &QPushButton::click);
    connect(qApp, &QGuiApplication::applicationStateChanged, this, [this](Qt::ApplicationState state) { if (state != Qt::ApplicationActive) hideReveal(); });
    connect(&lock, &QPushButton::clicked, this, [this] { seal(); });
    connect(&tabs, &QTabBar::currentChanged, this, [this] {
      if (active && !busy && !recovering())
        reload();
    });
    connect(&tree, &QTreeWidget::currentItemChanged, this,
            [this] { showDetail(); controls(); });
    connect(&kinds, &QComboBox::currentIndexChanged, this, [this] { filter(); });
    connect(&search, &QLineEdit::textChanged, this, [this] { filter(); });
    connect(&add, &QPushButton::clicked, this, [this] { editNote(true); });
    connect(&addLogin, &QPushButton::clicked, this, [this] {
      LoginData login;
      editLogin(true, login);
    });
    connect(&addCard, &QPushButton::clicked, this, [this] {
      SupplementalData card(SupplementalKind::Card);
      editSupplemental(true, card);
    });
    connect(&addIdentity, &QPushButton::clicked, this, [this] {
      SupplementalData identity(SupplementalKind::Identity);
      editSupplemental(true, identity);
    });
    connect(&addTotp,&QPushButton::clicked,this,[this]{editAuthenticator(true);});
    connect(&showCode,&QPushButton::clicked,this,[this]{requestCode(false);});
    connect(&copyCode,&QPushButton::clicked,this,[this]{requestCode(true);});
    connect(&replaceSeed,&QPushButton::clicked,this,[this]{
      const int i=index();if(i>=0&&i<rows.size()&&rows.at(i).kind==5)
        editAuthenticator(false,rows.at(i).ref);
    });
    connect(&edit, &QPushButton::clicked, this, [this] { readSelected(ReadIntent::Edit); });
    connect(&view, &QPushButton::clicked, this, [this] { readSelected(ReadIntent::View); });
    connect(&reveal, &QPushButton::clicked, this, [this] { readSelected(ReadIntent::Reveal); });
    connect(&copy, &QPushButton::clicked, this, [this] { readSelected(ReadIntent::Copy); });
    connect(&tree, &QTreeWidget::itemDoubleClicked, this, [this](QTreeWidgetItem *, int) { readSelected(ReadIntent::View); });
    connect(&move, &QPushButton::clicked, this, [this] {
      if (index() >= 0)
        request(tabs.currentIndex() ? MYPASS_RESTORE : MYPASS_DELETE,
                reference(rows.at(index()).ref));
    });
    connect(&resolve, &QPushButton::clicked, this, [this] {
      if (!recoveryOnly || !recovering())
        return;
      request(MYPASS_RECONCILE,
              QByteArray(reinterpret_cast<const char *>(uncertain.data()), 16));
    });
    auto shortcut = new QShortcut(QKeySequence("Ctrl+L"), this);
    shortcut->setContext(Qt::WindowShortcut);
    connect(shortcut, &QShortcut::activated, this, [this] { seal(); });
    auto find = new QShortcut(QKeySequence::Find, this);
    connect(find, &QShortcut::activated, this, [this] {
      if (active)
        search.setFocus();
    });
    controls();
    password.setFocus();
  }

public:
#ifdef MYPASS_TEST_HARNESS
  void fixtureHelperDir(const QString &dir) { helperDir = dir; }
  Ref fixtureSelected() const {
    const auto i = index();
    return i >= 0 && i < rows.size() ? rows.at(i).ref : Ref{};
  }
  void fixtureReplace(const Ref &expected, QByteArray data) {
    if (!selectedRef(expected)) {
      wipe(data);
      return;
    }
    data.prepend(reference(expected));
    request(MYPASS_REPLACE, std::move(data));
  }
#endif
  bool settled() const { return !busy; }
  QString message() const { return status.text(); }
  ~Window() override {
    stop = true;
    ++generation;
    QMetaObject::invokeMethod(
        worker,
        [this] {
          if (opened) {
            core.lock();
            core.close();
          }
        },
        Qt::BlockingQueuedConnection);
    thread.quit();
    thread.wait();
  }
};
} // namespace mp
