#pragma once
#include "vault_dir.hpp"
#include "browser_request.hpp"
#include "session_key.hpp"
#include "session_policy.hpp"
#include <QtWidgets>
#include <QDate>
#include <QJsonArray>
#include <QFileSystemWatcher>
#include <memory>
#include <functional>
#include <optional>
#ifdef MYPASS_TEST_HARNESS
#include <cstdio>
#endif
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
#include <time.h>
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
inline void addEye(QLineEdit &line) {
  const auto icon = [&line](bool shown) {
    return smallthingz::systemIcon(line,shown?"view-conceal":"view-reveal",QStyle::SP_DialogHelpButton);
  };
  auto eye=line.addAction(icon(false),QLineEdit::TrailingPosition);
  eye->setText("Show password");
  eye->setCheckable(true);
  auto timeout=new QTimer(&line);
  timeout->setSingleShot(true);
  QObject::connect(timeout,&QTimer::timeout,eye,[eye]{eye->setChecked(false);});
  QObject::connect(eye,&QAction::toggled,&line,[&line,eye,icon,timeout](bool show) {
    line.setEchoMode(show?QLineEdit::Normal:QLineEdit::Password);
    eye->setIcon(icon(show));
    eye->setText(show?"Hide password":"Show password");
    if(show)timeout->start(10000);else timeout->stop();
  });
  QObject::connect(&line,&QLineEdit::textChanged,eye,[eye](const QString &value){
    if (value.isEmpty())eye->setChecked(false);
  });
  QObject::connect(qApp,&QApplication::focusChanged,eye,[eye,&line](QWidget *old,QWidget *){
    if(old==&line)eye->setChecked(false);
  });
}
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
struct TotpWindow {
  quint64 start=0,end=0;
  qint64 wallAtCopy=-1, bootAtCopy=-1;
  bool valid() const {
    return validTotpWindow(start,end);
  }
  // Absolute time, original lifetime and suspend-aware elapsed time must
  // all still agree. Neither a queued callback nor a rollback renews it.
  int remaining(qint64 wall,qint64 boot) const {
    if (!valid() || wallAtCopy<0 || bootAtCopy<0 ||
        wall<wallAtCopy || boot<bootAtCopy) return 0;
    const auto first=qint64(start*1000), last=qint64(end*1000);
    if (wallAtCopy<first || wallAtCopy>=last || wall>=last) return 0;
    const auto lifetime=last-wallAtCopy, elapsed=boot-bootAtCopy;
    if (elapsed>=lifetime) return 0;
    return int(qMin(last-wall,lifetime-elapsed));
  }
  int remaining() const { return remaining(QDateTime::currentMSecsSinceEpoch(),bootMs()); }
};
struct TotpCode {
  TotpWindow window;
  QString digits;
  ~TotpCode() { wipeText(digits); }
  bool decode(const QByteArray &b) {
    if (!validTotpPayload(b)) return false;
    window.start=qFromLittleEndian<quint64>(b.constData());
    window.end=qFromLittleEndian<quint64>(b.constData()+8);
    digits=QString::fromLatin1(b.constData()+17,quint8(b[16]));
    return true;
  }
};
enum class SupplementalKind { Card, Identity };
enum class SupplementalSecretMode { Keep, Replace, Clear };
struct SupplementalData {
  SupplementalKind kind;
  QString title, holder, number, cvv, name, email, phone, address, lastFour;
  bool hasCvv=false;
  int month = 1, year = QDate::currentDate().year();
  explicit SupplementalData(SupplementalKind k) : kind(k) {}
  SupplementalData(const SupplementalData &) = delete;
  SupplementalData &operator=(const SupplementalData &) = delete;
  ~SupplementalData() {
    for (auto *field : {&title, &holder, &number, &cvv, &name, &email, &phone, &address, &lastFour})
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
  bool typedValid(bool fresh,SupplementalSecretMode n,SupplementalSecretMode c) const {
    if (!card()) return valid();
    if (title.trimmed().isEmpty() || !fits(title,512) || !fits(holder,512) ||
        month<1 || month>12 || year<1000 || year>9999) return false;
    const bool numberOk=n==SupplementalSecretMode::Keep ? !fresh&&number.isEmpty() :
        n==SupplementalSecretMode::Replace && number.size()>=8&&number.size()<=19&&digits(number);
    const bool cvvOk=c==SupplementalSecretMode::Keep ? !fresh&&cvv.isEmpty() :
        c==SupplementalSecretMode::Clear ? cvv.isEmpty() :
        (cvv.size()==3||cvv.size()==4)&&digits(cvv);
    return numberOk&&cvvOk;
  }
  bool unchangedTyped(const SupplementalData &old,SupplementalSecretMode n,SupplementalSecretMode c) const {
    return card() ? kind==old.kind && title==old.title && holder==old.holder &&
        month==old.month && year==old.year && n==SupplementalSecretMode::Keep && c==SupplementalSecretMode::Keep
        : same(old);
  }
  bool decodePreview(const QJsonObject &value) {
    if (!value.value("kind").isString() || value.value("kind").toString()!=(card()?"card":"identity")) return false;
    if(!card()) {
      auto fields=value;fields.remove("kind");return decode(fields);
    }
    if(value.size()!=7||!value.value("title").isString()||!value.value("holder").isString()||
       !value.value("expiry_month").isDouble()||!value.value("expiry_year").isDouble()||
       !value.value("last_four").isString()||!value.value("has_cvv").isBool()) return false;
    title=value.value("title").toString();holder=value.value("holder").toString();
    month=value.value("expiry_month").toInt(-1);year=value.value("expiry_year").toInt(-1);
    lastFour=value.value("last_four").toString();hasCvv=value.value("has_cvv").toBool();
    return value.value("expiry_month").toDouble()==month && value.value("expiry_year").toDouble()==year &&
           lastFour.size()==4&&digits(lastFour)&&typedValid(false,SupplementalSecretMode::Keep,SupplementalSecretMode::Keep);
  }
  QByteArray typedEncoded(SupplementalSecretMode n,SupplementalSecretMode c) const {
    if(!card()) return encoded(); // exact existing externally tagged identity shape
    auto mode=[](SupplementalSecretMode m,const QString &v)->QJsonValue {
      if(m==SupplementalSecretMode::Keep)return QJsonValue(QStringLiteral("keep"));
      if(m==SupplementalSecretMode::Clear)return QJsonValue(QStringLiteral("clear"));
      return QJsonValue(QJsonObject{{"set",QJsonObject{{"value",v}}}});
    };
    return QJsonDocument(QJsonObject{{"card",QJsonObject{{"title",title},{"holder",holder},
      {"number",mode(n,number)},{"expiry_month",month},{"expiry_year",year},{"cvv",mode(c,cvv)}}}})
      .toJson(QJsonDocument::Compact);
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
  std::optional<TotpWindow> otp;
  qint64 otpUntil=-1;
#ifdef MYPASS_TEST_HARNESS
  bool fixtureOffscreenOwner=false;
  QPointer<QMimeData> fixturePublished;
#endif
  ClipboardLease() : QObject(qApp) {
    timer.setSingleShot(true);
    connect(&timer,&QTimer::timeout,this,[this]{ tick(); });
    connect(qApp,&QCoreApplication::aboutToQuit,this,[this]{ expire(); });
  }
  void tick() {
    if (otp) {
      const auto now=bootMs();
      const auto left=qMin(qint64(otp->remaining(QDateTime::currentMSecsSinceEpoch(),now)),
                           now<0 ? qint64(0) : otpUntil-now);
      // Only our short-lived authenticator tag needs wall-clock checks.
      if (left>0) { timer.start(int(qMin(qint64(250),left))); return; }
    }
    expire();
  }
  void expire() {
    timer.stop(); otp.reset(); otpUntil=-1;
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
  bool publishOwned(const QString &password, int duration,
                    std::optional<TotpWindow> window, qint64 copyBoot) {
    if (duration <= 0) return false;
    QElapsedTimer publishing; publishing.start();
    const auto nextMarker=QUuid::createUuid().toRfc4122();
    auto mime=std::make_unique<QMimeData>();
    mime->setText(password);
    mime->setData("application/x-mypass-copy-lease",nextMarker);
    const auto cap=qMin(30000,duration);
    if (window) {
      const auto now=bootMs();
      // Recheck after preparing the MIME object, before replacing any
      // clipboard ownership or retiring the previous tag.
      if (!window->remaining(QDateTime::currentMSecsSinceEpoch(),now) ||
          now<copyBoot || now-copyBoot>=cap) return false;
    }
    otp=window;
    otpUntil=otp ? copyBoot+cap : -1;
    marker=nextMarker;
#ifdef MYPASS_TEST_HARNESS
    if(fixtureOffscreenOwner&&QApplication::platformName()=="offscreen")fixturePublished=mime.get();
#endif
    QApplication::clipboard()->setMimeData(mime.release(),QClipboard::Clipboard);
    if (otp) { tick(); return true; }
    const auto left=qint64(cap)-publishing.elapsed();
    if(left<=0)expire();else timer.start(int(left));
    return true;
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
  bool publishCode(const QString &digits, const TotpWindow &window) {
    const auto now=bootMs();
    const int left=window.remaining(QDateTime::currentMSecsSinceEpoch(),now);
    // An expired queued callback must not touch a newer clipboard owner.
    return left>0 && publishOwned(digits,left,window,now);
  }
  void publish(const QString &password, int duration = 30000) {
    publishOwned(password,duration,std::nullopt,-1);
  }
};
inline QString withRetirementWarning(QString current, const QString &warning) {
  if (warning.isEmpty() || current == warning) return current;
  if (!current.isEmpty()) current += '\n';
  return current + warning;
}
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
  SessionKey cache;
  QAction *resume = nullptr;
  bool keep = false;
  static constexpr int hourMs = 60 * 60 * 1000;
  qint64 lockAt = 0, renewedAt = -60000;
  void refreshIdle(qint64 now) {
    if (keep) { idle.stop(); return; }
    if (now >= 0 && now - renewedAt >= 30000) {
      renewedAt = now;
      if (resume && resume->isChecked()) cache.timeout(hourMs / 1000);
    }
    lockAt = now + hourMs;
    idle.start(now < 0 ? 0 : hourMs);
  }
  bool eventFilter(QObject *target, QEvent *event) override {
    if (!idle.isActive()) return false;
    switch (event->type()) {
    case QEvent::ApplicationActivate:
    case QEvent::WindowActivate:
    case QEvent::KeyPress:
    case QEvent::MouseButtonPress:
    case QEvent::TouchBegin:
    case QEvent::Wheel:
    case QEvent::Paint: {
      auto now = bootMs();
      if (now < 0 || now >= lockAt) {
        seal();
        return event->type() != QEvent::Paint;
      }
      if (event->type() != QEvent::Paint && (target == qApp ||
          (target->isWidgetType() && (target == window() || isAncestorOf(static_cast<QWidget*>(target))))))
        refreshIdle(now);
      break;
    }
    default: break;
    }
    return false;
  }
  QFileSystemWatcher changes;
  QByteArray linked, incoming; // linked is only the active, admitted actor account
  LinkObservation configuredLink{LinkState::Unlinked,{}};
  QString linkWarning;
  struct LinkAttempt {
    bool checked = false;
    LinkObservation observed;
    QByteArray effective;
    std::optional<LinkMutation> mutation;
  };
  bool pendingSync = false;
  bool staleItemRefresh = false;
  QString syncWarning, sessionWarning;
  QString linkStateWarning() const {
    switch (configuredLink.state) {
    case LinkState::Unlinked: return {};
    case LinkState::Linked: return linked==configuredLink.account ? QString() : QStringLiteral("Unlock to resume the existing sync link.");
    case LinkState::Ambiguous: return QStringLiteral("This account is linked to more than one vault. Sync is paused.");
    case LinkState::Unsafe: return QStringLiteral("Sync link could not be verified. Existing vaults are unchanged.");
    case LinkState::Unavailable: return QStringLiteral("Sync link is busy. Unlock to check it again.");
    }
    return {};
  }
  QString linkMutationWarning(LinkMutation result) const {
    switch (result) {
    case LinkMutation::Applied: return linkWarning;
    case LinkMutation::Duplicate: return QStringLiteral("This account is already linked to another vault.");
    case LinkMutation::Unsafe: return QStringLiteral("Sync link could not be verified. Existing vaults are unchanged.");
    case LinkMutation::Unavailable: return QStringLiteral("Could not change the sync link. Try again.");
    case LinkMutation::Uncertain: return QStringLiteral("Sync link change could not be confirmed. Unlock to check it.");
    case LinkMutation::Canceled: return QStringLiteral("Sync link change canceled.");
    }
    return {};
  }
  bool canUnlinkConfigured() const {
    return configuredLink.state!=LinkState::Unavailable && !configuredLink.account.isEmpty() && configuredLink.inode!=0;
  }
  QString currentStatus() const {
    if (!linkWarning.isEmpty()) return withRetirementWarning(linkWarning,sessionWarning);
    return sessionWarning.isEmpty() ? syncWarning : sessionWarning;
  }
  // UI thread, after the current worker receipt only. A temporarily busy
  // root may retain a last-known checked display, never active authority or
  // an unlinkable inode. A blocked link stops all provider scheduling.
  void applyLink(LinkObservation observed,const QByteArray &effective) {
    if (observed.state==LinkState::Unavailable && observed.account.isEmpty()) {
      observed.account=configuredLink.account;
      observed.device=0; observed.inode=0;
    }
    configuredLink=std::move(observed);
    linked=configuredLink.state==LinkState::Linked && configuredLink.account==effective ? effective : QByteArray{};
    linkWarning=linkStateWarning();
    if (linked.isEmpty()) {
      pendingSync=false; syncWake.stop();
      const auto old=changes.files()+changes.directories();
      if (!old.isEmpty()) changes.removePaths(old);
    }
  }
  bool saveResumePolicy(bool resumeOn, bool stayOn) {
    QSettings preferences("ItsMeSamey","MyPass");
    preferences.setValue("resume/" + stayKey(),resumeOn);
    preferences.setValue(stayKey(),stayOn);
    preferences.sync();
    return preferences.status()==QSettings::NoError;
  }
  void setResumeUnavailable(bool retired) {
    keep=false;
    resume->setChecked(false);
    stay->setChecked(false);
    stay->setEnabled(false);
    const bool saved=saveResumePolicy(false,false);
    if (retired) sessionWarning="Local saved session removed. Unlock manually next time.";
    else if (saved) sessionWarning="Saved session could not be revoked. Automatic resume is disabled.";
    else sessionWarning="Saved session retirement could not be confirmed. Restart may resume.";
    if (retired && !saved) sessionWarning += " Settings could not be saved.";
    status.setText(sessionWarning);
  }
  TotpWindow codeWindow;
  quint64 revealEpoch=0, codeIntentEpoch=0;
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
  Id restoreSelection{};
  quint32 previewTotal = 0;
  enum class ReadIntent { Edit, View, Reveal, Copy, Browser };
  QWidget vaultPanel;
  QWidget *browserBar = nullptr;
  QLabel browserSite;
  QPushButton fillLogin{"Fill login"};
  QString requestedSite;
  std::function<void(const LoginData *)> browserReply;
  std::optional<BrowserPasskeyRequest> passkeyRequest;
  std::function<void(const QByteArray *,bool)> passkeyReply;
  QPointer<QDialog> passkeyDialog;
  std::optional<BrowserFillRequest> nativeFillRequest;
  std::function<void(const QByteArray*)> nativeFillReply;
  QPointer<QDialog> nativeFillDialog;
  static bool browserEligible(const Row &row,const QString &site) {
    return row.kind==1 && !row.trashed && !row.conflict && !row.username.isEmpty() &&
           websiteMatches(row.origin,site);
  }
  bool fillable() const {
    const int i = index();
    return browserReply && i>=0 && i<rows.size() && selectedRef(rows[i].ref) &&
           browserEligible(rows[i],requestedSite);
  }
  ReadIntent intent = ReadIntent::Edit;
  quint64 supplementalIntentEpoch=0;
  struct SupplementalRow {
    quint8 kind,field;
    QWidget *panel=nullptr;
    QLabel *value=nullptr;
    QPushButton *show=nullptr,*copy=nullptr;
  };
  QList<SupplementalRow> supplementalRows;
  QWidget *supplementalPanel=nullptr;
  static QString supplementalName(quint8 field) {
    switch(field) {
    case 1:return "holder";case 2:return "number";case 3:return "expiry";case 4:return "cvv";
    case 5:return "name";case 6:return "email";case 7:return "phone";case 8:return "address";
    default:return {};
    }
  }
  smallthingz::Panel gatePanel{smallthingz::Surface::Content};
  smallthingz::Panel *heading=nullptr;
  smallthingz::IconButton *otherTypes=nullptr;
  QScrollArea *detailPane=nullptr;
  QListWidget *navigation=nullptr;
  QWidget *rail=nullptr, *loginFields=nullptr;
  QLabel *emptyMark=nullptr, *emptyTitle=nullptr, *detailMark=nullptr;
  QBoxLayout *passwordSlot{}, *codeSlot{};
  QLabel loginUser, loginSite, masked{"••••••••"};
  smallthingz::IconButton *copyUser=nullptr;
  static int categoryIndex(int kind) {
    if(kind<6)return kind;
    if(kind<=9)return kind-5;
    return kind-4;
  }
  static QString typeSymbol(int kind) {
    static const QStringList icons{"view-grid","dialog-password","document-properties","wallet","user-identity","clock","dialog-password","wallet","user-identity","document-properties"};
    return icons.value(kind,"document-properties");
  }
  QIcon glyph(const QString &name) const {
    return smallthingz::systemIcon(*this,name,QStyle::SP_FileIcon);
  }
  void adapt() {
    if (!rail) return;
    const bool wide = width() >= qMax(780,fontMetrics().horizontalAdvance("Authenticator")*8+100);
    const bool populated = active && !rows.isEmpty();
    rail->setVisible(populated && wide);
    kinds.setVisible(populated && !wide);
    vaultName.setVisible((active && (wide || (!populated && width() >= 550))) || recoveryOnly);
  }
  void resizeEvent(QResizeEvent *e) override { QWidget::resizeEvent(e); adapt(); }
  QSplitter *entries=nullptr;
  QSpacerItem *centerSpace=nullptr, *bottomSpace=nullptr;
  QHBoxLayout *creationRow=nullptr;
  QProgressBar progress;
  smallthingz::IconButton *settings = nullptr;
  QAction *stay = nullptr, *sync = nullptr;
  QString stayKey() const { return "stay/" + QString::fromLatin1(QCryptographicHash::hash(path,QCryptographicHash::Sha256).toHex()); }
  QVBoxLayout *gateForm = nullptr;
  QLabel vaultName, gateTitle, detailTitle, detailInfo, revealed, codeTime;
  QComboBox kinds;
  QPushButton view{"View details"}, reveal{"Reveal password"}, copy{"Copy password"};
  QPushButton showCode{"Show one-time code"}, copyCode{"Copy one-time code"}, replaceSeed{"Replace authenticator…"};
  QByteArray revealLease;
  SecretLineEdit password{QString()}, confirmation{QString()};
  QLineEdit search;
  struct Notice : QLabel {
    Notice() { hide(); }
    void setText(const QString &message) {
      QLabel::setText(message);
      setVisible(!message.isEmpty());
    }
    void clear() { setText({}); }
  } status;

  QPushButton enter{"&Create vault"}, lock{"&Lock"}, add{"&New note…"},
      addLogin{"New &login…"}, addCard{"New &card…"},
      addIdentity{"New &identity…"}, addTotp{"New &authenticator…"}, edit{"&Open entry…"}, move{"Move to &Trash"}, resolve{"Check receipt"};
  QTabBar tabs;
  QTreeWidget tree;
  QPointer<QDialog> editor;
  QPointer<QDialog> portableDialog;
  QPointer<QLabel> portableValue;
  Ref portableRef{};
  quint64 portableEpoch=0;
  quint8 portableKind=0;
  quint16 portableIndex=0;
  bool portableCopy=false;
  QJsonObject portableEditSelector;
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
    case 6: return "Login";
    case 7: return "Secure note";
    case 8: return "Card";
    case 9: return "Identity";
    case 10: return "SSH key";
    case 11: return "Bank account";
    case 12: return "Driver licence";
    case 13: return "Passport";
    default: return "Unsupported item";
    }
  }
  void hideReveal() {
    ++revealEpoch;
    if(portableValue){auto old=portableValue->text();portableValue->setText("••••••••");wipeText(old);}
    revealed.clear();
    revealed.hide(); masked.show();
    for(const auto &entry:supplementalRows) if(entry.value) entry.value->setText("••••••••");
    revealLease.clear();
    codeTimer.stop(); codeWindow={};
    codeTime.clear(); codeTime.hide();
  }
  void updateCodeTime() {
    if (!codeWindow.end || !isActiveWindow() || !active || busy || stop) { hideReveal(); return; }
    const int left=codeWindow.remaining();
    if (left<=0) { hideReveal(); status.setText("Code expired. Show a new code."); return; }
    codeTime.setText(QString("%1 s").arg((left+999)/1000));
    codeTime.show();
    codeTimer.start(qMin(250,left));
  }
  void updateSupplemental(quint8 kind,bool selected,bool ready) {
    const bool visible=selected&&(kind==3||kind==4)&&tabs.currentIndex()==0;
    if(supplementalPanel) supplementalPanel->setVisible(visible);
    for(const auto &entry:supplementalRows) {
      entry.panel->setVisible(visible&&entry.kind==kind);
      entry.show->setEnabled(ready&&visible&&entry.kind==kind);
      entry.copy->setEnabled(ready&&visible&&entry.kind==kind);
    }
  }
  void showDetail() {
    hideReveal();
    loginUser.clear(); loginSite.clear();
    const int i = index();
    if (!active || i < 0 || i >= rows.size()) {
      detailTitle.clear();
      detailInfo.clear();
      updateSupplemental(0,false,false);
      return;
    }
    const auto &r = rows.at(i);
    detailTitle.setText(r.title.isEmpty() ? kindName(r.kind) : r.title);
    detailMark->setPixmap(glyph(typeSymbol(categoryIndex(r.kind))).pixmap(26));
    const bool login = r.kind == 1 && !r.conflict;
    auto slot = login ? passwordSlot : codeSlot;
    if (slot->indexOf(&revealed) < 0) {
      (login ? codeSlot : passwordSlot)->removeWidget(&revealed);
      if (login) slot->addWidget(&revealed);
      else slot->insertWidget(slot->indexOf(&codeTime), &revealed);
      revealed.hide();
    }
    loginFields->setVisible(login);
    const bool supplemental=(r.kind==3||r.kind==4)&&!r.conflict&&tabs.currentIndex()==0;
    detailInfo.setVisible(!login&&!supplemental);
    updateSupplemental(r.kind,!r.conflict,!busy&&!recovering()&&!failed&&!stop);
    if (login) {
      loginUser.setText(r.username);
      loginSite.setText(r.origin);
    }
    QString info = kindName(r.kind);
    if (r.kind == 1)
      info += "\n\nUsername: " + r.username + "\nWebsite: " + r.origin + "\nPassword: ••••••••";
    if (r.kind == 5) info = r.username + "\n" + r.origin;
    if (r.conflict) info += "\nConflicting revisions — editing disabled";
    detailInfo.setText(info);
  }
  void clearRows() {
    restoreSelection = {};
    tree.clear();
    for (auto &r : rows)
      for (auto *v : {&r.title, &r.username, &r.origin}) wipeText(*v);
    rows.clear();
    detailTitle.clear();
    detailInfo.clear();
    loginUser.clear(); loginSite.clear();
    hideReveal();updateSupplemental(0,false,false);
    previewTotal = 0;
  }
  void readSelected(ReadIntent next) {
    const int i = index();
    if (i < 0 || i >= rows.size() || !selectedRef(rows.at(i).ref) ||
        !rows.at(i).kind || ((next == ReadIntent::Copy || next == ReadIntent::Reveal) && rows.at(i).kind != 1)) return;
    hideReveal();
    intent = next;
    const auto kind=rows.at(i).kind;
    if(kind==3||kind==4) {
      if(next==ReadIntent::Edit&&isActiveWindow()) {
        supplementalIntentEpoch=revealEpoch;
        auto body=reference(rows.at(i).ref);body.append(char(kind));
        request(MYPASS_SUPPLEMENTAL_EDIT_PREVIEW,std::move(body));
      } else if(next==ReadIntent::View) showDetail();
      return;
    }
    if(kind>=6){
      if(next==ReadIntent::View||next==ReadIntent::Edit){
        auto body=reference(rows.at(i).ref);body.append(char(0));
        request(MYPASS_PORTABLE_PREVIEW,std::move(body));
      }
      return;
    }
    if (rows.at(i).kind == 5) {
      if (next == ReadIntent::View) { codeIntentEpoch=revealEpoch; request(MYPASS_TOTP_CODE,reference(rows.at(i).ref)); }
      return;
    }
    request(MYPASS_READ_LOCAL, reference(rows.at(i).ref));
  }
  void choosePasskey(const QByteArray &bytes) {
#ifdef MYPASS_TEST_HARNESS
    std::fprintf(stderr,"Portable native passkey chooser: active=%d request=%d reply=%d\n",int(isActiveWindow()),int(bool(passkeyRequest)),int(bool(passkeyReply)));
#endif
    if(!passkeyRequest||!passkeyReply||!isActiveWindow()){finishPasskey(nullptr);return;}
    const auto requestId=passkeyRequest->id;
    const auto requestBytes=passkeyRequest->coreJson();
    QJsonParseError err;const auto doc=QJsonDocument::fromJson(bytes,&err);const auto rows=doc.array();
    if(err.error!=QJsonParseError::NoError||!doc.isArray()||rows.size()>256){finishPasskey(nullptr);return;}
    if(rows.isEmpty()){finishPasskey(nullptr,true);return;}
    QDialog dialog(this);setVaultEditor(&dialog);passkeyDialog=&dialog;
    dialog.setWindowTitle("Use a passkey");dialog.setObjectName("portablePasskeyChooser");
    QVBoxLayout layout(&dialog);
    auto origin=new QLabel(passkeyRequest->origin,&dialog);origin->setTextFormat(Qt::PlainText);layout.addWidget(origin);
    QListWidget choices;smallthingz::compact(choices);layout.addWidget(&choices);
    bool valid=true;
    for(const auto &value:rows){
      const auto row=value.toObject();
      const auto item=passkeyBase64(row["itemId"].toString(),16,16),revision=passkeyBase64(row["revisionId"].toString(),16,16);
      const auto credential=passkeyBase64(row["credentialId"].toString(),1,1023),handle=passkeyBase64(row["userHandle"].toString(),1,64);
      if(row.size()!=8||!item||!revision||!credential||!handle||row["rpId"]!=passkeyRequest->rpId||
         !row["reprompt"].isBool()){valid=false;break;}
      QString label=row["username"].toString();
      if(label.isEmpty())label=row["displayName"].toString();
      if(label.isEmpty())label="Passkey";
      auto option=new QListWidgetItem(label,&choices);
      option->setData(Qt::UserRole,*item+*revision);
      option->setData(Qt::UserRole+1,*credential);
    }
    if(!valid){passkeyDialog.clear();setVaultEditor(nullptr);finishPasskey(nullptr);return;}
    if(choices.count()==1)choices.setCurrentRow(0);
    SecretLineEdit verify{QString()};verify.setEchoMode(QLineEdit::Password);
    verify.setPlaceholderText("MyPass password");verify.setAccessibleName("Verify MyPass password");
    layout.addWidget(&verify);
    QDialogButtonBox buttons(QDialogButtonBox::Ok|QDialogButtonBox::Cancel);
    buttons.button(QDialogButtonBox::Ok)->setText("Use passkey");
    auto browser=buttons.addButton("Use browser",QDialogButtonBox::ActionRole);
    bool browserFallback=false;connect(browser,&QPushButton::clicked,&dialog,[&]{browserFallback=true;dialog.reject();});
    layout.addWidget(&buttons);
    auto enabled=[&]{buttons.button(QDialogButtonBox::Ok)->setEnabled(choices.currentItem()&&!verify.text().isEmpty());};
    connect(&choices,&QListWidget::currentItemChanged,&dialog,[&](QListWidgetItem*,QListWidgetItem*){enabled();});
    connect(&verify,&QLineEdit::textChanged,&dialog,[&](const QString&){enabled();});
    connect(&buttons,&QDialogButtonBox::accepted,&dialog,&QDialog::accept);
    connect(&buttons,&QDialogButtonBox::rejected,&dialog,&QDialog::reject);
    connect(qApp,&QGuiApplication::applicationStateChanged,&dialog,[&](Qt::ApplicationState state){if(state!=Qt::ApplicationActive)dialog.reject();});
    QShortcut lockEditor(QKeySequence("Ctrl+L"),&dialog);connect(&lockEditor,&QShortcut::activated,this,[this]{seal();});
    QTimer::singleShot(55000,&dialog,&QDialog::reject);
    enabled();dialog.resize(380,280);
    const bool accepted=dialog.exec()==QDialog::Accepted;
    Buffer localPassword;auto text=verify.text();verify.clear();if(accepted)localPassword.bytes=text.toUtf8();wipeText(text);
    auto choice=choices.currentItem();
    QByteArray ref,credential;
    if(choice){ref=choice->data(Qt::UserRole).toByteArray();credential=choice->data(Qt::UserRole+1).toByteArray();}
    passkeyDialog.clear();setVaultEditor(nullptr);
#ifdef MYPASS_TEST_HARNESS
    std::fprintf(stderr,"Portable native passkey selection: accepted=%d ref=%d credential=%d active=%d\n",int(accepted),int(ref.size()==32),int(!credential.isEmpty()),int(active));
#endif
    if(browserFallback){finishPasskey(nullptr,true);return;}
    if(!accepted||!choice||!passkeyRequest||!passkeyReply||passkeyRequest->id!=requestId||
       ref.size()!=32||credential.isEmpty()||credential.size()>1023||
       localPassword.bytes.isEmpty()||localPassword.bytes.size()>1024||!active||stop){
      finishPasskey(nullptr);return;
    }
    Buffer body;body.bytes.resize(4);qToLittleEndian<quint32>(quint32(requestBytes.size()),body.bytes.data());
    body.bytes.append(requestBytes);body.bytes.append(ref);
    char len[2];qToLittleEndian<quint16>(quint16(credential.size()),len);body.bytes.append(len,2);
    body.bytes.append(credential);body.bytes.append(localPassword.bytes);
    request(MYPASS_DESKTOP_PASSKEY_ASSERT,std::move(body.bytes));
  }
  void chooseNativeFill(const QByteArray &bytes){
#ifdef MYPASS_TEST_HARNESS
    std::fprintf(stderr,"Portable native fill chooser: active=%d request=%d reply=%d\n",int(isActiveWindow()),int(bool(nativeFillRequest)),int(bool(nativeFillReply)));
#endif
    if(!nativeFillRequest||!nativeFillReply||!isActiveWindow()){finishNativeFill(nullptr);return;}
    const auto requestId=nativeFillRequest->id;const auto requestBytes=nativeFillRequest->coreJson();
    QJsonParseError err;const auto offer=QJsonDocument::fromJson(bytes,&err).object();const auto rows=offer["rows"].toArray();
    if(err.error!=QJsonParseError::NoError||offer.size()!=2||!offer["rows"].isArray()||!offer["unsupported"].isBool()||rows.size()>256||rows.isEmpty()){
      finishNativeFill(nullptr);return;
    }
    QDialog dialog(this);setVaultEditor(&dialog);nativeFillDialog=&dialog;dialog.setWindowTitle("Fill login");dialog.setObjectName("portableFillChooser");
    QVBoxLayout layout(&dialog);auto site=new QLabel(nativeFillRequest->origin,&dialog);site->setTextFormat(Qt::PlainText);layout.addWidget(site);
    QListWidget choices;smallthingz::compact(choices);layout.addWidget(&choices);bool valid=true;
    for(const auto &value:rows){
      const auto row=value.toObject();const auto id=passkeyBase64(row["itemId"].toString(),16,16),revision=passkeyBase64(row["revisionId"].toString(),16,16);
      if(row.size()!=5||!id||!revision||!row["reprompt"].isBool()||!row["title"].isString()||!row["username"].isString()){valid=false;break;}
      auto choice=new QListWidgetItem(row["title"].toString()+" — "+row["username"].toString(),&choices);
      choice->setData(Qt::UserRole,*id+*revision);choice->setData(Qt::UserRole+1,row["reprompt"].toBool());
    }
    if(!valid){nativeFillDialog.clear();setVaultEditor(nullptr);finishNativeFill(nullptr);return;}
    if(choices.count()==1)choices.setCurrentRow(0);
    SecretLineEdit verify{QString()};verify.setEchoMode(QLineEdit::Password);verify.setPlaceholderText("MyPass password");layout.addWidget(&verify);
    QDialogButtonBox buttons(QDialogButtonBox::Ok|QDialogButtonBox::Cancel);buttons.button(QDialogButtonBox::Ok)->setText("Fill");layout.addWidget(&buttons);
    auto reprompt=[&]{return choices.currentItem()&&choices.currentItem()->data(Qt::UserRole+1).toBool();};
    auto enabled=[&]{verify.setVisible(reprompt());buttons.button(QDialogButtonBox::Ok)->setEnabled(choices.currentItem()&&(!reprompt()||!verify.text().isEmpty()));};
    connect(&choices,&QListWidget::currentItemChanged,&dialog,[&](QListWidgetItem*,QListWidgetItem*){verify.clear();enabled();});
    connect(&verify,&QLineEdit::textChanged,&dialog,[&](const QString&){enabled();});
    connect(&buttons,&QDialogButtonBox::accepted,&dialog,&QDialog::accept);connect(&buttons,&QDialogButtonBox::rejected,&dialog,&QDialog::reject);
    connect(qApp,&QGuiApplication::applicationStateChanged,&dialog,[&](Qt::ApplicationState state){if(state!=Qt::ApplicationActive)dialog.reject();});
    QShortcut lockEditor(QKeySequence("Ctrl+L"),&dialog);connect(&lockEditor,&QShortcut::activated,this,[this]{seal();});
    QTimer::singleShot(55000,&dialog,&QDialog::reject);enabled();dialog.resize(380,280);
    const bool accepted=dialog.exec()==QDialog::Accepted;
    Buffer proof;auto entered=verify.text();verify.clear();if(accepted&&reprompt())proof.bytes=entered.toUtf8();wipeText(entered);
    const auto choice=choices.currentItem();const auto ref=choice?choice->data(Qt::UserRole).toByteArray():QByteArray{};
    const bool need=reprompt();nativeFillDialog.clear();setVaultEditor(nullptr);
#ifdef MYPASS_TEST_HARNESS
    std::fprintf(stderr,"Portable native fill selection: accepted=%d ref=%d proof=%d active=%d\n",int(accepted),int(ref.size()==32),int(!proof.bytes.isEmpty()),int(active));
#endif
    if(!accepted||!choice||!nativeFillRequest||!nativeFillReply||nativeFillRequest->id!=requestId||ref.size()!=32||
       (need&&proof.bytes.isEmpty())||proof.bytes.size()>1024||!active||stop){finishNativeFill(nullptr);return;}
    Buffer body;body.bytes.resize(4);qToLittleEndian<quint32>(quint32(requestBytes.size()),body.bytes.data());
    body.bytes.append(requestBytes);body.bytes.append(ref);body.bytes.append(proof.bytes);
    request(MYPASS_DESKTOP_FILL_SELECTED,std::move(body.bytes));
  }
  bool portableReauth(QByteArray &proof) {
    if(!portableDialog)return false;
    QDialog prompt(portableDialog);
    prompt.setWindowTitle("Verify password");
    QVBoxLayout layout(&prompt);
    SecretLineEdit input{QString()};input.setEchoMode(QLineEdit::Password);
    input.setPlaceholderText("MyPass password");input.setAccessibleName("MyPass password");
    layout.addWidget(&input);
    QDialogButtonBox buttons(QDialogButtonBox::Ok|QDialogButtonBox::Cancel);
    layout.addWidget(&buttons);
    connect(&buttons,&QDialogButtonBox::accepted,&prompt,&QDialog::accept);
    connect(&buttons,&QDialogButtonBox::rejected,&prompt,&QDialog::reject);
    connect(qApp,&QGuiApplication::applicationStateChanged,&prompt,[&](Qt::ApplicationState x){if(x!=Qt::ApplicationActive)prompt.reject();});
    input.setFocus();
    const bool accepted=prompt.exec()==QDialog::Accepted;
    auto text=input.text();input.clear();
    if(accepted&&!text.isEmpty())proof=text.toUtf8();
    wipeText(text);return accepted&&!proof.isEmpty()&&proof.size()<=1024;
  }
  void editPortableSelected(const QByteArray &bytes,Ref expected) {
    if(!portableDialog||!portableDialog->isActiveWindow()||!selectedRef(expected)||
       portableRef.id!=expected.id||portableRef.revision!=expected.revision||portableEditSelector.isEmpty())return;
    const auto selector=std::exchange(portableEditSelector,QJsonObject{});
    const auto body=QJsonDocument::fromJson(bytes).object(),v=body.value("view").toObject();
    const auto encoded=body.value("grant").toString().toLatin1();
    auto grant=QByteArray::fromBase64(encoded,QByteArray::Base64UrlEncoding|QByteArray::AbortOnBase64DecodingErrors);
    if(body.size()!=2||v.size()!=9||grant.size()!=16||
       grant.toBase64(QByteArray::Base64UrlEncoding|QByteArray::OmitTrailingEquals)!=encoded||
       !v.value("label").isString()||!v.value("present").isBool()||!v.value("concealed").isBool())return;
    const auto type=selector.value("type").toString();
    const bool website=type=="website",custom=type=="custom",flag=type=="favorite";
    const bool present=v.value("present").toBool(),concealed=v.value("concealed").toBool();
    QDialog editor(portableDialog);editor.setWindowTitle(v.value("label").toString());
    auto layout=new QFormLayout(&editor);
    SecretLineEdit value{QString()};value.setEchoMode(concealed?QLineEdit::Password:QLineEdit::Normal);
    QTextEdit multiline;multiline.setAcceptRichText(false);
    const bool notes=type=="field"&&selector.value("kind").toInt()==1;
    const auto initial=v.value("value").toString();
    if(notes){multiline.setPlainText(initial);layout->addRow("Notes",&multiline);}
    else if(!flag){value.setText(initial);layout->addRow("Value",&value);}
    QCheckBox favorite("Favorite"),remove(custom||website?"Remove this field":"Clear this value"),keep("Keep current protected value");
    if(flag){favorite.setChecked(v.value("flag").toBool());layout->addRow(&favorite);}
    if(present&&type!="title"&&!flag)layout->addRow(&remove);
    if(custom&&present&&concealed){keep.setChecked(true);layout->addRow(&keep);}
    QLineEdit name;QComboBox mode,kind;
    if(custom){name.setText(v.value("name").toString());kind.addItems({"Text","Hidden","Boolean"});
      kind.setCurrentIndex(v.value("field_type").toInt(0));layout->addRow("Name",&name);layout->addRow("Type",&kind);}
    if(website){mode.addItems({"Account default","Domain","Host","Starts with","Exact","Regular expression","Never"});
      mode.setCurrentIndex(v.value("match_mode").isNull()?0:v.value("match_mode").toInt()+1);
      if(v.value("default_match").isNull()&&mode.currentIndex()==0)mode.setCurrentIndex(4);
      layout->addRow("Match",&mode);}
    QDialogButtonBox buttons(QDialogButtonBox::Save|QDialogButtonBox::Cancel);
    layout->addRow(&buttons);
    auto refresh=[&]{const bool clear=remove.isChecked(),retaining=keep.isChecked()&&custom&&present&&concealed;
      value.setEnabled(!clear&&!retaining);multiline.setEnabled(!clear);name.setEnabled(!clear);kind.setEnabled(!clear);mode.setEnabled(!clear);
      buttons.button(QDialogButtonBox::Save)->setEnabled(flag||clear||retaining||!concealed||!value.text().isEmpty());};
    connect(&remove,&QCheckBox::toggled,&editor,[&]{refresh();});connect(&keep,&QCheckBox::toggled,&editor,[&]{refresh();});
    connect(&value,&QLineEdit::textChanged,&editor,[&]{refresh();});
    connect(&buttons,&QDialogButtonBox::accepted,&editor,&QDialog::accept);
    connect(&buttons,&QDialogButtonBox::rejected,&editor,&QDialog::reject);
    connect(qApp,&QGuiApplication::applicationStateChanged,&editor,[&](Qt::ApplicationState state){if(state!=Qt::ApplicationActive)editor.reject();});
    refresh();
    const bool accepted=editor.exec()==QDialog::Accepted;
    auto text=notes?multiline.toPlainText():value.text();multiline.clear();value.clear();
    auto fieldName=name.text();name.clear();
    if(!accepted||!portableDialog||!selectedRef(expected)||QApplication::activeModalWidget()!=portableDialog){wipeText(text);wipeText(fieldName);wipe(grant);return;}
    QJsonObject change=selector;
    if(flag)change["value"]=favorite.isChecked();
    else if(website){
      change["uri"]=remove.isChecked()?QJsonValue(QJsonValue::Null):QJsonValue(text);
      change["match_mode"]=remove.isChecked()||mode.currentIndex()==0?QJsonValue(QJsonValue::Null):QJsonValue(mode.currentIndex()-1);
    }else if(custom){
      const bool clear=remove.isChecked(),retaining=keep.isChecked()&&present&&concealed&&!clear;
      change["remove"]=clear;change["preserve_value"]=retaining;
      change["name"]=clear?QJsonValue(QJsonValue::Null):QJsonValue(fieldName);
      change["field_type"]=clear?QJsonValue(QJsonValue::Null):QJsonValue(kind.currentIndex());
      change["value"]=clear||retaining?QJsonValue(QJsonValue::Null):QJsonValue(text);
    }else change["value"]=remove.isChecked()?QJsonValue(QJsonValue::Null):QJsonValue(text);
    Buffer payload;payload.bytes=reference(expected);payload.bytes.append(grant);
    payload.bytes.append(QJsonDocument(change).toJson(QJsonDocument::Compact));
    change={};wipeText(text);wipeText(fieldName);wipe(grant);
    request(MYPASS_PORTABLE_EDIT_COMMIT,std::move(payload.bytes));portableDialog->accept();
  }
  void openPortable(const QByteArray &bytes,Ref expected) {
    if(!selectedRef(expected)||!isActiveWindow())return;
    QJsonParseError error;const auto doc=QJsonDocument::fromJson(bytes,&error);
    const auto object=doc.object();
    const auto fields=object.value("fields").toArray(),keys=object.value("passkeys").toArray();
    if(error.error!=QJsonParseError::NoError||object.size()!=11||!object.value("title").isString()||
       !object.value("category").isString()||!object.value("reprompt").isBool()||
       !object.value("totp").isBool()||!object.value("totp_present").isBool()||!object.value("fields").isArray()||!object.value("passkeys").isArray()||
       fields.size()>4096||keys.size()>64)return;
    const bool reprompt=object.value("reprompt").toBool();
    QDialog dialog(this);setVaultEditor(&dialog);portableDialog=&dialog;portableRef=expected;
    dialog.setWindowTitle(object.value("title").toString());
    auto layout=new QVBoxLayout(&dialog);
    auto info=new QLabel(object.value("folder").toString(),&dialog);info->setTextFormat(Qt::PlainText);
    if(!info->text().isEmpty())layout->addWidget(info);else info->hide();
    auto list=new QTreeWidget(&dialog);list->setHeaderHidden(true);list->setRootIsDecorated(false);
    list->setUniformRowHeights(true);smallthingz::compact(*list);
    bool valid=true;
    for(const auto &row:fields){
      const auto f=row.toObject();const auto k=f.value("kind").toInt(-1),i=f.value("index").toInt(-1);
      const auto label=f.value("label").toString();
      if(f.size()!=4||k<1||k>7||i<0||i>65535||!f.value("label").isString()||
         !f.value("concealed").isBool()||label.size()>8192){valid=false;break;}
      auto item=new QTreeWidgetItem(list,{label});item->setData(0,Qt::UserRole,k);item->setData(0,Qt::UserRole+1,i);
    }
    if(object.value("totp").toBool()){
      auto item=new QTreeWidgetItem(list,{"One-time code"});item->setData(0,Qt::UserRole,8);item->setData(0,Qt::UserRole+1,0);
    }else if(object.value("totp_present").toBool()){
      auto item=new QTreeWidgetItem(list,{"Authenticator · unsupported format"});item->setDisabled(true);
    }
    for(const auto &row:keys){
      const auto key=row.toObject();
      if(key.size()!=3||!key.value("rp_id").isString()){valid=false;break;}
      auto item=new QTreeWidgetItem(list,{"Passkey · "+key.value("rp_id").toString()});
      item->setData(0,Qt::UserRole,0);item->setDisabled(true);
    }
    const auto editors=object.value("editors").toArray();
    if(!object.value("editors").isArray()||editors.size()>4096)valid=false;
    auto editChoice=new QComboBox(&dialog);
    for(const auto &row:editors){const auto f=row.toObject(),selector=f.value("selector").toObject();
      if(f.size()!=2||!f.value("label").isString()||selector.isEmpty()||!selector.value("type").isString()){valid=false;break;}
      QString label=f.value("label").toString();
      if(selector.contains("index")&&(selector.value("type").toString()=="website"||selector.value("type").toString()=="custom"))
        label+=QString(" · %1").arg(selector.value("index").toInt()+1);
      editChoice->addItem(label,QVariant::fromValue(selector));}
    if(!valid){portableDialog.clear();setVaultEditor(nullptr);return;}
    layout->addWidget(list,1);
    auto value=new QLabel("••••••••",&dialog);value->setTextFormat(Qt::PlainText);value->setWordWrap(true);
    value->setTextInteractionFlags(Qt::NoTextInteraction);portableValue=value;layout->addWidget(value);
    auto buttons=new QHBoxLayout;auto show=new QPushButton(&dialog),copyField=new QPushButton(&dialog);
    symbol(*show,"view-visible","Reveal selected field");symbol(*copyField,"edit-copy","Copy selected field");
    buttons->addStretch();buttons->addWidget(show);buttons->addWidget(copyField);layout->addLayout(buttons);
    auto select=[&]{
      hideReveal();auto item=list->currentItem();const bool enabled=item&&item->data(0,Qt::UserRole).toInt()>0;
      show->setEnabled(enabled);copyField->setEnabled(enabled);
    };
    connect(list,&QTreeWidget::currentItemChanged,&dialog,[&](QTreeWidgetItem*,QTreeWidgetItem*){select();});
    auto access=[&,expected](bool clipboard){
      if(!dialog.isActiveWindow()||busy||!selectedRef(expected))return;
      auto item=list->currentItem();if(!item)return;
      const int k=item->data(0,Qt::UserRole).toInt(),i=item->data(0,Qt::UserRole+1).toInt();
      if(k<1||k>8)return;
      Buffer proof;
      if(reprompt&&!portableReauth(proof.bytes))return;
      if(!selectedRef(expected)||QApplication::activeModalWidget()!=&dialog)return;
      hideReveal();portableEpoch=revealEpoch;portableKind=quint8(k);portableIndex=quint16(i);portableCopy=clipboard;
      auto body=reference(expected);
      if(k!=8){body.append(char(k));char indexBytes[2];qToLittleEndian<quint16>(quint16(i),indexBytes);body.append(indexBytes,2);}
      body.append(proof.bytes);request(k==8?MYPASS_PORTABLE_TOTP:MYPASS_PORTABLE_FIELD,std::move(body));
    };
    connect(show,&QPushButton::clicked,&dialog,[&]{access(false);});
    connect(copyField,&QPushButton::clicked,&dialog,[&]{access(true);});
    auto edits=new QHBoxLayout;auto editField=new QPushButton(&dialog),undoField=new QPushButton(&dialog);
    symbol(*editField,"document-edit","Edit selected field");symbol(*undoField,"edit-undo","Undo previous edit");
    edits->addWidget(editChoice,1);edits->addWidget(editField);edits->addWidget(undoField);layout->addLayout(edits);
    connect(editField,&QPushButton::clicked,&dialog,[&,expected]{
      if(!dialog.isActiveWindow()||busy||!selectedRef(expected)||editChoice->currentIndex()<0)return;
      Buffer proof;if(reprompt&&!portableReauth(proof.bytes))return;
      if(!selectedRef(expected)||QApplication::activeModalWidget()!=&dialog)return;
      portableEditSelector=editChoice->currentData().value<QJsonObject>();
      const auto encoded=QJsonDocument(portableEditSelector).toJson(QJsonDocument::Compact);
      if(encoded.isEmpty()||encoded.size()>256)return;
      auto body=reference(expected);char size[2];qToLittleEndian<quint16>(quint16(encoded.size()),size);
      body.append(size,2).append(encoded).append(proof.bytes);
      request(MYPASS_PORTABLE_EDIT_PREPARE,std::move(body));
    });
    connect(undoField,&QPushButton::clicked,&dialog,[&,expected]{
      if(!dialog.isActiveWindow()||busy||!selectedRef(expected))return;
      if(QMessageBox::question(&dialog,"Undo edit","Restore the previous revision?")!=QMessageBox::Yes)return;
      Buffer proof;if(reprompt&&!portableReauth(proof.bytes))return;
      if(!selectedRef(expected)||QApplication::activeModalWidget()!=&dialog)return;
      auto body=reference(expected);body.append(proof.bytes);request(MYPASS_PORTABLE_UNDO,std::move(body));dialog.accept();
    });
    connect(qApp,&QGuiApplication::applicationStateChanged,&dialog,[&](Qt::ApplicationState state){
      if(state!=Qt::ApplicationActive){hideReveal();dialog.reject();}
    });
    QShortcut lockEditor(QKeySequence("Ctrl+L"),&dialog);connect(&lockEditor,&QShortcut::activated,this,[this]{seal();});
    if(list->topLevelItemCount())list->setCurrentItem(list->topLevelItem(0));else select();
    dialog.resize(460,360);dialog.exec();hideReveal();portableValue.clear();portableDialog.clear();portableRef={};portableEditSelector={};
    setVaultEditor(nullptr);
  }

  void requestSupplemental(quint8 kind,quint8 field,bool clipboard) {
    const int i=index();
    if(i<0||i>=rows.size()||!selectedRef(rows.at(i).ref)||rows.at(i).kind!=kind||
       supplementalName(field).isEmpty()||!isActiveWindow()) return;
    if((kind==3&&(field<1||field>4))||(kind==4&&(field<5||field>8))||(kind!=3&&kind!=4))return;
    hideReveal();intent=clipboard?ReadIntent::Copy:ReadIntent::Reveal;supplementalIntentEpoch=revealEpoch;
    auto body=reference(rows.at(i).ref);body.append(char(kind));body.append(char(field));
    request(MYPASS_SUPPLEMENTAL_FIELD,std::move(body));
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
  static void symbol(QPushButton &button,const QString &name,const QString &label) {
    button.setText({});
    button.setFlat(true);
    button.setAccessibleName(label);
    button.setToolTip(label);
    button.setIcon(smallthingz::systemIcon(button,name,QStyle::SP_FileIcon));
  }
  void copied(QPushButton &button) {
    button.setDown(true);
    QTimer::singleShot(250,&button,[&button]{button.setDown(false);});
  }
  void copyPassword(const QString &password) {
    if (!isActiveWindow() || password.isEmpty()) return;
    ClipboardLease::instance().publish(password);
    copied(copy);
  }
  void controls() {
    const bool authenticated = active && !busy && !failed;
    const bool ready = authenticated && !recovering();
    const bool gate = !active && !recoveryOnly && !unsafe;
    const bool trash = tabs.currentIndex() == 1;
    const int i = index();
    const bool selected = i >= 0 && i < rows.size() && !rows.at(i).conflict;
    browserBar->setVisible(active && bool(browserReply));
    fillLogin.setEnabled(ready && fillable());
    gatePanel.setVisible(gate);
    vaultPanel.setVisible(active);
    heading->setVisible(active || recoveryOnly);
    tabs.setVisible(active);
    kinds.setVisible(active);
    const bool empty = rows.isEmpty();
    emptyMark->setVisible(empty);
    emptyTitle->setVisible(empty);
    emptyTitle->setText(trash ? "Trash is empty" : "Add your first item");
    if (empty) emptyMark->setPixmap(glyph(trash?"edit-delete":"dialog-password").pixmap(42));
    navigation->setEnabled(ready);
    detailPane->setVisible(active && i>=0 && i<rows.size());
    entries->setVisible(!empty);
    search.setVisible(!empty);
    addLogin.setVisible(!trash);
    add.setVisible(!trash);
    otherTypes->setVisible(!trash);
    otherTypes->setEnabled(ready && !trash);
    centerSpace->changeSize(0,0,QSizePolicy::Minimum,empty?QSizePolicy::Expanding:QSizePolicy::Fixed);
    bottomSpace->changeSize(0,0,QSizePolicy::Minimum,empty?QSizePolicy::Expanding:QSizePolicy::Fixed);
    creationRow->setStretch(0, empty ? 1 : 0);
    creationRow->setStretch(creationRow->count()-1, empty ? 1 : 0);
    creationRow->parentWidget()->layout()->invalidate();
    const bool unlock = created || requiresUnlock;
    gateTitle.setText(vaultName.text());
    progress.setVisible(gate && busy);
    adapt();
    status.setAlignment(active ? Qt::AlignLeft : Qt::AlignCenter);
    password.setVisible(gate);
    confirmation.setVisible(gate && directory && !unlock && incoming.isEmpty());
    confirmation.setEnabled(gate && !busy && !failed);
    settings->setVisible(active && directory);
    settings->setEnabled(ready);
    sync->setChecked(!configuredLink.account.isEmpty());
    sync->setEnabled(ready && (configuredLink.state==LinkState::Unlinked || canUnlinkConfigured()));
    enter.setVisible(gate);
    enter.setEnabled(gate && !busy && !failed);
    password.setEnabled(gate && !busy && !failed);
    enter.setText(unlock || !incoming.isEmpty() ? "&Unlock" : "&Create vault");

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
    edit.setVisible(selected && !authenticator && !trash);
    view.setVisible(selected && !authenticator && !trash && (kind==2||kind>=6));
    updateSupplemental(kind,selected,ready);
    copyUser->setEnabled(ready && kind==1 && !trash && !rows.at(i).username.isEmpty());
    for(auto *b:{&reveal,&copy}) b->setVisible(selected && kind == 1 && !trash);
    move.setVisible(selected);
    kinds.setEnabled(ready);
    symbol(move,trash?"edit-undo":"edit-delete",trash?"Restore":"Move to Trash");
    move.setEnabled(ready && selected);
    resolve.setVisible(recoveryOnly && recovering());
    resolve.setEnabled(recoveryOnly && !busy && !failed && recovering());
    armPendingSync();
    if (switchState) switchState(canSwitch());
    if (createAfterLock && canSwitch()) {
      createAfterLock = false;
      QTimer::singleShot(0,this,[this]{if (anotherVault) anotherVault();});
    }
  }
  void filter(Id restore = {}) {
    QTreeWidgetItem *restoreItem = nullptr;

    for (int i = 0; i < tree.topLevelItemCount(); ++i) {
      auto *it = tree.topLevelItem(i);
      const auto &r = rows.at(it->data(0, Qt::UserRole).toInt());
      const auto query = search.text();
      const bool match = r.title.contains(query, Qt::CaseInsensitive) ||
                         r.username.contains(query, Qt::CaseInsensitive) ||
                         r.origin.contains(query, Qt::CaseInsensitive) ||
                         (r.kind == 0 && kindName(0).contains(query, Qt::CaseInsensitive));
      it->setHidden(!match || (kinds.currentIndex() > 0 && categoryIndex(r.kind) != kinds.currentIndex()));
      if (restore != Id{} && r.ref.id == restore && !r.conflict && !it->isHidden())
        restoreItem = it;

    }
    if (restore != Id{}) {
      // No stale revision, reveal or read intent is carried into new rows.
      QSignalBlocker block(&tree);
      tree.setCurrentItem(restoreItem);
    }
    if (active && !busy && !recovering()) {
      status.setText(currentStatus());
    }
    showDetail();
    controls();
  }
  void showRows() {
    tree.clear();
    // Keep the existing username-first list for multiple logins at one
    // site. When title and username collide across sites, put the visible
    // distinguishing origin first. Build the collision set once per list.
    QHash<QPair<QString,QString>,QString> firstOrigins;
    QSet<QPair<QString,QString>> originFirst;
    for (const auto &r : rows) {
      if (r.kind != 1 || r.conflict || r.username.isEmpty() || r.origin.isEmpty()) continue;
      const auto key = qMakePair(r.title.isEmpty() ? kindName(r.kind) : r.title, r.username);
      const auto previous = firstOrigins.constFind(key);
      if (previous == firstOrigins.cend()) firstOrigins.insert(key, r.origin);
      else if (previous.value() != r.origin) originFirst.insert(key);
    }
    for (int i = 0; i < rows.size(); ++i) {
      const auto &r = rows.at(i);
      auto hex = reference(r.ref).left(16).toHex();
      auto *item = new QTreeWidgetItem(
          &tree, {r.title.isEmpty() ? kindName(r.kind) : r.title,
                  r.conflict ? "Conflict" : kindName(r.kind), r.username});
      item->setData(0, Qt::UserRole, i);
      item->setIcon(0,glyph(typeSymbol(categoryIndex(r.kind))));
      QString subtitle = r.conflict ? QString("Conflict") : !r.username.isEmpty() ? r.username :
                         !r.origin.isEmpty() ? r.origin : kindName(r.kind);
      if (r.kind == 1 && !r.conflict && !r.username.isEmpty() && !r.origin.isEmpty()) {
        const auto key = qMakePair(item->text(0), r.username);
        subtitle = originFirst.contains(key) ? r.origin + QStringLiteral(" · ") + r.username
                                            : r.username + QStringLiteral(" · ") + r.origin;
      }
      item->setData(0, smallthingz::SummaryDelegate::Subtitle, subtitle);
      item->setData(0, Qt::AccessibleDescriptionRole, subtitle);
      item->setData(0, Qt::UserRole + 1, QString::fromLatin1(hex));
    }
    tree.header()->setSectionResizeMode(0, QHeaderView::Stretch);
    tree.header()->setVisible(false);
    tree.setColumnHidden(1,true);
    tree.setColumnHidden(2,true);
    tree.header()->setStretchLastSection(false);
    filter(std::exchange(restoreSelection, Id{}));
  }
  void reload(bool preserveSelection = true) {
    Id previous{};
    const auto i = index();
    if (preserveSelection && active && i >= 0 && i < rows.size() && !rows.at(i).conflict)
      previous = rows.at(i).ref.id;
    clearRows();
    restoreSelection = previous;
    request(tabs.currentIndex() == 1 ? MYPASS_PREVIEW_PORTABLE_TRASH : MYPASS_PREVIEW_PORTABLE_LIVE,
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
    finishBrowser(nullptr);
    finishPasskey(nullptr);
    finishNativeFill(nullptr);
    ++generation;
    active = false;
    recoveryOnly = false;
    if (!cache.forget()) setResumeUnavailable(false);
    else sessionWarning.clear();
    keep = false;
    idle.stop();
    syncWake.stop();
    pendingSync = false;
    staleItemRefresh = false;
    linked.clear();
    syncWarning.clear();
    busy = true;
    controls();
    if (editor)
      editor->reject();
    clearRows();
    search.clear();
    password.setText({});
    confirmation.setText({});
    status.clear();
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
                  status.setText(sessionWarning);
                status.setText(withRetirementWarning(status.text(),sessionWarning));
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
    setVaultEditor(&dialog);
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
    smallthingz::compactForm(layout);
    dialog.setMaximumWidth(qMax(640,dialog.fontMetrics().averageCharWidth()*78));
    connect(&buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    connect(&buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    QShortcut lockEditor(QKeySequence("Ctrl+L"), &dialog);
    connect(&lockEditor, &QShortcut::activated, this, [this] { seal(); });
    QTimer::singleShot(30000, &dialog, &QDialog::reject);
    dialog.resize(420, 300);
    bool ok = dialog.exec() == QDialog::Accepted;
    setVaultEditor(nullptr);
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
    setVaultEditor(&dialog);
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
    origin.setPlaceholderText("example.com");
    layout.addRow("&Title", &title);
    layout.addRow("&Site / app", &origin);
    layout.addRow("&Username", &user);
    auto *passwordRow = new QHBoxLayout;
    QPushButton reveal("Hold to reveal");
    symbol(reveal,"view-reveal","Hold to reveal password");
    reveal.setObjectName("loginReveal");
    reveal.setAutoDefault(false);
    reveal.setAutoRepeat(false);
    passwordRow->addWidget(&secret, 1);
    passwordRow->addWidget(&reveal);
    layout.addRow("Password", passwordRow);
    QSpinBox length; length.setRange(16,64); length.setValue(24);
    QPushButton generate("Generate");
    generate.setIcon(glyph("view-refresh"));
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
    smallthingz::compactForm(layout);
    dialog.setMaximumWidth(qMax(640,dialog.fontMetrics().averageCharWidth()*78));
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
    setVaultEditor(nullptr);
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
    setVaultEditor(&dialog);
    const bool card = original.card();
    dialog.setWindowTitle(card ? (fresh ? "New card" : "Edit card")
                               : (fresh ? "New identity" : "Edit identity"));
    dialog.setObjectName(card ? "cardEditor" : "identityEditor");
    QFormLayout layout(&dialog);
    QLineEdit title(original.title), holder(original.holder), name(original.name),
              email(original.email), phone(original.phone);
    // Existing protected fields are never prefilled, even into a masked editor.
    SecretLineEdit number(QString{}), cvv(QString{});
    QComboBox numberMode,cvvMode;
    numberMode.setObjectName("cardNumberMode");cvvMode.setObjectName("cardCvvMode");
    if(!fresh&&card) {
      numberMode.addItem("Keep •••• "+original.lastFour,int(SupplementalSecretMode::Keep));
      numberMode.addItem("Replace",int(SupplementalSecretMode::Replace));
      cvvMode.addItem("Keep",int(SupplementalSecretMode::Keep));
      cvvMode.addItem("Replace",int(SupplementalSecretMode::Replace));
      cvvMode.addItem("Clear",int(SupplementalSecretMode::Clear));
    }
    auto numberChoice=[&]{return fresh?SupplementalSecretMode::Replace:SupplementalSecretMode(numberMode.currentData().toInt());};
    auto cvvChoice=[&]{return fresh?(cvv.text().isEmpty()?SupplementalSecretMode::Clear:SupplementalSecretMode::Replace)
        :SupplementalSecretMode(cvvMode.currentData().toInt());};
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
    auto secretRow = [&](const QString &label, SecretLineEdit &field, QPushButton &reveal,QComboBox &mode) {
      auto *row = new QHBoxLayout;
      if(!fresh)row->addWidget(&mode);
      symbol(reveal,"view-reveal","Hold to reveal");
      reveal.setAutoDefault(false);
      reveal.setAutoRepeat(false);
      row->addWidget(&field, 1);
      row->addWidget(&reveal);
      layout.addRow(label, row);
      connect(&reveal, &QPushButton::released, &dialog, mask);
      connect(&field, &QLineEdit::textChanged, &dialog, [&](const QString &) { mask(); });
      auto *selected = &field;
      auto *selector=&mode;auto *button=&reveal;
      if(!fresh) {
        selected->hide();button->hide();
        connect(selector,&QComboBox::currentIndexChanged,&dialog,[&,selected,selector,button] {
          mask();selected->clear();
          const bool replacing=SupplementalSecretMode(selector->currentData().toInt())==SupplementalSecretMode::Replace;
          selected->setVisible(replacing);button->setVisible(replacing);
        });
      }
      connect(&reveal, &QPushButton::pressed, &dialog, [&, selected] {
        mask();
        if (current() && dialog.isActiveWindow() && selected->isVisible() && !selected->text().isEmpty()) {
          revealed.setText(selected->text());
          revealed.show();
          hide.start();
        }
      });
    };
    layout.addRow("&Title", &title);
    if (card) {
      layout.addRow("&Cardholder", &holder);
      secretRow("Card number", number, revealNumber,numberMode);
      auto *expiry = new QHBoxLayout;
      expiry->addWidget(&month);
      expiry->addWidget(&year);
      layout.addRow("Expiry month / year", expiry);
      secretRow("Security code (optional)", cvv, revealCvv,cvvMode);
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
    smallthingz::compactForm(layout);
    dialog.setMaximumWidth(qMax(640,dialog.fontMetrics().averageCharWidth()*78));
    SupplementalData accepted(original.kind), displayed(original.kind);
    SupplementalSecretMode acceptedNumber=SupplementalSecretMode::Keep,acceptedCvv=SupplementalSecretMode::Keep;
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
        acceptedNumber=numberChoice();acceptedCvv=cvvChoice();
        accepted.number=acceptedNumber==SupplementalSecretMode::Replace?number.text():QString{};
        accepted.cvv=acceptedCvv==SupplementalSecretMode::Replace?cvv.text():QString{};
        accepted.month = month.value();
        accepted.year = year.value();
      } else {
        accepted.name = unchangedField(name.text(), displayed.name, original.name);
        accepted.email = unchangedField(email.text(), displayed.email, original.email);
        accepted.phone = unchangedField(phone.text(), displayed.phone, original.phone);
        accepted.address = unchangedField(editablePlainText(address), displayed.address, original.address);
      }
      if (!accepted.typedValid(fresh,acceptedNumber,acceptedCvv)) {
        warning.setText(card ? "Enter a title and check the selected card fields."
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
    setVaultEditor(nullptr);
    if (!ok || !current() || !accepted.typedValid(fresh,acceptedNumber,acceptedCvv) ||
        (!fresh && accepted.unchangedTyped(original,acceptedNumber,acceptedCvv)))
      return;
    auto data = accepted.typedEncoded(acceptedNumber,acceptedCvv);
    if (!fresh)
      data.prepend(reference(expected));
    request(fresh ? MYPASS_INSERT_SUPPLEMENTAL : MYPASS_REPLACE_SUPPLEMENTAL, std::move(data));
  }
  void editAuthenticator(bool fresh, Ref expected={}) {
    if (!active || busy || recovering() || failed || stop || tabs.currentIndex()!=0 ||
        (!fresh && !selectedRef(expected))) return;
    const auto epoch=generation;
    auto current=[&]{return active && !busy && !recovering() && !failed && !stop &&
        generation==epoch && tabs.currentIndex()==0 && (fresh || selectedRef(expected));};
    QDialog dialog(this); setVaultEditor(&dialog);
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
    QLabel help(fresh ? "You can’t reveal this key after saving."
                      : "Replace the key and verify its settings.");
    help.setTextFormat(Qt::PlainText);help.setWordWrap(true);
    layout.addRow(&help);
    layout.addRow("&Title",&title);layout.addRow("&Issuer (optional)",&issuer);
    layout.addRow("&Account",&account);
    auto *keyRow=new QHBoxLayout;QPushButton clearKey("Clear key");
    clearKey.setObjectName("clearTotpSeed");clearKey.setAutoDefault(false);
    keyRow->addWidget(&seed,1);keyRow->addWidget(&clearKey);
    layout.addRow("Setup key",keyRow);
    layout.addRow("&Algorithm",&algorithm);layout.addRow("&Digits",&digits);
    layout.addRow("&Period",&period);
    QLabel warning;warning.setTextFormat(Qt::PlainText);warning.setWordWrap(true);layout.addRow(&warning);
    QDialogButtonBox buttons(QDialogButtonBox::Save|QDialogButtonBox::Cancel);
    buttons.button(QDialogButtonBox::Save)->setText(fresh?"Save authenticator":"Replace authenticator");
    layout.addRow(&buttons);
    smallthingz::compactForm(layout);
    dialog.setMaximumWidth(qMax(640,dialog.fontMetrics().averageCharWidth()*78));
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
    clearSeed();setVaultEditor(nullptr);
    if(!ok || !current() || accepted.bytes.isEmpty()) return;
    request(fresh?MYPASS_INSERT_TOTP:MYPASS_REPLACE_TOTP,std::move(accepted.bytes));
  }
  void receive(int op, Answer &a) {
#ifdef MYPASS_TEST_HARNESS
    if(op==MYPASS_DESKTOP_FILL_DISCOVER||op==MYPASS_DESKTOP_FILL_SELECTED||op==MYPASS_DESKTOP_PASSKEY_DISCOVER||op==MYPASS_DESKTOP_PASSKEY_ASSERT)
      std::fprintf(stderr,"Portable native actor receipt: op=%d status=%d activeWindow=%d active=%d\n",op,a.status,int(isActiveWindow()),int(active));
#endif
    if (op == MYPASS_EXCHANGE && a.status == MYPASS_UNAVAILABLE) {
      syncWarning = "Sync pending. Check MySync and unlock again.";
      busy = false;
      return reload();
    }
    if (op == MYPASS_EXCHANGE) syncWarning.clear();
    if(op==MYPASS_EXCHANGE_PORTABLE&&(a.status==MYPASS_UNAVAILABLE||a.status==MYPASS_AUTHENTICATION||
       a.status==MYPASS_CANCELED||a.status==MYPASS_TOO_LATE)){
      wipe(a.payload.bytes);busy=false;return reload();
    }
    // Expiry detected by a rejected code disclosure after releasing its
    // lease does not revoke the authenticated actor. Request a fresh code.
    if (op==MYPASS_TOTP_CODE && a.status==MYPASS_TOO_LATE) {
      wipe(a.payload.bytes);busy=false;hideReveal();controls();
      status.setText("Code expired. Show or copy a new code.");return;
    }
    if (a.status == MYPASS_STALE_ITEM && a.definitelyNotCommitted &&
        itemTargetOperation(op) && active && !recovering()) {
      wipe(a.payload.bytes);
      if (op == MYPASS_READ_LOCAL && intent == ReadIntent::Browser)
        finishBrowser(nullptr);
      busy = false;
      hideReveal();
      staleItemRefresh = true;
      return reload(false);
    }
    if((op==MYPASS_PORTABLE_FIELD||op==MYPASS_PORTABLE_TOTP)&&
       (a.status==MYPASS_AUTHENTICATION||a.status==MYPASS_UNAVAILABLE||a.status==MYPASS_TOO_LATE)){
      wipe(a.payload.bytes);busy=false;controls();hideReveal();
      if(portableValue)portableValue->setText(a.status==MYPASS_AUTHENTICATION?"Verification failed":"Unavailable");
      return;
    }
    if((op==MYPASS_PORTABLE_EDIT_PREPARE||op==MYPASS_PORTABLE_EDIT_COMMIT||op==MYPASS_PORTABLE_UNDO)&&
       (a.status==MYPASS_AUTHENTICATION||a.status==MYPASS_UNAVAILABLE||a.status==MYPASS_INVALID||
       a.status==MYPASS_MISSING||a.status==MYPASS_TOO_LARGE||a.status==MYPASS_CLOCK||a.status==MYPASS_CANCELED)){
      wipe(a.payload.bytes);busy=false;portableEditSelector={};controls();
      status.setText(a.status==MYPASS_AUTHENTICATION?"Verification failed":"Edit not applied");
      if(portableValue)portableValue->setText(status.text());return;
    }
    if((op==MYPASS_DESKTOP_PASSKEY_DISCOVER||op==MYPASS_DESKTOP_PASSKEY_ASSERT)&&
       (a.status==MYPASS_AUTHENTICATION||a.status==MYPASS_UNAVAILABLE||a.status==MYPASS_MISSING||
        a.status==MYPASS_STALE_ITEM||a.status==MYPASS_CANCELED||a.status==MYPASS_TOO_LATE||a.status==MYPASS_INVALID)){
      wipe(a.payload.bytes);busy=false;finishPasskey(nullptr,a.status==MYPASS_UNAVAILABLE);controls();return;
    }
    if((op==MYPASS_DESKTOP_FILL_DISCOVER||op==MYPASS_DESKTOP_FILL_SELECTED)&&
       (a.status==MYPASS_AUTHENTICATION||a.status==MYPASS_UNAVAILABLE||a.status==MYPASS_MISSING||a.status==MYPASS_STALE_ITEM||a.status==MYPASS_CANCELED||a.status==MYPASS_TOO_LATE||a.status==MYPASS_INVALID)){
      wipe(a.payload.bytes);busy=false;finishNativeFill(nullptr);controls();return;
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
                                 op == MYPASS_READ_LOCAL || op == MYPASS_RECONCILE ||
                                 op == MYPASS_SUPPLEMENTAL_FIELD || op == MYPASS_SUPPLEMENTAL_EDIT_PREVIEW ||
                                 op == MYPASS_PREVIEW_TOTP_LIVE || op == MYPASS_PREVIEW_TOTP_TRASH ||
                                 op==MYPASS_PREVIEW_PORTABLE_LIVE||op==MYPASS_PREVIEW_PORTABLE_TRASH||
                                 op==MYPASS_PORTABLE_PREVIEW||op==MYPASS_PORTABLE_EDIT_PREPARE||op==MYPASS_PORTABLE_FIELD||op==MYPASS_PORTABLE_TOTP||
                                 op==MYPASS_DESKTOP_PASSKEY_DISCOVER||op==MYPASS_DESKTOP_PASSKEY_ASSERT||op==MYPASS_DESKTOP_FILL_DISCOVER||op==MYPASS_DESKTOP_FILL_SELECTED;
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
    case MYPASS_EXCHANGE:
      if(active&&!linked.isEmpty()&&directory){request(MYPASS_EXCHANGE_PORTABLE);return;}
      break;
    case MYPASS_EXCHANGE_PORTABLE:
      wipe(a.payload.bytes);break;
    case MYPASS_CREATE:
    case MYPASS_UNLOCK:
      requiresUnlock = true;
      refreshIdle(bootMs());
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
      if (!linked.isEmpty()) {
        watchProvider();
        scheduleExchange();
      }
      reload(false);
      return;
    case MYPASS_PREVIEW_LIVE:
    case MYPASS_PREVIEW_TRASH:
    case MYPASS_PREVIEW_TOTP_LIVE:
    case MYPASS_PREVIEW_TOTP_TRASH:
    case MYPASS_PREVIEW_PORTABLE_LIVE:
    case MYPASS_PREVIEW_PORTABLE_TRASH:
      if (!parsePreview(b, op == MYPASS_PREVIEW_TRASH || op == MYPASS_PREVIEW_TOTP_TRASH||op==MYPASS_PREVIEW_PORTABLE_TRASH,
                        quint32(rows.size()), previewTotal, rows,
                        op == MYPASS_PREVIEW_TOTP_LIVE || op == MYPASS_PREVIEW_TOTP_TRASH,
                        op==MYPASS_PREVIEW_PORTABLE_LIVE||op==MYPASS_PREVIEW_PORTABLE_TRASH)) {
        retire(true);
        return;
      }
      if (rows.size() < previewTotal) {
        request(op, previewOffset(quint32(rows.size())));
        return;
      }
      showRows();
      if (std::exchange(staleItemRefresh,false))
        status.setText(withRetirementWarning("Entry changed. Open it again.",sessionWarning));
      return;
    case MYPASS_DESKTOP_FILL_DISCOVER:{controls();chooseNativeFill(b);wipe(a.payload.bytes);return;}
    case MYPASS_DESKTOP_FILL_SELECTED:{
      controls();const auto value=QJsonDocument::fromJson(b).object();
      if(nativeFillRequest&&nativeFillReply&&isActiveWindow()&&value.size()==2&&value["username"].isString()&&value["password"].isString())finishNativeFill(&b);
      else finishNativeFill(nullptr);wipe(a.payload.bytes);return;
    }
    case MYPASS_DESKTOP_PASSKEY_DISCOVER:{
      controls();choosePasskey(b);wipe(a.payload.bytes);return;
    }
    case MYPASS_DESKTOP_PASSKEY_ASSERT:{
      controls();
      const auto obj=QJsonDocument::fromJson(b).object();
      if(passkeyRequest&&passkeyReply&&isActiveWindow()&&validPasskeyAssertion(*passkeyRequest,obj))
        finishPasskey(&b);
      else finishPasskey(nullptr);
      wipe(a.payload.bytes);return;
    }
    case MYPASS_PORTABLE_PREVIEW:{
      const Ref expected{a.readItem,a.readRevision};controls();
      if(selectedRef(expected))openPortable(b,expected);
      wipe(a.payload.bytes);return;
    }
    case MYPASS_PORTABLE_EDIT_PREPARE:{
      const Ref expected{a.readItem,a.readRevision};controls();editPortableSelected(b,expected);wipe(a.payload.bytes);return;
    }
    case MYPASS_PORTABLE_EDIT_COMMIT:
    case MYPASS_PORTABLE_UNDO:
      if(a.status==MYPASS_COMMITTED&&!linked.isEmpty())return exchange();
      return reload();
    case MYPASS_PORTABLE_FIELD:
    case MYPASS_PORTABLE_TOTP:{
      const Ref expected{a.readItem,a.readRevision};controls();
      if(!portableDialog||!portableValue||!portableDialog->isActiveWindow()||!selectedRef(expected)||
         portableRef.id!=expected.id||portableRef.revision!=expected.revision||portableEpoch!=revealEpoch||
         portableKind!=a.portableKind||(portableKind!=8&&portableIndex!=a.portableIndex)){
        wipe(a.payload.bytes);return;
      }
      if(op==MYPASS_PORTABLE_TOTP){
        TotpCode code;
        if(!code.decode(b)){wipe(a.payload.bytes);return;}
        code.window.wallAtCopy=a.totpWallAtCopy;code.window.bootAtCopy=a.totpBootAtCopy;
        wipe(a.payload.bytes);
        if(!code.window.remaining())return;
        if(portableCopy)ClipboardLease::instance().publishCode(code.digits,code.window);
        else{portableValue->setText(code.digits);const auto epoch=revealEpoch;
          QTimer::singleShot(qMin(5000,code.window.remaining()),this,[this,epoch]{if(revealEpoch==epoch)hideReveal();});}
      }else{
        QStringDecoder decoder(QStringDecoder::Utf8);QString value=decoder(b);wipe(a.payload.bytes);
        if(!decoder.hasError()){
          if(portableCopy)ClipboardLease::instance().publish(value);
          else{portableValue->setText(value);const auto epoch=revealEpoch;
            QTimer::singleShot(5000,this,[this,epoch]{if(revealEpoch==epoch)hideReveal();});}
        }
        wipeText(value);
      }
      return;
    }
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
      code.window.wallAtCopy=a.totpWallAtCopy; code.window.bootAtCopy=a.totpBootAtCopy;
      // A successful authenticated, selected code can become stale in the
      // UI queue. Do not lock a healthy vault just to discard this code.
      if(mypass_local_v2_now_ms()>=a.deadline || !code.window.remaining()){
        status.setText("Code expired. Show or copy a new code.");return;
      }
      if(intent==ReadIntent::Copy){
        if(ClipboardLease::instance().publishCode(code.digits,code.window)) copied(copyCode);
        else status.setText("Code expired. Show or copy a new code.");
      }else if(intent==ReadIntent::View){
        codeWindow=code.window;
        revealed.setText(code.digits);revealed.show();updateCodeTime();
      }
      return;
    }
    case MYPASS_SUPPLEMENTAL_FIELD:
    case MYPASS_SUPPLEMENTAL_EDIT_PREVIEW: {
      const Ref expected{a.readItem,a.readRevision};
      const auto i=index();
      if(!selectedRef(expected)||i<0||rows.at(i).kind!=a.supplementalKind||
          supplementalIntentEpoch!=revealEpoch||!isActiveWindow()) {
        wipe(a.payload.bytes);controls();return;
      }
      controls();
      if(op==MYPASS_SUPPLEMENTAL_EDIT_PREVIEW) {
        if(intent!=ReadIntent::Edit) {wipe(a.payload.bytes);return;}
        SupplementalData value(a.supplementalKind==3?SupplementalKind::Card:SupplementalKind::Identity);
        bool valid=false;
        {
          QJsonParseError parse;const auto doc=QJsonDocument::fromJson(b,&parse);
          const auto array=doc.array();
          valid=parse.error==QJsonParseError::NoError&&doc.isArray()&&array.size()==1&&array.at(0).isObject()&&
            value.decodePreview(array.at(0).toObject());
        }
        wipe(a.payload.bytes);
        if(!selectedRef(expected)||!isActiveWindow()||supplementalIntentEpoch!=revealEpoch) return;
        if(valid&&rows.at(index()).kind==a.supplementalKind) editSupplemental(false,value,expected);
        else status.setText("Entry unavailable.");
        return;
      }
      QString value;bool valid=false;
      {
        QJsonParseError parse;const auto doc=QJsonDocument::fromJson(b,&parse);const auto array=doc.array();
        if(parse.error==QJsonParseError::NoError&&doc.isArray()&&array.size()==1&&array.at(0).isObject()) {
          const auto obj=array.at(0).toObject();
          valid=obj.size()==2&&obj.value("field").isString()&&obj.value("field").toString()==supplementalName(a.supplementalField)&&
                obj.value("value").isString();
          if(valid)value=obj.value("value").toString();
        }
      }
      wipe(a.payload.bytes);
      const auto field=a.supplementalField;
      const qsizetype limit=field==2?19:field==3?7:field==4?4:field==7?128:field==8?4096:512;
      valid=valid&&SupplementalData::fits(value,limit);
      if(field==2) valid=valid&&value.size()>=8&&SupplementalData::digits(value);
      if(field==4) valid=valid&&(value.isEmpty()||value.size()==3||value.size()==4)&&SupplementalData::digits(value);
      if(field==3) valid=valid&&value.size()==7&&value.at(2)==QLatin1Char('/')&&
          SupplementalData::digits(value.left(2))&&SupplementalData::digits(value.right(4))&&
          value.left(2).toInt()>=1&&value.left(2).toInt()<=12&&value.right(4).toInt()>=1000;
      if(valid&&selectedRef(expected)&&isActiveWindow()&&supplementalIntentEpoch==revealEpoch) {
        for(const auto &entry:supplementalRows) if(entry.kind==a.supplementalKind&&entry.field==field) {
          if(value.isEmpty())status.setText("Not set.");
          else if(intent==ReadIntent::Copy){ClipboardLease::instance().publish(value);copied(*entry.copy);}
          else if(intent==ReadIntent::Reveal){
            entry.value->setText(value);const auto owner=revealEpoch;
            QTimer::singleShot(5000,this,[this,owner]{if(revealEpoch==owner)hideReveal();});
          }
          break;
        }
      }
      wipeText(value);return;
    }
    case MYPASS_READ_LOCAL: {
      const Ref expected{a.readItem, a.readRevision};
      if (!selectedRef(expected)) {
        if (intent==ReadIntent::Browser) finishBrowser(nullptr);
        wipe(a.payload.bytes);
        controls();
        status.setText("Entry changed. Open it again.");
        return;
      }
      controls();
      LoginData login;
      QString title, body;
      bool isLogin = false, isNote = false;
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
      if (intent==ReadIntent::Browser) {
        const bool ok = isLogin && fillable() && isActiveWindow() &&
                        websiteMatches(login.origin,requestedSite) &&
                        login.username==rows.at(index()).username;
        finishBrowser(ok ? &login : nullptr);
      } else if (intent != ReadIntent::Edit) {
        if (isLogin && intent == ReadIntent::Copy) copyPassword(login.password);
        else if (isLogin && intent == ReadIntent::Reveal && isActiveWindow()) {
          const auto tag = QUuid::createUuid().toRfc4122();
          revealLease = tag;
          revealed.setText(login.password);revealed.show();masked.hide();
          QTimer::singleShot(5000, this, [this, tag] { if (revealLease == tag) hideReveal(); });
        } else if (intent == ReadIntent::View) {
          if (isLogin) detailInfo.setText("Login\n\nUsername: " + login.username + "\nWebsite: " + login.origin + "\nPassword: ••••••••");
          else if (isNote) detailInfo.setText("Secure note\n\n" + body);
        }
      } else if (isLogin)
        editLogin(false, login, expected);
      else if (isNote)
        editNote(false, title, body, expected);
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
  // Park pending demand while its actor or editor owns the window. The
  // worker's controls() transition and the editor owner boundary rearm it;
  // a timer must never poll a busy actor or an open dialog.
  void armPendingSync(bool restart = false) {
    const bool ready = pendingSync && active && !stop && !failed &&
                       !linked.isEmpty() && !recovering() && !busy && !editor;
    if (!ready) {
      if (syncWake.isActive()) syncWake.stop();
      return;
    }
    if (restart || !syncWake.isActive()) syncWake.start(250);
  }
  void setVaultEditor(QDialog *next) {
    editor = next;
    armPendingSync();
  }
  void scheduleExchange() {
    if (linked.isEmpty() || !active || stop) return;
    pendingSync = true;
    armPendingSync(true);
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
#ifdef MYPASS_TEST_HARNESS
  inline static bool fixtureInstalledCommand=false;
#endif
  QString ownCommand() const {
#ifdef MYPASS_TEST_HARNESS
    return fixtureInstalledCommand?QStringLiteral("/usr/bin/mypass"):helperDir+"/mypass";
#else
    return QCoreApplication::applicationFilePath();
#endif
  }

  bool remoteCheck(const QByteArray &account, const QByteArray &pass) {
    QProcess check;
    check.setStandardErrorFile(QProcess::nullDevice());
    check.start(ownCommand(), {"sync","--verify", QString::fromLatin1(account)}, QIODevice::WriteOnly);
    if (!check.waitForStarted(3000) || stop || check.write(pass) != pass.size()) return false;
    check.closeWriteChannel();
    QDeadlineTimer limit(20000);
    while (check.state() != QProcess::NotRunning && !stop && !limit.hasExpired())
      check.waitForFinished(50);
    if (check.state() != QProcess::NotRunning) {check.kill();check.waitForFinished();return false;}
    return !stop && check.exitStatus()==QProcess::NormalExit && check.exitCode()==0;
  }
  void discoverVault() {
    if (!directory || !path.endsWith("/personal/vault.mypass") || !isCreating() || busy || stop) return;
    auto probe = new QProcess(this);
    connect(probe,&QProcess::finished,this,[this,probe](int result,QProcess::ExitStatus state) {
      auto account=probe->readAllStandardOutput().trimmed();
      probe->deleteLater();
      if (result || state!=QProcess::NormalExit || busy || stop || !isCreating() ||
          !password.text().isEmpty() || !confirmation.text().isEmpty() ||
          account.size()!=64 || QByteArray::fromHex(account).toHex()!=account) return;
      incoming=account;
      controls();
    });
    connect(probe,&QProcess::errorOccurred,probe,[probe](auto error){
      if(error==QProcess::FailedToStart)probe->deleteLater();
    });
    QTimer::singleShot(8000,probe,[probe]{probe->kill();});
    probe->start(ownCommand(),{"sync","--discover"}, QIODevice::ReadOnly);
  }
  // Run on the vault worker. Retirement waits for the helper to exit.
  bool identifyAccount(QString &account) {
    Id origin{};
    PendingWrite pending;
    if (stop || !directory->prepare(false, origin, pending) ||
        expectedOrigin == Id{} || origin != expectedOrigin || pending.id != Id{})
      return false;
    QProcess child;
    child.setStandardErrorFile(QProcess::nullDevice());
    child.start(helperDir + "/centeral-passwords", {"--identity"}, QIODevice::ReadOnly);
    if (!child.waitForStarted(3000) || stop) return false;
    QDeadlineTimer deadline(5000);
    while (child.state() != QProcess::NotRunning) {
      if (stop || deadline.hasExpired() || child.bytesAvailable() > 65) {
        child.kill();
        child.waitForFinished();
        return false;
      }
      child.waitForFinished(50);
    }
    if (child.exitStatus() != QProcess::NormalExit || child.exitCode() != 0) return false;

    auto output = child.readAllStandardOutput();
    if (output.size() != 65 || !output.endsWith('\n')) return false;
    output.chop(1);
    if (QByteArray::fromHex(output).toHex() != output) return false;
    account = QString::fromLatin1(output);
    return true;
  }
  void changeSync(bool enable) {
    if (!directory || !active || busy || stop || recovering()) return;
    const auto origin=expectedOrigin;
    const auto ownerEpoch=generation;
    if (!enable) {
      if (!canUnlinkConfigured()) { controls(); return; }
      const auto removal=configuredLink;
      const auto prior=linked;
      busy=true; controls();
      QMetaObject::invokeMethod(worker,[this,origin,ownerEpoch,removal,prior] {
        const auto result=directory->changeAccount(origin,{},removal,[this]{return !stop.load();});
        const auto observed=result==LinkMutation::Applied ? LinkObservation{LinkState::Unlinked,{}} : directory->observeLink(origin);
        QMetaObject::invokeMethod(this,[this,ownerEpoch,result,observed,prior] {
          if (ownerEpoch!=generation) return;
          busy=false;
          applyLink(observed,result==LinkMutation::Applied ? QByteArray{} : prior);
          if (result==LinkMutation::Applied) syncWarning.clear();
          linkWarning=linkMutationWarning(result);
          controls(); status.setText(currentStatus());
        });
      });
      return;
    }
    if (configuredLink.state!=LinkState::Unlinked) { controls(); return; }
    busy=true; controls();
    QMetaObject::invokeMethod(worker,[this,origin,ownerEpoch] {
      QString account;
      // Recheck local marker before launching even an identity helper.
      const auto observed=directory->observeLink(origin);
      const bool ok=observed.state==LinkState::Unlinked && identifyAccount(account);
      QMetaObject::invokeMethod(this,[this,origin,ownerEpoch,ok,account,observed] {
        if (ownerEpoch!=generation) return;
        busy=false;
        applyLink(observed,{}); controls();
        if (!ok) {
          status.setText(linkWarning.isEmpty()?QStringLiteral("Open MySync and try again."):currentStatus());
          return;
        }
        auto box=new QMessageBox(QMessageBox::Question,"Sync with MySync",
            "Lock and link logins and Trash to this account?\n"+account,QMessageBox::Cancel|QMessageBox::Yes,this);
        box->setAttribute(Qt::WA_DeleteOnClose);
        box->setDefaultButton(QMessageBox::Cancel);
        setVaultEditor(box);
        connect(box,&QDialog::finished,this,[this,origin,ownerEpoch,account](int result){
          setVaultEditor(nullptr);
          if (ownerEpoch!=generation || !active || result!=QMessageBox::Yes) return;
          busy=true; controls();
          QMetaObject::invokeMethod(worker,[this,origin,ownerEpoch,account] {
            const auto result=directory->changeAccount(origin,account.toLatin1(),std::nullopt,[this]{return !stop.load();});
            auto observed=directory->observeLink(origin);
            if (result==LinkMutation::Applied && observed.state==LinkState::Unavailable && observed.account.isEmpty())
              observed.account=account.toLatin1();
            QMetaObject::invokeMethod(this,[this,ownerEpoch,result,observed] {
              if (ownerEpoch!=generation) return;
              busy=false; applyLink(observed,{});
              linkWarning=linkMutationWarning(result);
              controls(); status.setText(currentStatus());
              // Linking never turns a previous local actor into a remote
              // one; the existing explicit lock/unlock path re-admits it.
              if (result==LinkMutation::Applied && observed.state==LinkState::Linked) seal();
            });
          });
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
    status.clear();
    auto input = std::make_shared<Buffer>();
    input->bytes = std::move(data);
    auto epoch = generation;
    const PendingWrite prior{uncertainOp, uncertain, target};
    const QByteArray requestedLink=linked, bootstrapAccount=incoming;
    QMetaObject::invokeMethod(
        worker,
        [this, input, op, epoch, prior, requestedLink, bootstrapAccount] {
          auto result = std::make_shared<Answer>();
          PendingWrite pending = prior;
          LinkAttempt linkAttempt;
          const bool bootstrap = op == MYPASS_CREATE && !bootstrapAccount.isEmpty();
          if (bootstrap && !remoteCheck(bootstrapAccount,input->bytes)) {
            wipe(input->bytes);
            QMetaObject::invokeMethod(this,[this,epoch]{
              if (epoch!=generation) return;
              busy=false;
              controls();
              status.setText("Check the master password and MySync connection.");
              password.setFocus();
            });
            return;
          }
          *result = perform(op,input->bytes,pending,requestedLink,linkAttempt);
          if (bootstrap && result->status==MYPASS_COMMITTED && !stop) {
            const auto mutation=directory->changeAccount(expectedOrigin,bootstrapAccount,std::nullopt,[this]{return !stop.load();});
            linkAttempt.checked=true;
            linkAttempt.mutation=mutation;
            linkAttempt.observed=directory->observeLink(expectedOrigin);
            if (mutation==LinkMutation::Applied && linkAttempt.observed.state==LinkState::Unavailable &&
                linkAttempt.observed.account.isEmpty()) linkAttempt.observed.account=bootstrapAccount;
            if (mutation==LinkMutation::Applied && core.lock()==MYPASS_OK)
              *result=perform(MYPASS_UNLOCK,input->bytes,pending,bootstrapAccount,linkAttempt);
          }
          if (op != MYPASS_UNLOCK && op != MYPASS_CREATE) wipe(input->bytes);
          QMetaObject::invokeMethod(
              this,
              [this, result, op, epoch, pending, input, linkAttempt] {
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
                if (linkAttempt.checked && (op==MYPASS_EXCHANGE || op==MYPASS_EXCHANGE_PORTABLE || result->status==MYPASS_OK || result->status==MYPASS_COMMITTED)) {
                  applyLink(linkAttempt.observed,linkAttempt.effective);
                  if (linkAttempt.mutation) linkWarning=linkMutationWarning(*linkAttempt.mutation);
                }
                if (pending.id != Id{} && !recovering()) {
                  uncertain = pending.id;
                  target = pending.target;
                  uncertainOp = pending.op;
                  if (pending.op == MYPASS_CREATE)
                    requiresUnlock = true;
                }
                if ((op == MYPASS_UNLOCK || op == MYPASS_CREATE) && result->verifiedOrigin != Id{} &&
                    (result->status == MYPASS_OK || result->status == MYPASS_COMMITTED) && resume->isChecked()) {
                  cache.bind(result->verifiedOrigin);
                  keep = stay->isChecked();
                  renewedAt = bootMs();
                  if (!cache.save(input->bytes, keep ? 0 : hourMs / 1000)) {
                    setResumeUnavailable(cache.forget());
                  } else sessionWarning.clear();
                }
                wipe(input->bytes);
                receive(op, *result);
              },
              Qt::QueuedConnection);
        },
        Qt::QueuedConnection);
  }

  // Worker thread. The creation receipt is the identity anchor for clients
  // opened after process restart or a revoked lock. A path alone proves
  // nothing.
  Answer perform(int op,const QByteArray &data,PendingWrite &pending,
                 const QByteArray &requestedLink,LinkAttempt &linkAttempt) {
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
    if (op==MYPASS_UNLOCK && directory) {
      linkAttempt.checked=true;
      linkAttempt.observed=directory->observeLink(expectedOrigin);
      linkAttempt.effective.clear();
      if (linkAttempt.observed.state==LinkState::Linked && !stop) {
        const auto account=linkAttempt.observed.account;
        Buffer input;
        input.bytes.reserve(80+data.size());
        input.bytes.append(account).append(reinterpret_cast<const char *>(expectedOrigin.data()),16).append(data);
        result=core.call(MYPASS_UNLOCK_LINKED,input.bytes,&stop);
        if (result.status==MYPASS_OK) linkAttempt.effective=account;
      } else result=core.call(MYPASS_UNLOCK,data,&stop);
    } else if (op==MYPASS_EXCHANGE||op==MYPASS_EXCHANGE_PORTABLE) {
      result.status=MYPASS_UNAVAILABLE;
      linkAttempt.checked=true;
      linkAttempt.effective.clear();
      linkAttempt.observed=directory->observeLink(expectedOrigin);
      auto matches=[&] { return linkAttempt.observed.state==LinkState::Linked &&
          !requestedLink.isEmpty() && linkAttempt.observed.account==requestedLink; };
      if (matches() && !stop) {
        QString account;
        const bool identity=identifyAccount(account) && account.toLatin1()==requestedLink;
        // The identity helper ran outside the root metadata lock. Recheck
        // the same unique link immediately before the actual exchange.
        linkAttempt.observed=directory->observeLink(expectedOrigin);
        if (matches() && !stop) {
          linkAttempt.effective=requestedLink;
          if (identity) {
            result=core.call(op,requestedLink,&stop);
            linkAttempt.observed=directory->observeLink(expectedOrigin);
            if (!matches()) linkAttempt.effective.clear();
          }
        }
      }
    } else result = core.call(op,data,&stop);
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
      const bool noChange=(op==MYPASS_PORTABLE_EDIT_COMMIT||op==MYPASS_PORTABLE_UNDO)&&
          result.status==MYPASS_OK&&result.payload.bytes.isEmpty();
      if ((!noChange&&result.status != MYPASS_COMMITTED) ||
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
  bool createAfterLock = false;
  std::function<void()> anotherVault;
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
    if (requiresUnlock && !unsafe) configuredLink={LinkState::Unavailable,{}};
    setup();
    QTimer::singleShot(0,this,[this]{
      if (requiresUnlock && !unsafe && expectedOrigin != Id{} && !busy && password.text().isEmpty()) {
        cache.bind(expectedOrigin);
        Buffer saved;
        if (resume->isChecked() && cache.restore(saved.bytes)) {
          request(MYPASS_UNLOCK, std::move(saved.bytes));
        }
      } else discoverVault();
    });
  }
  bool canOfferBrowser() const {
    return active && !busy && !stop && !failed && !recovering() && !editor &&
           !browserReply && !passkeyReply && !nativeFillReply && !QApplication::activeModalWidget();
  }
  void finishBrowser(const LoginData *login) {
    if (!browserReply) return;
    browserBar->hide();
    requestedSite.clear();
    auto reply=std::exchange(browserReply,{});
    reply(login);
  }
  void finishPasskey(const QByteArray *assertion,bool unavailable=false) {
    if(!passkeyReply)return;
    auto reply=std::exchange(passkeyReply,{});
    passkeyRequest.reset();
    if(passkeyDialog){auto dialog=passkeyDialog;passkeyDialog.clear();dialog->reject();}
    reply(assertion,unavailable);
  }
  void finishNativeFill(const QByteArray *result){
    if(!nativeFillReply)return;
    auto reply=std::exchange(nativeFillReply,{});nativeFillRequest.reset();
    if(nativeFillDialog){auto dialog=nativeFillDialog;nativeFillDialog.clear();dialog->reject();}
    reply(result);
  }
  bool offerNativeFill(const BrowserFillRequest &data,std::function<void(const QByteArray*)> reply){
    if(!canOfferBrowser()||tabs.currentIndex()!=0)return false;
    nativeFillRequest=data;nativeFillReply=std::move(reply);hideReveal();
    request(MYPASS_DESKTOP_FILL_DISCOVER,data.coreJson());return true;
  }
  bool offerPasskey(const BrowserPasskeyRequest &requestData,std::function<void(const QByteArray*,bool)> reply) {
    if(!canOfferBrowser()||tabs.currentIndex()!=0)return false;
    passkeyRequest=requestData;passkeyReply=std::move(reply);hideReveal();
    request(MYPASS_DESKTOP_PASSKEY_DISCOVER,requestData.coreJson());
    return true;
  }
  bool offerBrowser(const QString &origin, std::function<void(const LoginData *)> reply) {
    if (!canOfferBrowser() || !browserOrigin(origin) || tabs.currentIndex()!=0) return false;
    requestedSite=origin;
    browserReply=std::move(reply);
    browserSite.setText(origin);
    hideReveal();
    kinds.setCurrentIndex(0);
    search.clear();
    tree.clearSelection();
    tree.setCurrentItem(nullptr);
    // Only a unique eligible account can be preselected. With multiple
    // app/site logins the user must choose the exact row before Fill.
    QTreeWidgetItem *only=nullptr;
    for (int n=0; n<tree.topLevelItemCount(); ++n) {
      auto item=tree.topLevelItem(n);
      const auto &r=rows.at(item->data(0,Qt::UserRole).toInt());
      if (item->isHidden() || !browserEligible(r,origin)) continue;
      if (only) { only=nullptr; break; }
      only=item;
    }
    if (only) tree.setCurrentItem(only);
    controls();
    return true;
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
    idle.setTimerType(Qt::PreciseTimer);
    qApp->installEventFilter(this);
    connect(&idle, &QTimer::timeout, this, [this] { seal(); });
    resize(760, 480);
    worker->moveToThread(&thread);
    connect(&thread, &QThread::finished, worker, &QObject::deleteLater);
    thread.start();
    auto root = new QVBoxLayout(this);
    root->setSpacing(0);
    root->setContentsMargins(0,0,0,0);

    heading = new smallthingz::Panel(smallthingz::Surface::Side,nullptr,QBoxLayout::LeftToRight);
    auto bar = heading->box();
    bar->setContentsMargins(14,8,14,8);
    bar->setSpacing(10);
    vaultName.setText("MyPass");
    auto nameFont = font(); nameFont.setBold(true);
    nameFont.setPointSizeF(nameFont.pointSizeF()*1.4);
    vaultName.setFont(nameFont);
    vaultName.setSizePolicy(QSizePolicy::Ignored,QSizePolicy::Preferred);
    auto brand = new QLabel;
    brand->setPixmap(glyph("vault").pixmap(24));
    bar->addWidget(brand);
    bar->addWidget(&vaultName,1);
    bar->addWidget(&tabs);
    bar->addWidget(&kinds);
    symbol(lock,"system-lock-screen","Lock vault");
    lock.setFixedWidth(32);
    lock.setToolTip("Lock vault (Ctrl+L)");
    settings = new smallthingz::IconButton("Settings","preferences-system",QStyle::SP_FileDialogDetailedView);
    settings->setObjectName("vaultSettings");
    auto vaultMenu = new QMenu(settings);
    resume = vaultMenu->addAction("Resume after closing");
    resume->setCheckable(true);
    resume->setChecked(QSettings("ItsMeSamey","MyPass").value("resume/" + stayKey(),true).toBool());
    stay = vaultMenu->addAction("Stay unlocked until I lock");
    stay->setCheckable(true);
    stay->setChecked(QSettings("ItsMeSamey","MyPass").value(stayKey(),false).toBool());
    sync = vaultMenu->addAction("Sync with MySync");
    sync->setCheckable(true);
    sync->setObjectName("syncPasswords");
    vaultMenu->addSeparator();
    auto createVault = vaultMenu->addAction("Create another vault");
    createVault->setObjectName("anotherVault");
    connect(createVault,&QAction::triggered,this,[this]{
      if (active && !busy && anotherVault) { createAfterLock = true; seal(); }
    });
    stay->setEnabled(resume->isChecked());
    connect(resume,&QAction::triggered,this,[this](bool on){
      // When re-enabling resume, first ensure a previous failed retirement
      // has not left a reusable reference. A new password unlock will save it.
      const bool retired=cache.forget();
      if (!retired || !saveResumePolicy(on,false)) {
        setResumeUnavailable(retired);
      } else {
        stay->setChecked(false);
        stay->setEnabled(on);
        keep=false;
        sessionWarning.clear();
        status.setText(currentStatus());
      }
      refreshIdle(bootMs());
    });
    connect(stay,&QAction::triggered,this,[this](bool on){
      const auto result=changeStay(cache,on,hourMs / 1000);
      if (!result.resume) setResumeUnavailable(result.retired);
      else if (!saveResumePolicy(true,result.keep)) setResumeUnavailable(cache.forget());
      else {
        keep=result.keep;
        sessionWarning.clear();
        status.setText(currentStatus());
      }
      renewedAt=bootMs();
      refreshIdle(renewedAt);
    });
    connect(sync,&QAction::triggered,this,[this](bool on){ changeSync(on); });
    smallthingz::compact(*vaultMenu);
    settings->setMenu(vaultMenu);
    settings->setPopupMode(QToolButton::InstantPopup);
    bar->addWidget(settings);
    bar->addWidget(&lock);
    heading->setObjectName("vaultHeader");
    root->addWidget(heading);
    tabs.addTab(glyph("view-grid"),"All items");
    tabs.addTab(glyph("edit-delete"),"Trash");
    tabs.setShape(QTabBar::RoundedNorth);
    kinds.addItems({"All types", "Logins", "Secure notes", "Cards", "Identities", "Authenticators", "SSH keys", "Bank accounts", "Driver licences", "Passports"});
    kinds.setObjectName("types");
    tree.setHeaderLabels({"Item", "Type", "Username"});
    tree.setRootIsDecorated(false);
    tree.setItemDelegate(new smallthingz::SummaryDelegate(&tree));
    tree.setMouseTracking(true);
    tree.setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    tree.setSelectionBehavior(QAbstractItemView::SelectRows);
    tree.setUniformRowHeights(true);
    tree.setAccessibleName("Vault entries");
    search.setObjectName("searchVault");
    search.setClearButtonEnabled(true);
    search.addAction(glyph("edit-find"),QLineEdit::LeadingPosition);
    search.setToolTip("Search vault (Ctrl+F)");
    search.setPlaceholderText("Search vault");
    search.setAccessibleName("Search vault");
    addEye(password);
    addEye(confirmation);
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
    auto gate = gatePanel.box();
    gate->setContentsMargins(16,12,16,12);
    gate->setSpacing(0);
    auto form = new smallthingz::Panel(smallthingz::Surface::Side);
    const int unit = fontMetrics().height();
    form->setMinimumWidth(qBound(320,unit*26,400));
    form->setMaximumWidth(460);
    auto formLayout = gateForm = new QVBoxLayout;
    form->box()->setContentsMargins(0,0,0,0);
    form->box()->addLayout(formLayout);
    formLayout->setContentsMargins(22,20,22,20);
    formLayout->setSpacing(10);
    for (QWidget *control : QList<QWidget *>{&enter,&password,&confirmation,&lock,&search,&kinds})
      control->setMinimumHeight(unit+16);
    auto mark=new QLabel;
    mark->setPixmap(glyph("vault").pixmap(56));
    auto appName=new QLabel("MyPass");
    auto brandFont=font();brandFont.setBold(true);brandFont.setPointSizeF(font().pointSizeF()*1.85);
    appName->setFont(brandFont);
    gate->addStretch();
    gate->addWidget(mark,0,Qt::AlignCenter);
    gate->addSpacing(6);
    gate->addWidget(appName,0,Qt::AlignCenter);
    gate->addSpacing(18);
    password.setTextMargins(6,0,6,0);
    confirmation.setTextMargins(6,0,6,0);
    enter.setDefault(true);
    enter.setProperty("smallthingzPrimary",true);
    enter.setMinimumHeight(fontMetrics().height()+18);


    gateTitle.setAlignment(Qt::AlignCenter);
    auto titleFont = gateTitle.font(); titleFont.setPointSizeF(titleFont.pointSizeF()*1.22);
    titleFont.setBold(true); gateTitle.setFont(titleFont);
    formLayout->addWidget(&gateTitle);
    progress.setRange(0,0);
    progress.setFixedHeight(3);
    progress.setTextVisible(false);
    progress.setAccessibleName("Opening vault");
    formLayout->addWidget(&progress);
    formLayout->addSpacing(1);
    formLayout->addWidget(&password);
    formLayout->addWidget(&confirmation);
    formLayout->addWidget(&enter);
    gate->addWidget(form, 0, Qt::AlignHCenter);
    gate->addStretch();
    root->addWidget(&gatePanel, 1);
    auto layout = new QHBoxLayout(&vaultPanel);
    layout->setSpacing(0);
    layout->setContentsMargins(0,0,0,0);
    auto page = new smallthingz::Panel(smallthingz::Surface::Content);
    navigation = new QListWidget;
    navigation->setObjectName("vaultNavigation");
    navigation->setAccessibleName("Item type");
    smallthingz::compact(*navigation);
    navigation->setFrameShape(QFrame::NoFrame);
    navigation->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    navigation->setIconSize(QSize(17,17));
    navigation->setFixedWidth(qMax(155,fontMetrics().horizontalAdvance("Authenticators")+64));
    for(int n=0;n<kinds.count();++n) {
      const auto icon=glyph(typeSymbol(n));
      auto row=new QListWidgetItem(icon,kinds.itemText(n),navigation);
      row->setSizeHint(QSize(1,unit+21));
      kinds.setItemIcon(n,icon);
    }
    navigation->setCurrentRow(0);
    connect(navigation,&QListWidget::currentRowChanged,&kinds,&QComboBox::setCurrentIndex);
    connect(&kinds,&QComboBox::currentIndexChanged,navigation,[this](int i){navigation->setCurrentRow(i);});
    auto sidebar=new smallthingz::Panel(smallthingz::Surface::Side);
    sidebar->box()->setContentsMargins(8,12,8,12);
    navigation->viewport()->setAutoFillBackground(false);
    sidebar->box()->addWidget(navigation);
    layout->addWidget(sidebar);
    layout->addWidget(page,1);
    rail=sidebar;
    auto listLayout = page->box();
    listLayout->setContentsMargins(16,12,16,12);
    listLayout->setSpacing(10);
    auto offer = new smallthingz::Panel(smallthingz::Surface::Side,nullptr,QBoxLayout::LeftToRight);
    browserBar=offer;
    browserSite.setTextFormat(Qt::PlainText);
    browserSite.setWordWrap(true);
    browserSite.setTextInteractionFlags(Qt::NoTextInteraction);
    offer->box()->addWidget(&browserSite,1);
    fillLogin.setObjectName("browserFill");
    fillLogin.setProperty("smallthingzPrimary",true);
    fillLogin.setMinimumHeight(unit+16);
    fillLogin.setAutoDefault(false);
    offer->box()->addWidget(&fillLogin);
    auto cancel = new QPushButton("Cancel");
    cancel->setObjectName("cancelBrowser");
    offer->box()->addWidget(cancel);
    listLayout->addWidget(offer);
    connect(cancel,&QPushButton::clicked,this,[this]{ finishBrowser(nullptr); });
    connect(&fillLogin,&QPushButton::clicked,this,[this]{
      if (isActiveWindow() && !QApplication::activeModalWidget() && fillable())
        readSelected(ReadIntent::Browser);
    });
    kinds.setAccessibleName("Filter by item type");
    centerSpace = new QSpacerItem(0,0);
    listLayout->addItem(centerSpace);
    emptyMark=new QLabel;
    emptyTitle=new QLabel;
    emptyTitle->setFont(titleFont);
    listLayout->addWidget(emptyMark,0,Qt::AlignCenter);
    listLayout->addWidget(emptyTitle,0,Qt::AlignCenter);
    auto actions = creationRow = new QHBoxLayout;
    actions->addStretch();
    actions->addWidget(&search,1);
    addLogin.setText("New login");
    addLogin.setFixedWidth(qMax(116,addLogin.fontMetrics().horizontalAdvance(addLogin.text())+40));
    addLogin.setMinimumHeight(unit+16);
    addLogin.setShortcut(QKeySequence::New);
    addLogin.setToolTip("New login (Ctrl+N)");
    addLogin.setProperty("smallthingzPrimary",true);
    actions->addWidget(&addLogin);
    symbol(add,"document-new","New secure note");
    add.setFixedSize(32,unit+16);
    actions->addWidget(&add);
    otherTypes=new smallthingz::IconButton("More item types","list-add",QStyle::SP_FileIcon);
    auto menu=new QMenu(otherTypes);
    for(auto *b:{&addCard,&addIdentity,&addTotp}) {
      b->setParent(&vaultPanel);
      b->hide();
      menu->addAction(b->text(),b,&QPushButton::click);
    }
    otherTypes->setMenu(menu);
    otherTypes->setPopupMode(QToolButton::InstantPopup);
    actions->addWidget(otherTypes);
    actions->addStretch();
    listLayout->addLayout(actions);
    entries = new QSplitter;
    entries->setChildrenCollapsible(false);
    entries->setHandleWidth(8);
    auto detail = new smallthingz::Panel(smallthingz::Surface::Side);
    auto detailLayout = detail->box();
    detailLayout->setContentsMargins(14,14,14,14);
    detailLayout->setSpacing(8);
    detailMark=new QLabel;
    auto head=new QHBoxLayout;
    head->addWidget(detailMark);
    head->addWidget(&detailTitle,1);
    head->addWidget(&edit);head->addWidget(&replaceSeed);head->addWidget(&move);
    detailLayout->addLayout(head);
    for (auto *label : {&detailTitle,&detailInfo,&revealed,&codeTime,&loginUser,&loginSite}) {
      label->setTextFormat(Qt::PlainText); label->setWordWrap(true);
      label->setTextInteractionFlags(Qt::NoTextInteraction);
      label->setMinimumWidth(0);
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
    symbol(edit,"document-edit","Edit entry");
    symbol(reveal,"view-reveal","Reveal password");
    symbol(copy,"edit-copy","Copy password");
    symbol(showCode,"view-reveal","Show one-time code");
    symbol(copyCode,"edit-copy","Copy one-time code");
    symbol(replaceSeed,"document-edit","Replace authenticator");
    for(auto *b:{&edit,&move,&copy,&reveal,&copyCode,&showCode,&replaceSeed})
      b->setFixedSize(30,30);
    loginFields=new QWidget;
    auto fields=new QVBoxLayout(loginFields);
    fields->setContentsMargins(0,4,0,4);
    fields->setSpacing(4);
    auto field=[&](QString caption,QLabel &value) {
      auto panel=new smallthingz::Panel(smallthingz::Surface::Content);
      auto row=panel->box();
      row->setDirection(QBoxLayout::LeftToRight);
      row->setContentsMargins(9,8,6,8);
      auto pair=new QVBoxLayout;
      pair->setSpacing(2);
      auto label=new QLabel(caption);
      auto emphasis=font();emphasis.setBold(true);
      value.setFont(emphasis);
      value.setAccessibleName(caption);
      pair->addWidget(label);
      pair->addWidget(&value);
      if (&value == &masked) passwordSlot = pair;
      row->addLayout(pair,1);
      fields->addWidget(panel);
      return row;
    };
    copyUser=new smallthingz::IconButton("Copy username","edit-copy",QStyle::SP_FileIcon);
    copyUser->setObjectName("copyUsername");
    field("Username",loginUser)->addWidget(copyUser);
    connect(copyUser,&QToolButton::clicked,this,[this]{
      const int i=index();
      if (i>=0 && i<rows.size() && selectedRef(rows[i].ref) && isActiveWindow() &&
          rows[i].kind==1 && !rows[i].username.isEmpty())
        ClipboardLease::instance().publish(rows[i].username);
    });
    auto secret=field("Password",masked);
    secret->addWidget(&reveal);
    secret->addWidget(&copy);
    field("Website",loginSite);
    detailLayout->addWidget(loginFields);
    supplementalPanel=new QWidget;
    auto extraFields=new QVBoxLayout(supplementalPanel);
    extraFields->setContentsMargins(0,4,0,4);extraFields->setSpacing(4);
    const QStringList captions{"Cardholder","Card number","Expiry","Security code","Full name","Email","Phone","Address"};
    for(quint8 id=1;id<=8;++id) {
      const quint8 kind=id<=4?3:4;
      auto panel=new smallthingz::Panel(smallthingz::Surface::Content);
      auto row=panel->box();row->setDirection(QBoxLayout::LeftToRight);row->setContentsMargins(9,8,6,8);
      auto pair=new QVBoxLayout;pair->setSpacing(2);
      auto label=new QLabel(captions.at(id-1));
      auto value=new QLabel("••••••••");value->setTextFormat(Qt::PlainText);value->setWordWrap(true);
      value->setTextInteractionFlags(Qt::NoTextInteraction);value->setAccessibleName(captions.at(id-1));
      value->setObjectName("supplementalValue"+QString::number(id));value->setMinimumWidth(0);
      pair->addWidget(label);pair->addWidget(value);row->addLayout(pair,1);
      auto show=new QPushButton;auto copyField=new QPushButton;
      symbol(*show,"view-reveal","Reveal "+captions.at(id-1));symbol(*copyField,"edit-copy","Copy "+captions.at(id-1));
      show->setObjectName("supplementalReveal"+QString::number(id));copyField->setObjectName("supplementalCopy"+QString::number(id));
      show->setFixedSize(30,30);copyField->setFixedSize(30,30);
      row->addWidget(show);row->addWidget(copyField);extraFields->addWidget(panel);
      supplementalRows.append(SupplementalRow{kind,id,panel,value,show,copyField});
      connect(show,&QPushButton::clicked,this,[this,kind,id]{requestSupplemental(kind,id,false);});
      connect(copyField,&QPushButton::clicked,this,[this,kind,id]{requestSupplemental(kind,id,true);});
    }
    supplementalPanel->hide();detailLayout->addWidget(supplementalPanel);
    detailLayout->addWidget(&detailInfo);
    codeSlot = detailLayout;
    detailLayout->addWidget(&revealed);
    revealed.setFont(titleFont);
    detailLayout->addWidget(&codeTime);
    auto tools=new QHBoxLayout;
    for(auto *b:{&view,&showCode,&copyCode}) tools->addWidget(b);
    tools->addStretch();
    detailLayout->addLayout(tools);
    detailLayout->addStretch();
    detailPane = new QScrollArea;
    detailPane->setWidgetResizable(true);
    detailPane->setMinimumWidth(230);
    detailPane->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    detailPane->setFrameShape(QFrame::NoFrame);
    smallthingz::useSlimBars(*detailPane,"detail");
    detailPane->setWidget(detail);
    tree.setFrameShape(QFrame::NoFrame);
    tree.viewport()->setAutoFillBackground(false);
    entries->addWidget(&tree);
    entries->addWidget(detailPane);
    entries->setSizes({360,350});
    entries->setStretchFactor(0,1);
    entries->setStretchFactor(1,2);
    listLayout->addWidget(entries,1);
    bottomSpace = new QSpacerItem(0,0);
    listLayout->addItem(bottomSpace);
    // Keep the toolbar, navigation and details on the same column grid.
    vaultPanel.setObjectName("vaultBody");
    root->addWidget(&vaultPanel,1);
    root->addWidget(&resolve);
    status.setText(
        unsafe ? "Unsafe or incomplete vault storage. Access disabled."
        : requiresUnlock ? ""
                         : "");
    status.setWordWrap(true);
    status.setTextFormat(Qt::PlainText);
    root->addWidget(&status);

    connect(&enter, &QPushButton::clicked, this, [this] {
      const bool unlock = created || requiresUnlock;
      const bool match =
          !incoming.isEmpty() || unlock || !directory || confirmation.text() == password.text();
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
      restoreSelection = {};
      finishBrowser(nullptr);
      if (active && !busy && !recovering())
        reload(false);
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
  bool fixtureIdle() {
    lockAt = bootMs() + 60000;
    QEvent foreground(QEvent::WindowActivate);
    eventFilter(window(), &foreground);
    if (lockAt - bootMs() < hourMs - 1000) return false;
    lockAt = bootMs();
    return eventFilter(window(), &foreground) && !active && !idle.isActive();
  }
  static void fixtureUseInstalledCommand(){fixtureInstalledCommand=true;}
  void fixtureHelperDir(const QString &dir) { helperDir = dir; }
  bool fixtureSyncDeferred() const { return pendingSync && !syncWake.isActive(); }
  Ref fixtureSelected() const {
    const auto i = index();
    return i >= 0 && i < rows.size() ? rows.at(i).ref : Ref{};
  }
  // Only the isolated linked fixture supplies literal delayed replies. The
  // real native request remains exercised separately by the product test.
  void fixtureReceiveTotp(bool clipboard, const TotpWindow &window, QByteArray digits,
                          bool admissionExpired=false) {
    const Ref selected=fixtureSelected();
    if (!selectedRef(selected) || rows.at(index()).kind!=5) return;
    hideReveal();
    intent=clipboard ? ReadIntent::Copy : ReadIntent::View;
    codeIntentEpoch=revealEpoch;
    Answer a;
    a.status=MYPASS_OK; a.deadline=mypass_local_v2_now_ms()+(admissionExpired ? 0 : 60000);
    a.readItem=selected.id; a.readRevision=selected.revision;
    a.totpWallAtCopy=window.wallAtCopy; a.totpBootAtCopy=window.bootAtCopy;
    a.payload.bytes.resize(17);
    qToLittleEndian<quint64>(window.start,a.payload.bytes.data());
    qToLittleEndian<quint64>(window.end,a.payload.bytes.data()+8);
    a.payload.bytes[16]=char(digits.size());
    a.payload.bytes.append(digits);
    wipe(digits);
    receive(MYPASS_TOTP_CODE,a);
  }
  // Feed an old owned UI reference into the actual normal native request
  // path; the purpose is to test its terminal refresh, not bypass it in UI.
  void fixtureOldItem(int op,const Ref &old) {
    if (op != MYPASS_READ_LOCAL && op != MYPASS_DELETE) return;
    if (op == MYPASS_READ_LOCAL) intent=ReadIntent::Copy;
    request(op,reference(old));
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
