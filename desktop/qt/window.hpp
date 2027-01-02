#pragma once
#include "vault_dir.hpp"
#include "barcode.hpp"
#include "favicon.hpp"
#include "browser_request.hpp"
#include "session_key.hpp"
#include "locked_password.hpp"
#include "locked_display.hpp"
#include "session_policy.hpp"
#include <QtWidgets>
#ifdef MYPASS_TEST_BOOT_ORDER
#include <QSemaphore>
#endif
#if defined(MYPASS_MYSYNC_API) && !defined(MYPASS_TEST_HARNESS)
#include <mysync.h>
#endif
#include <QDate>
#include <QJsonArray>
#include <QFileSystemWatcher>
#include <arpa/inet.h>
#include <QLibrary>
#include <QSaveFile>
#include <algorithm>
#include <string_view>
#include <vector>
#include <memory>
#include <functional>
#include <optional>
#ifdef MYPASS_TEST_HARNESS
#include <cstdio>
#endif
#include "desktop_style.hpp"
#include <smallthingz/widgets.hpp>
#include <smallthingz/passive_top_edge_progress.hpp>
#include <smallthingz/stable_status_label.hpp>
#include <QRandomGenerator>
#include "generator_settings.hpp"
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
template<class C>
bool startsWith(std::basic_string_view<C> text,std::basic_string_view<C> needle) {
  return text.size()>=needle.size() && text.compare(0,needle.size(),needle)==0;
}
// One edit (including adjacent transposition) in any substring. A typo
// cannot turn a two-letter query into a match for almost every entry.
// We cap fuzzy query length; normal literal search is never limited.
template<class C>
bool typoSubstring(std::basic_string_view<C> text, std::basic_string_view<C> needle) {
  if (needle.size()<3 || needle.size()>128 || text.size()+1<needle.size()) return false;
  const auto n=needle.size();
  for (size_t start=0; start+n-1<=text.size(); ++start) {
    // A single edit must leave at least one of the first two query
    // characters in the first two candidate positions (including a swap).
    if(text[start]!=needle[0] && text[start]!=needle[1] &&
       text[start+1]!=needle[0] && text[start+1]!=needle[1]) continue;
    const auto tail=text.substr(start);
    size_t i=0;
    while(i<n && i<tail.size() && tail[i]==needle[i]) ++i;
    if(i==n) return true;
    // Missing last query character is also one deletion.
    const auto rest=needle.substr(i);
    const auto candidate=tail.substr(i);
    if(startsWith(candidate,rest.substr(1))) return true;
    if(candidate.empty()) continue;
    if(startsWith(candidate.substr(1),rest.substr(1))) return true;
    if(startsWith(candidate.substr(1),rest)) return true;
    if(rest.size()>=2 && candidate.size()>=2 &&
       candidate[0]==rest[1] && candidate[1]==rest[0] &&
       startsWith(candidate.substr(2),rest.substr(2))) return true;
  }
  return false;
}
template<class C>
int searchRank(std::basic_string_view<C> text, std::basic_string_view<C> needle, bool fuzzy, int best=4) {
  if(text==needle) return 0;
  if(best>1 && startsWith(text,needle)) return 1;
  if(best>2 && text.find(needle)!=std::basic_string_view<C>::npos) return 2;
  return best>3 && fuzzy && typoSubstring(text,needle) ? 3 : best;
}

inline QStringList loginHosts(const QString &origin) {
  QStringList hosts;
  for (auto raw:origin.split(QLatin1Char('\n'),Qt::SkipEmptyParts)) {
    raw=raw.trimmed();
    if (raw.isEmpty()) continue;
    const QUrl url(raw.contains("://") ? raw : "https://"+raw,QUrl::StrictMode);
    if (!url.isValid() || !url.userInfo().isEmpty() ||
        (url.scheme()!="http" && url.scheme()!="https")) continue;
    auto host=url.host(QUrl::EncodeUnicode);
    if (host.endsWith('.')) host.chop(1);
    if (!host.isEmpty() && !hosts.contains(host)) hosts.append(host);
  }
  return hosts;
}
inline QString loginLabel(const QString &host,const QString &user) {
  return !host.isEmpty()?host:!user.isEmpty()?user:QStringLiteral("Login");
}
inline QString loginDisplay(const QString &origin,const QString &user) {
  return loginLabel(loginHosts(origin).value(0),user);
}
// The normal Qt view may advance the cursor on Space when focus has created
// a current row but no selection. Credential approval must select that exact
// focused row, not silently choose a different credential.
class LoginChoiceList final : public QListWidget {
 protected:
  void keyPressEvent(QKeyEvent *event) override {
    if(event->key()==Qt::Key_Space&&event->modifiers()==Qt::NoModifier){
      if(auto *item=currentItem())setCurrentItem(item,QItemSelectionModel::ClearAndSelect);
      event->accept();return;
    }
    QListWidget::keyPressEvent(event);
  }
  void keyReleaseEvent(QKeyEvent *event) override {
    if(event->key()==Qt::Key_Space&&event->modifiers()==Qt::NoModifier){event->accept();return;}
    QListWidget::keyReleaseEvent(event);
  }
};
// Focus may establish a current row without the user selecting it.
inline QListWidgetItem *selectedLoginChoice(QListWidget &choices) {
  auto *item=choices.currentItem();
  return item&&item->isSelected()?item:nullptr;
}
inline std::u16string foldSearch(const QString &text) { return text.toUpper().toLower().toStdU16String(); }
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
  QString title, origin, username, password, notes, setup;
  bool hasTotp=false, writeNotes=false, writeSetup=false;
  LoginData() = default;
  LoginData(const LoginData &) = delete;
  LoginData &operator=(const LoginData &) = delete;
  LoginData &operator=(LoginData &&) = default;
  ~LoginData() {
    for (auto *field : {&title, &origin, &username, &password, &notes, &setup})
      wipeText(*field);
  }
  bool same(const LoginData &other) const {
    return title == other.title && origin == other.origin &&
           username == other.username && password == other.password &&
           notes == other.notes && !writeSetup;
  }
  bool valid() const {
    auto fits = [](const QString &s, qsizetype limit) {
      Buffer b;
      b.bytes = s.toUtf8();
      return b.bytes.size() <= limit;
    };
    return !title.trimmed().isEmpty() && !password.isEmpty() &&
           fits(title, 512) && fits(origin, 2048) && fits(username, 1024) &&
           fits(password, 4096) && fits(notes,65536) && fits(setup,8192);
  }
  bool decode(const QJsonObject &value) {
    const auto note=value.value("notes"), linked=value.value("has_totp");
    if (value.size()!=4+int(!note.isUndefined())+int(!linked.isUndefined()) ||
        !value.value("title").isString() || !value.value("origin").isString() ||
        !value.value("username").isString() || !value.value("password").isString() ||
        !(note.isUndefined() || note.isString()) || !(linked.isUndefined() || linked.isBool())) return false;
    title=value.value("title").toString();
    origin=value.value("origin").toString();
    username=value.value("username").toString();
    password=value.value("password").toString();
    notes=note.toString();
    hasTotp=linked.toBool();
    return valid();
  }
  QByteArray encoded() const {
    QJsonObject login{{"title", title}, {"origin", origin}, {"username", username}, {"password", password}};
    if (writeNotes) login.insert("notes",notes);
    if (writeSetup) login.insert("totp",setup);
    return QJsonDocument(QJsonObject{{"login",login}}).toJson(QJsonDocument::Compact);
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
      (!(expected && seed.isEmpty()) && !canonicalSeed(seed)) || algorithm < 1 || algorithm > 3 ||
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
  SupplementalData &operator=(SupplementalData &&) = default;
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
  void expireForHibernate(){expire();}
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
  QTimer codeTimer, syncWake, syncRetry, iconRefresh;
  SessionKey cache;
  bool bootGatePending=false,bootGateInput=false;
#ifdef MYPASS_TEST_BOOT_ORDER
  std::function<void(Id)> fixtureBeforeBootAdmission;
  Id fixtureBootOrigin{};
  bool fixtureBootGrant=false;
#endif
  bool bootResumeEnabled() const {
#if defined(MYPASS_TEST_BOOT_ORDER)
    return true; // only dedicated noninstalled mapped-root actual fixture
#elif defined(MYPASS_TEST_HARNESS)||defined(MYPASS_TEST_ENDPOINT)
    // Existing isolated UI fixtures deliberately do not talk to the host
    // root helper. Product and dedicated installed-binary tests always do.
    return false;
#else
    return true;
#endif
  }
  bool eventFilter(QObject *target, QEvent *event) override {
    if(bootGatePending&&event->spontaneous()&&target->isWidgetType()&&
       static_cast<QWidget*>(target)->window()==window()&&
       (event->type()==QEvent::MouseButtonPress||event->type()==QEvent::TouchBegin||
        event->type()==QEvent::KeyPress||event->type()==QEvent::Wheel))
      bootGateInput=true;

    if (target==tree.viewport() && event->type()==QEvent::Hide) {
      iconRefresh.stop();mp::pauseFavicons(&tree);
    }
    if (active && target==tree.viewport() && (event->type()==QEvent::Resize || event->type()==QEvent::Show)) {
      if (emptyTitle && !emptyTitle->isHidden()) layoutEmptyList();
      scheduleIconRefresh();
    }
    if (target==detailStack && detailStack && detailHeader && (event->type()==QEvent::Resize ||
        event->type()==QEvent::Show || event->type()==QEvent::Hide)) {
      detailHeader->columnWidth=event->type()==QEvent::Hide || !threeColumns() ? 0 : detailStack->width()+16;
      detailHeader->updateGeometry();
    }
    if(active&&initialOpen!=Id{}&&!connectorNavigation&&(event->type()==QEvent::WindowActivate||event->type()==QEvent::ApplicationActivate))
      QTimer::singleShot(0,this,[this]{restoreOpenIfReady();});
    if((initialOpen!=Id{}||deferredOpen)&&rememberingAllowed()&&(target==&tree||target==tree.viewport())){
      bool navigate=event->type()==QEvent::MouseButtonPress||event->type()==QEvent::TouchBegin;
      if(event->type()==QEvent::KeyPress){
        const auto *key=static_cast<const QKeyEvent*>(event);
        if(!(key->modifiers()&(Qt::ControlModifier|Qt::AltModifier|Qt::MetaModifier))){
          switch(key->key()){
          case Qt::Key_Up:case Qt::Key_Down:case Qt::Key_Left:case Qt::Key_Right:
          case Qt::Key_Home:case Qt::Key_End:case Qt::Key_PageUp:case Qt::Key_PageDown:
          case Qt::Key_Space:case Qt::Key_Return:case Qt::Key_Enter:case Qt::Key_Escape:
            navigate=true;break;
          default:navigate=!key->text().isEmpty();break;
          }
        }
      }
      // Lock/relock and unrelated shortcuts retire only live presentation,
      // never the last deliberately open record.
      if(navigate)userClosedOpenItem();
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
  QString syncWarning, sessionWarning, importNotice;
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
    const auto warning=withRetirementWarning(linkWarning.isEmpty()?syncWarning:linkWarning,sessionWarning);
    return withRetirementWarning(importNotice,warning);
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
      pendingSync=false; syncWake.stop(); syncRetry.stop();
      const auto old=changes.files()+changes.directories();
      if (!old.isEmpty()) changes.removePaths(old);
    }
  }
  void setResumeUnavailable(bool retired) {
    sessionWarning=retired
      ? QStringLiteral("Boot-session save not confirmed.")
      : QStringLiteral("Boot-session revocation could not be confirmed.");
    status.setStatusMessage(sessionWarning);
  }
  TotpWindow codeWindow;
  quint64 revealEpoch=0, codeIntentEpoch=0;
  std::atomic_bool stop{false};
  quint64 generation = 0;
  bool gateAuthenticationInFlight=false;  // GUI-owned original accepted unlock/create.
#ifdef MYPASS_TEST_HARNESS
  int fixtureLastGateStatus=MYPASS_PENDING;
  bool fixtureLastGateSubmitRejected=false;
#endif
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
  QList<Row> rows, loadingRows;
  Id restoreSelection{};
  // Last-open is device-local metadata, not a stored revision or secret.
  // Only a successfully authenticated creation identity admits this key.
  QString openItemKey;
  Id rememberedOpen{},initialOpen{};
  bool connectorNavigation=false,deferredOpen=false;
  void rememberOpen(Id item) {
    if(openItemKey.isEmpty()||item==rememberedOpen)return;
    QSettings prefs("ItsMeSamey","MyPass");
    if(item==Id{})prefs.remove(openItemKey);
    else prefs.setValue(openItemKey,QByteArray(reinterpret_cast<const char*>(item.data()),16));
    prefs.sync();if(prefs.status()==QSettings::NoError)rememberedOpen=item;
  }
  void beginOpenMemory(Id creation) {
    openItemKey.clear();rememberedOpen=initialOpen={};deferredOpen=false;
    if(creation==Id{})return;
    openItemKey="open-item/"+stayKey()+"/"+QString::fromLatin1(QByteArray(reinterpret_cast<const char*>(creation.data()),16).toHex());
    const auto raw=QSettings("ItsMeSamey","MyPass").value(openItemKey);
    if(raw.typeId()!=QMetaType::QByteArray)return;
    const auto bytes=raw.toByteArray();if(bytes.size()!=16)return;
    memcpy(rememberedOpen.data(),bytes.constData(),16);
    if(connectorNavigation)deferredOpen=rememberedOpen!=Id{};
    else initialOpen=rememberedOpen;
  }
  bool rememberingAllowed() const {
    return active&&!stop&&!failed&&!recovering()&&!connectorNavigation&&!browserReply&&!nativeFillReply&&!passkeyReply&&!sshReply&&!reviewing();
  }
  void userClosedOpenItem() {
    if(!rememberingAllowed())return;
    initialOpen={};deferredOpen=false;rememberOpen({});
  }
  void rememberCurrentOpen() {
    if(!rememberingAllowed()||editor||deferredOpen)return;
    if(!threeColumns()&&!compactDetail)return;
    const int i=index();auto *selected=tree.currentItem();
    if(initialOpen!=Id{}&&(!selected||!selected->isSelected()))return;
    initialOpen={};deferredOpen=false;
    if(!selected||inTrash||i<0||i>=rows.size()||rows.at(i).trashed||rows.at(i).conflict||tree.selectedItems().size()>1){rememberOpen({});return;}
    // Qt can announce a current-row change before selection settles.
    // Never write a transient empty pointer during a normal row click.
    if(selected->isSelected())rememberOpen(rows.at(i).ref.id);
  }
  bool categoryContains(const Row &r,int category,quint64 cutoff) const {
    return category==trashType ? (r.trashed && (r.conflict || r.deleted>=cutoff)) : !r.trashed && (category==archiveType ? r.archived :
      !r.archived && (category==0 || (category==5 && r.hasTotp) || (category==filesType ? r.hasFiles :
      category==barcodeType ? isBarcode(r) : categoryIndex(r.kind)==category)));
  }
  void selectOpenCategory(int category) {
    QSignalBlocker categorySignal(&kinds),sidebar(navigation);
    kinds.setCurrentIndex(category);navigation->setCurrentRow(category);inTrash=category==trashType;
    QSettings("ItsMeSamey","MyPass").setValue("section/"+stayKey(),kinds.itemText(category));
  }
  Id takeInitialOpen() {
    if(!rememberingAllowed()||inTrash||initialOpen==Id{}||!isVisible()||!isActiveWindow())return {};
    if(editor){initialOpen={};deferredOpen=false;return {};}
    const auto item=std::exchange(initialOpen,Id{});
    auto found=std::find_if(rows.cbegin(),rows.cend(),[&](const Row &r){return r.ref.id==item&&!r.trashed&&!r.conflict;});
    if(found==rows.cend()){rememberOpen({});return {};}
    if(!categoryContains(*found,kinds.currentIndex(),0))selectOpenCategory(found->archived?archiveType:0);
    compactDetail=true;return item;
  }
  void restoreOpenIfReady() {
    if(!rememberingAllowed()||busy||refreshingList||editor||inTrash||initialOpen==Id{}||!isVisible()||!isActiveWindow())return;
    const auto item=takeInitialOpen();if(item==Id{})return;
    filter(item,true);if(tree.currentItem())tree.scrollToItem(tree.currentItem(),QAbstractItemView::PositionAtCenter);
  }
  void verifyRememberedLive() {
    // A partial/in-flight preview is never evidence that an item vanished.
    if(!active||inTrash||refreshingList||recovering()||rememberedOpen==Id{})return;
    if(std::none_of(rows.cbegin(),rows.cend(),[this](const Row &r){return r.ref.id==rememberedOpen&&!r.trashed&&!r.conflict;})){
      initialOpen={};deferredOpen=false;rememberOpen({});
    }
  }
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
  std::atomic_bool cancelRegistration{false};
  QPointer<QDialog> passkeyDialog;
  std::optional<BrowserFillRequest> nativeFillRequest;
  std::function<void(const QByteArray*)> nativeFillReply;
  QPointer<QDialog> nativeFillDialog;
  QAction *sshAgent=nullptr;
  QPointer<QDialog> sshPrompt;
  std::function<void(const QByteArray*)> sshReply;
  QByteArray sshPublic;
  Buffer sshData;
  quint32 sshFlags=0;
  qint64 sshPid=0;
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
  QScrollArea *gateScroll = nullptr;
  smallthingz::Panel *heading=nullptr, *brandHeader=nullptr;
  QLabel *brandTitle=nullptr, *listTitle=nullptr;
  // Match the splitter without imposing a fixed minimum when the window shrinks.
  struct DetailHeader final : smallthingz::Panel {
    DetailHeader() : Panel(smallthingz::Surface::Side,nullptr,QBoxLayout::LeftToRight) {}
    int columnWidth=0;
    QSize sizeHint() const override {
      auto hint=Panel::sizeHint();
      if (columnWidth) hint.setWidth(columnWidth);
      return hint;
    }
  } *detailHeader=nullptr;
  QScrollArea *detailPane=nullptr;
  QListWidget *navigation=nullptr;
  QWidget *rail=nullptr, *loginFields=nullptr;
  QLabel *emptyTitle=nullptr, *emptyGlyph=nullptr, *detailMark=nullptr;
  void layoutEmptyList() {
    const auto bounds=tree.viewport()->rect();
    const int side=style()->pixelMetric(QStyle::PM_LargeIconSize,nullptr,this);
    const int gap=fontMetrics().height()/2;
    const int textHeight=qMax(emptyTitle->fontMetrics().height(),emptyTitle->heightForWidth(bounds.width()));
    const bool fits=side>0 && bounds.width()>=side && bounds.height()>=textHeight+side+3*gap;
    emptyGlyph->setVisible(fits);
    if (fits) {
      const QString symbol=search.text().trimmed().isEmpty()?typeSymbol(kinds.currentIndex()):QStringLiteral("edit-find");
      if (emptyGlyph->property("symbol").toString()!=symbol || emptyGlyph->height()!=side) {
        emptyGlyph->setProperty("symbol",symbol);
        emptyGlyph->setPixmap(glyph(symbol).pixmap(side));
      }
      emptyGlyph->setGeometry((bounds.width()-side)/2,(bounds.height()-textHeight-side-gap)/2,side,side);
    }
    emptyTitle->setGeometry(bounds.adjusted(0,fits?side+gap:0,0,0));
  }
  int visibleItems=0;
  QBoxLayout *passwordSlot{}, *codeSlot{};
  QLabel loginUser, loginSite, masked{"••••••••"}, loginNotes, codeCaption{"One-time code"};
  LockedDisplay linkedCode;
  smallthingz::IconButton *copyUser=nullptr;
  static int categoryIndex(int kind) {
    if(kind<6)return kind;
    if(kind<=9)return kind-5;
    return 2; // Additional imported record types keep their original fields.
  }
  static QString typeSymbol(int kind) {
    static const QStringList icons{"view-grid","dialog-password","document-properties","wallet","user-identity","clock","mail-attachment","view-barcode","archive-insert","edit-delete"};
    return icons.value(kind,"document-properties");
  }
  QIcon glyph(const QString &name) const {
    return smallthingz::systemIcon(*this,name,QStyle::SP_FileIcon);
  }
  // Only ASCII initials are cached, never a mapping of sites to items.
  QHash<QChar,QIcon> initials;
  QIcon loginIcon(const QString &host) {
    const int offset=host.startsWith("www.")?4:0;
    if (host.size()<=offset) return glyph(typeSymbol(1));
    const auto ch=host.at(offset).toUpper();
    if (!(ch>='A' && ch<='Z') && !(ch>='0' && ch<='9')) return glyph(typeSymbol(1));
    if (initials.contains(ch)) return initials.value(ch);
    QPixmap image(64,64);
    image.fill(Qt::transparent);
    QPainter painter(&image);
    painter.setRenderHint(QPainter::Antialiasing);
    painter.setPen(Qt::NoPen);
    painter.setBrush(palette().color(QPalette::AlternateBase));
    painter.drawRoundedRect(image.rect(),16,16);
    painter.setPen(palette().color(QPalette::Text));
    auto face=font();
    face.setPixelSize(40);
    face.setWeight(QFont::DemiBold);
    painter.setFont(face);
    painter.drawText(image.rect(),Qt::AlignCenter,QString(ch));
    painter.end();
    return initials.insert(ch,QIcon(image)).value();
  }
  QStackedWidget *detailStack=nullptr;
  QWidget *listPane=nullptr;
  QToolButton *backToList=nullptr;
  bool compactDetail=false;
  bool threeColumns() const {
    return navigation && width() >= navigation->width()+16+32+8+270+320;
  }
  void adapt() {
    if (!detailStack || !backToList) return;
    const bool wide=threeColumns();
    const int row=index();
    const bool hasDetail=active && row>=0 && row<rows.size();
    if (!hasDetail) compactDetail=false;
    auto form=native?static_cast<EditorPanel*>(native):static_cast<EditorPanel*>(draft);
    const bool editing=form&&detailStack->indexOf(form)>=0;
    const bool single=!wide && (compactDetail||editing);
    if(editing)detailStack->setCurrentWidget(form);
    else detailStack->setCurrentIndex(hasDetail ? 1 : 0);
    listPane->setVisible(!single);
    detailStack->setVisible(active && (wide || single));
    detailHeader->columnWidth=wide ? detailStack->width()+16 : 0;
    detailHeader->updateGeometry();
    backToList->setVisible(single&&!editing);
    const bool populated = active;
    rail->setVisible(populated && wide);
    const bool searching=!single && populated && !rows.isEmpty() && findButton->isChecked();
    brandTitle->setVisible(wide || recoveryOnly);
    brandHeader->setFixedWidth(wide || recoveryOnly ? navigation->width()+16 : 44);
    kinds.setVisible(populated && !wide && !single && !searching);
    listTitle->setVisible(populated && (wide || single) && !searching);
    listTitle->setText(kinds.currentText());
    search.setVisible(searching);
    vaultName.setVisible((active && wide) || recoveryOnly);
    // When the detail pane is hidden, reserve only the action buttons.
    // The splitter width from the previous layout must not squeeze the picker.
    detailHeader->setMaximumWidth(wide || recoveryOnly ? QWIDGETSIZE_MAX :
                                  detailHeader->box()->minimumSize().width());
  }
  void resizeEvent(QResizeEvent *e) override { QWidget::resizeEvent(e); adapt(); }
  QSplitter *entries=nullptr;
  QProgressBar progress, syncProgress;
  smallthingz::PassiveTopEdgeProgress *syncOverlay=nullptr,*gateOverlay=nullptr;
  smallthingz::IconButton *settings = nullptr;
  QAction *sync = nullptr, *syncNow = nullptr;
  QPushButton checkMySync{"Check MySync"};
  QPointer<QProcess> discovery;
  QString stayKey() const { return "stay/" + QString::fromLatin1(QCryptographicHash::hash(path,QCryptographicHash::Sha256).toHex()); }
  QVBoxLayout *gateForm = nullptr;
  QLabel vaultName, gateTitle, detailTitle, detailInfo, codeTime;
  LockedDisplay revealed;
  QComboBox kinds;
  QPushButton reveal{"Reveal password"}, copy{"Copy password"};
  QPushButton showCode{"Show one-time code"}, copyCode{"Copy one-time code"}, replaceSeed{"Edit authenticator…"};
  QByteArray revealLease;
  LockedPasswordEdit password, confirmation;
  QLineEdit search;
  smallthingz::IconButton *findButton=nullptr, *groupButton=nullptr, *newButton=nullptr;
  enum class Group { None, Site, Domain, Username };
  Group grouping=Group::None;
  QString groupKey(const Row &r,Group mode,const QString &host) const {
    if (r.conflict) return {};
    if (mode==Group::Username) return r.username;
    if ((r.kind!=1 && r.kind!=6) || r.origin.isEmpty()) return {};
    // Display only. Never use these labels to decide whether to fill a login.
    if (mode!=Group::Domain || host.isEmpty() || host.contains(':')) return host;
    const auto encoded=host.toLatin1();
    in_addr address{};
    if (inet_pton(AF_INET,encoded.constData(),&address)==1) return host;
    // Preserve the exact host if the system public suffix list is unavailable.
    using Builtin=const void *(*)();
    using Domain=const char *(*)(const void *,const char *);
    static const auto builtin=reinterpret_cast<Builtin>(QLibrary::resolve("libpsl.so.5","psl_builtin"));
    static const auto domain=reinterpret_cast<Domain>(QLibrary::resolve("libpsl.so.5","psl_registrable_domain"));
    static const auto psl=builtin ? builtin() : nullptr;
    const char *name=psl && domain ? domain(psl,encoded.constData()) : nullptr;
    return name ? QString::fromLatin1(name) : host;
  }
  smallthingz::StableStatusLabel status;

  QPushButton depositLogin{"Add login while locked…"};
  QPushButton enter{"&Create vault"}, lock{"&Lock"}, add{"&New note…"},
      addLogin{"New &login…"}, addCard{"New &card…"},
      addIdentity{"New &identity…"}, addTotp{"New &authenticator…"}, edit{"&Open entry…"}, move{"Move to &Trash"}, resolve{"Check receipt"};
  static constexpr int filesType=6,barcodeType=7,archiveType=8,trashType=9;
  bool inTrash=false;
  QPushButton archiveItem;
  QLabel barcode;
  static bool isBarcode(const Row &row) {
    return (row.kind==2 || row.kind==7) && row.title.startsWith("Barcode: ");
  }
  void displayBarcode(const QString &body) {
    const int i=index();
    if (i<0 || !isBarcode(rows.at(i)) || !selectedRef(rows.at(i).ref)) return;
    const auto pixmap=barcodePixmap(body,QSize(320,220));
    if (pixmap.isNull()) return;
    barcode.setPixmap(pixmap);
    barcode.show();
  }
  QTreeWidget tree;
  static QString passkeyCaption(const QJsonObject &key,bool reprompt) {
    QStringList values{key.value("rp_id").toString()};
    if(!reprompt)for(auto name:{"display_name","username"}){
      const auto value=key.value(name).toString();
      if(!value.isEmpty()&&!values.contains(value))values.append(value);
    }
    return values.join("\n");
  }
  struct EditorPanel : smallthingz::Panel {
    QDialogButtonBox *buttons;
    QLabel *message;
    QVBoxLayout *content;
    EditorPanel(const QString &heading,const QString &name):smallthingz::Panel(smallthingz::Surface::Side){
      setWindowTitle(heading);setObjectName(name+"Editor");
      auto layout=box();layout->setContentsMargins(14,14,14,14);layout->setSpacing(8);
      auto head=new QHBoxLayout;
      auto caption=new QLabel(heading);
      caption->setSizePolicy(QSizePolicy::Ignored,QSizePolicy::Preferred);
      auto bold=caption->font();bold.setBold(true);caption->setFont(bold);
      head->addWidget(caption,1);
      buttons=new QDialogButtonBox(QDialogButtonBox::Save|QDialogButtonBox::Cancel);
      buttons->button(QDialogButtonBox::Save)->setObjectName(name+"Save");
      buttons->button(QDialogButtonBox::Cancel)->setObjectName(name+"Cancel");
      head->addWidget(buttons);layout->addLayout(head);
      message=new QLabel;message->setObjectName(name+"Warning");
      message->setTextFormat(Qt::PlainText);message->setWordWrap(true);message->hide();
      layout->addWidget(message);
      auto scroll=new QScrollArea;
      scroll->setWidgetResizable(true);scroll->setFrameShape(QFrame::NoFrame);
      scroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
      smallthingz::useSlimBars(*scroll,"edit");
      auto page=new QWidget;
      content=new QVBoxLayout(page);content->setContentsMargins(0,0,4,0);content->setSpacing(8);
      scroll->setWidget(page);page->setAutoFillBackground(false);
      scroll->viewport()->setAutoFillBackground(false);layout->addWidget(scroll,1);
    }
    void warn(const QString &text) {
      message->setText(text);message->setVisible(!text.isEmpty());
    }
  };
  struct PortableEditor final : EditorPanel {
    struct Input {
      QJsonObject selector;
      QString initial,displayed,name;
      bool present=false,hidden=false,nullName=false,nullValue=false;
      int mode=0;
      QLineEdit *value=nullptr,*customName=nullptr;
      QTextEdit *notes=nullptr;
      QComboBox *option=nullptr;
      QPushButton *remove=nullptr;
      QCheckBox *favorite=nullptr;
      QString text() const {
        if(!notes)return value?value->text():QString{};
        return notes->document()->toRawText().replace(QChar::ParagraphSeparator,QLatin1Char('\n'));
      }
    };
    QList<Input> inputs;
    Ref ref;
    bool reprompt,barcode,unsupportedTotp,login;
    QJsonArray keys;
    QString folder,initialFormat;
    Buffer grant,pending;
    QDeadlineTimer expires;
    QActionGroup *formats=nullptr;
    PortableEditor(Ref expected,bool code,const QJsonObject &preview)
        :EditorPanel(preview.value("category")=="login"?"Edit login":"Edit item","portable"),ref(expected),
         reprompt(preview.value("reprompt").toBool()),barcode(code),
         unsupportedTotp(preview.value("totp_present").toBool()&&!preview.value("totp").toBool()),
         login(preview.value("category")=="login"),
         keys(preview.value("passkeys").toArray()),folder(preview.value("folder").toString()) {
    }
    void clear() {
      wipe(grant.bytes);wipe(pending.bytes);keys={};wipeText(folder);
      for(auto &f:inputs){
        if(f.value){auto text=f.value->text();f.value->setText({});wipeText(text);}
        if(f.customName)f.customName->setText({});
        if(f.notes)f.notes->setPlainText({});
        wipeText(f.initial);wipeText(f.displayed);wipeText(f.name);
      }
      inputs.clear();
      for(auto label:findChildren<QLabel*>())label->clear();
    }
    static int group(const QJsonObject &selector) {
      const auto type=selector["type"].toString();
      const int kind=selector["kind"].toInt();
      if(type=="title"||type=="favorite")return 0;
      if(type=="field")return kind==1?6:kind==7?4:1;
      if(type=="totp")return 2;
      if(type=="website")return 3;
      if(type=="custom")return 5;
      return -1;
    }
    bool populate(const QJsonArray &rows) {
      if(rows.isEmpty()||rows.size()>4096)return false;
      QList<QJsonObject> groups[7];
      for(const auto &r:rows){
        const auto row=r.toObject(),selector=row.value("selector").toObject(),v=row.value("view").toObject();
        const int section=group(selector);
        if(section<0||!row.value("label").isString()||!v.value("present").isBool()||
           !v.value("concealed").isBool()||!v.value("label").isString()||
           (v.value("concealed").toBool()&&!v.value("value").isNull()))return false;
        if (login && selector.value("type")=="title") continue;
        groups[section].append(row);
      }
      auto label=[](const QString &text){
        auto out=new QLabel(text);out->setTextFormat(Qt::PlainText);out->setWordWrap(true);
        out->setMinimumWidth(0);out->setSizePolicy(QSizePolicy::Ignored,QSizePolicy::Preferred);return out;
      };
      for(int i=0;i<7;++i){
        if(groups[i].isEmpty())continue;
        auto card=new smallthingz::Panel(smallthingz::Surface::Content);content->addWidget(card);
        auto box=card->box();box->setContentsMargins(12,10,12,10);box->setSpacing(6);
        for(const auto &row:std::as_const(groups[i])){
          const auto s=row.value("selector").toObject(),v=row.value("view").toObject();
          const auto type=s.value("type").toString(),number=QString::number(s.value("index").toInt());
          const int kind=s.value("kind").toInt();
          const bool website=type=="website",custom=type=="custom";
          Input f;f.selector=s;f.present=v.value("present").toBool();f.hidden=v.value("concealed").toBool();
          if(type=="favorite"){
            f.favorite=new QCheckBox("Favorite");f.favorite->setObjectName("portableFavorite");
            f.mode=v.value("flag").toBool();f.favorite->setChecked(f.mode);
            box->addWidget(f.favorite);inputs.append(f);continue;
          }
          const bool codeName=barcode&&type=="title";
          const auto text=v.value("value").toString();
          const auto code=barcode&&i==6?barcodeKind(text):QString{};
          f.initial=codeName&&text.startsWith("Barcode: ")?text.mid(9):code.isEmpty()?text:text.mid(code.size()+1);
          f.nullValue=v.value("value").isNull();
          auto line=new QHBoxLayout;box->addLayout(line);
          const auto caption=codeName?QString("Name"):!code.isEmpty()?QString("Value"):
            ((website||custom)&&!f.present?row.value("label"):v.value("label")).toString();
          auto title=label(caption);
          title->setFont(captionFont(font()));
          line->addWidget(title,1);
          if(f.present&&type!="title"&&code.isEmpty()){
            f.remove=new QPushButton;f.remove->setCheckable(true);f.remove->setFixedSize(28,28);
            symbol(*f.remove,"list-remove","Remove "+caption);line->addWidget(f.remove);
            connect(f.remove,&QPushButton::toggled,title,[button=f.remove,title,caption](bool removed){
              title->setText(removed?caption+" · Will be removed":caption);
              symbol(*button,removed?"list-add":"list-remove",(removed?"Keep ":"Remove ")+caption);
            });
          }
          auto fields=new QWidget;auto controls=new QVBoxLayout(fields);
          controls->setContentsMargins(0,0,0,0);controls->setSpacing(4);box->addWidget(fields);
          if(f.remove)connect(f.remove,&QPushButton::toggled,fields,&QWidget::setDisabled);
          if(custom){
            f.customName=new QLineEdit;f.customName->setObjectName("portableCustomName"+number);
            f.customName->setPlaceholderText("Name");f.customName->setAccessibleName("Custom field name");
            f.name=v.value("name").toString();f.nullName=v.value("name").isNull();
            f.customName->setText(f.name);controls->addWidget(f.customName);
          }
          if(i==6){
            f.notes=new QTextEdit;f.notes->setObjectName("portableNotes");f.notes->setAcceptRichText(false);
            f.notes->setAccessibleName(caption);f.notes->setUndoRedoEnabled(false);
            f.notes->setInputMethodHints(Qt::ImhSensitiveData|Qt::ImhNoPredictiveText);
            f.notes->setPlainText(f.initial);f.notes->setFixedHeight(f.notes->fontMetrics().lineSpacing()*5+14);
            controls->addWidget(f.notes);
            if(!code.isEmpty())formats=barcodeFormats(*buttons,code);
          }else{
            f.value=f.hidden||custom?new SecretLineEdit(QString{}):new QLineEdit;
            f.value->setObjectName(type=="title"?"portableTitle":website?"portableWebsite"+number:
              custom?"portableCustomValue"+number:type=="totp"?"portableTotp":kind==2?"portableUsername":
              kind==3?"portablePassword":"portableField"+number);
            f.value->setProperty("present",f.present);f.value->setAccessibleName(caption);
            f.value->setMaxLength(65537); // Let the core reject overflow rather than silently truncate.
            f.value->setText(f.initial);
            if(type=="totp"&&unsupportedTotp)controls->addWidget(label("Unsupported format. Enter a new setup key to replace it."));
            if(f.hidden&&f.present)f.value->setPlaceholderText("Leave blank to keep current value");
            else if(type=="totp")f.value->setPlaceholderText("Base32 key or otpauth://totp/ URI");
            else if(custom)f.value->setPlaceholderText("Value");
            controls->addWidget(f.value);
          }
          if(website||custom){
            f.option=new QComboBox;controls->addWidget(f.option);
            if(website){
              f.option->setObjectName("portableMatch"+number);f.option->setAccessibleName("Website match");
              const QStringList names{"Domain","Host","Starts with","Exact","Regular expression","Never"};
              const int inherited=v.value("default_match").toInt(-1);
              if(inherited>=0&&inherited<names.size())f.option->addItem("Default ("+names[inherited]+")",-1);
              for(int j=0;j<names.size();++j)f.option->addItem(names[j],j);
              f.mode=v.value("match_mode").toInt(inherited<0?3:-1);f.option->setCurrentIndex(f.option->findData(f.mode));
            }else{
              f.option->setObjectName("portableCustomType"+number);f.option->setAccessibleName("Custom field type");
              f.option->addItems({"Text","Hidden","Boolean"});f.mode=v.value("field_type").toInt();
              f.option->setCurrentIndex(f.mode);
              auto mask=[input=f.value,hidden=f.hidden](int k){input->setEchoMode(hidden||k==1?QLineEdit::Password:QLineEdit::Normal);};
              mask(f.mode);connect(f.option,&QComboBox::currentIndexChanged,f.value,mask);
            }
          }
          f.displayed=f.text();inputs.append(f);
        }
      }
      auto readOnly=[&](const QString &caption,const QString &value,const QString &name){
        auto card=new smallthingz::Panel(smallthingz::Surface::Content);content->addWidget(card);
        auto line=card->box();line->setContentsMargins(12,10,12,10);line->setSpacing(3);
        auto title=label(caption+" · Read only");
        title->setFont(captionFont(font()));
        line->addWidget(title);
        auto text=label(value);text->setObjectName(name);text->setAccessibleName(caption);line->addWidget(text);
      };
      for(const auto &key:std::as_const(keys))readOnly("Passkey",passkeyCaption(key.toObject(),reprompt),"portablePasskey");
      keys={};
      if(!folder.isEmpty())readOnly("Folder",folder,"portableFolder");
      content->addStretch();return true;
    }
    bool changes(QJsonArray &out,bool &sensitive) {
      for(const auto &f:std::as_const(inputs)){
        auto change=f.selector;
        if(f.favorite){
          if(f.favorite->isChecked()==bool(f.mode))continue;
          change["value"]=f.favorite->isChecked();out.append(change);continue;
        }
        const auto type=change.value("type").toString();
        const bool website=type=="website",custom=type=="custom",remove=f.remove&&f.remove->isChecked();
        const int mode=!f.option?0:website?f.option->currentData().toInt():f.option->currentIndex();
        const auto name=f.customName?f.customName->text():QString{};
        auto value=unchangedField(f.text(),f.displayed,f.initial);
        const auto format=f.notes&&formats?selectedBarcode(*formats,value):QString{};
        if(!remove&&value==f.initial&&mode==f.mode&&name==f.name&&
           (!f.notes||!formats||format==initialFormat))continue;
        if(!f.present&&value.isEmpty()&&name.isEmpty())continue;
        const auto null=QJsonValue(QJsonValue::Null);
        const bool keep=custom&&f.present&&f.hidden&&!remove&&value.isEmpty();
        if(remove||(f.hidden&&f.present&&!keep))sensitive=true;
        if(website){
          if(!remove&&value.trimmed().isEmpty()){warn("Enter a website or choose Remove.");return false;}
          change["uri"]=remove?null:QJsonValue(value);
          change["match_mode"]=remove||mode<0?null:QJsonValue(mode);
        }else if(custom){
          if(keep&&mode!=1){warn("Enter a replacement before changing a hidden field to text.");return false;}
          change["remove"]=remove;change["preserve_value"]=keep;
          change["name"]=remove||(f.present&&f.nullName&&name.isEmpty())?null:QJsonValue(name);
          change["field_type"]=remove?null:QJsonValue(mode);
          change["value"]=remove||keep||(f.present&&f.nullValue&&value.isEmpty())?null:QJsonValue(value);
        }else{
          if(type=="title"){
            if(value.trimmed().isEmpty()){warn("Enter a name.");return false;}
            if(barcode)value.prepend("Barcode: ");
          }
          if(f.notes&&formats){
            if(!validBarcode(format,value)){warn("Check the barcode value.");return false;}
            value.prepend(format+"\n");
          }
          change["value"]=remove?null:QJsonValue(value);
        }
        if(f.hidden||custom)wipeText(value);
        out.append(change);
      }
      return true;
    }
  };
  QPointer<QWidget> editor;
  PortableEditor *draft=nullptr;
  QPointer<QLabel> portableValue;
  Ref inlineRef{};
  QWidget *portablePanel=nullptr;
  quint64 portableEpoch=0;
  quint8 portableKind=0;
  quint16 portableIndex=0;
  bool portableCopy=false;
  quint64 selectionEpoch=0;
  int movingOp=0, movingTotal=0, dispatchedMoves=0;
  bool refreshAfterMove=false;
  QList<Ref> moves; // Uncommitted only, including the active write.
  QSet<QByteArray> hiddenMoves; // Exact revisions until the next authoritative list.
  QString moveWarning;
  bool pendingDetail=false, refreshingList=false;
  QPointer<QMenu> rowMenu;
  QAction *fetchIcons=nullptr, *recentTrash=nullptr;
  QAction *fuzzySearch=nullptr;
  std::vector<std::vector<std::u16string>> searchKeys;
  void clearSearchKeys(){
    for(auto &keys:searchKeys)for(auto &key:keys){
      volatile char16_t *data=key.data();
      for(size_t i=0;i<key.size();++i)data[i]=0;
    }
    searchKeys.clear();
  }
  static constexpr int SearchRankRole=Qt::UserRole+4;
  struct RankedRow final : QTreeWidgetItem {
    bool operator<(const QTreeWidgetItem &other) const override {
      const auto rank=data(0,SearchRankRole).toInt(), rhs=other.data(0,SearchRankRole).toInt();
      return rank!=rhs?rank<rhs:data(0,Qt::UserRole).toInt()<other.data(0,Qt::UserRole).toInt();
    }
  };
  QAction *reviewAction=nullptr;
  QPushButton doneReview{"Done"};
  QLabel reviewLabel;
  QHash<QByteArray,int> duplicateGroups;
  bool reviewing() const { return !duplicateGroups.isEmpty(); }
  bool grouped() const { return reviewing() || grouping!=Group::None; }
  bool pruneDuplicates() {
    QHash<int,int> counts;
    QHash<QByteArray,int> matches;
    for (const auto &r:rows) {
      if (categoryIndex(r.kind)!=1 || r.conflict || r.trashed || r.archived) continue;
      const auto key=reference(r.ref);
      const int group=duplicateGroups.value(key);
      if (group) {matches.insert(key,group);++counts[group];}
    }
    matches.removeIf([&](QHash<QByteArray,int>::iterator it){return counts.value(it.value())<2;});
    duplicateGroups.swap(matches);
    return reviewing();
  }
  void reviewDuplicates(const QByteArray &bytes) {
    const auto doc=QJsonDocument::fromJson(bytes);
    const auto invalid=[this]{status.setStatusMessage("Could not verify duplicate groups. Try again.");};
    if (!doc.isArray()) return invalid();
    QHash<QByteArray,int> matches;
    int number=0;
    for (const auto &group:doc.array()) {
      const auto refs=group.toArray();
      if (refs.size()<2) return invalid();
      ++number;
      for (const auto &ref:refs) {
        const auto hex=ref.toString().toLatin1();
        const auto key=QByteArray::fromHex(hex);
        if (key.size()!=32 || key.toHex()!=hex || matches.contains(key)) return invalid();
        matches.insert(key,number);
      }
    }
    duplicateGroups.swap(matches);
    if (!pruneDuplicates()) {
      status.setStatusMessage("No duplicate logins found.");
      return;
    }
    {
      QSignalBlocker category(&kinds),sidebar(navigation),query(&search);
      search.clear();
      kinds.setCurrentIndex(1);
      navigation->setCurrentRow(1);
    }
    restoreSelection={};
    showRows();
  }
  struct ListPosition {
    int scroll=0,offset=0;
    QString anchor;
    QSet<QString> collapsed;
  };
  ListPosition listPosition() const {
    ListPosition saved;
    saved.scroll=tree.verticalScrollBar()->value();
    auto *top=tree.itemAt(QPoint(tree.viewport()->width()/2,0));
    if (top && !top->childCount()) {
      saved.anchor=top->data(0,Qt::UserRole+1).toString();
      saved.offset=tree.visualItemRect(top).top();
    }
    if (grouped()) for (int n=0;n<tree.topLevelItemCount();++n) {
      auto *group=tree.topLevelItem(n);
      if (!group->isExpanded()) saved.collapsed.insert(group->text(0));
    }
    return saved;
  }
  void restorePosition(const ListPosition &saved) {
    if (!saved.collapsed.isEmpty() && grouped()) for (int n=0;n<tree.topLevelItemCount();++n) {
      auto *group=tree.topLevelItem(n);
      if (saved.collapsed.contains(group->text(0))) group->setExpanded(false);
    }
    if (!saved.scroll) return;
    tree.doItemsLayout();
    auto *bar=tree.verticalScrollBar();
    if (!saved.anchor.isEmpty()) {
      for (QTreeWidgetItemIterator it(&tree,QTreeWidgetItemIterator::NoChildren); *it; ++it) {
        if ((*it)->isHidden() || (*it)->data(0,Qt::UserRole+1).toString()!=saved.anchor) continue;
        const auto rect=tree.visualItemRect(*it);
        if (!rect.isEmpty()) {
          bar->setValue(bar->value()+rect.top()-saved.offset);
          return;
        }
      }
    }
    bar->setValue(saved.scroll);
  }
  QList<Ref> selectedEntries() const {
    QList<Ref> result;
    for (auto *item:tree.selectedItems()) {
      if (item->isHidden() || (item->parent() && !item->parent()->isExpanded())) continue;
      const int i=item->data(0,Qt::UserRole).toInt();
      if (i<0 || i>=rows.size() || rows.at(i).conflict || rows.at(i).trashed!=inTrash) return {};
      result.append(rows.at(i).ref);
    }
    return result;
  }
  void continueActions() {
    if (!active || busy || stop || failed || recovering() || editor) return;
    // Resolve the current row after a write, never replay a saved read intent.
    if (std::exchange(pendingDetail,false) && inTrash==(kinds.currentIndex()==trashType)) {
      showDetail();
      if (busy) return;
    }
    if (movingOp && !moves.isEmpty()) {
      if (movingOp!=MYPASS_RESTORE)
        movingOp=moves.size()>1 ? MYPASS_TRASH_BATCH : MYPASS_DELETE;
      dispatchedMoves=movingOp==MYPASS_TRASH_BATCH ? moves.size() : 1;
      if (movingOp==MYPASS_TRASH_BATCH) {
        QByteArray packed;
        packed.reserve(32*moves.size());
        for (const auto &ref:std::as_const(moves)) packed.append(reference(ref));
        request(movingOp,std::move(packed));
      } else {
        request(movingOp,reference(moves.first()));
      }
      return;
    }
    if (inTrash!=(kinds.currentIndex()==trashType)) {
      inTrash=!inTrash;
      finishBrowser(nullptr);
      return reload(false);
    }
    if (refreshAfterMove) {
      // A successful move removes exactly the acknowledged revisions from
      // this view. The opposite view is fetched when the user opens it.
      refreshAfterMove=false;
      const auto saved=listPosition();
      const auto i=index();
      if (i>=0 && !rows.at(i).conflict) restoreSelection=rows.at(i).ref.id;
      auto end=std::remove_if(rows.begin(),rows.end(),[this](Row &row){
        if (!hiddenMoves.contains(reference(row.ref))) return false;
        for (auto *text:{&row.title,&row.username,&row.origin}) wipeText(*text);
        return true;
      });
      rows.erase(end,rows.end());
      hiddenMoves.clear();
      if (reviewing()) pruneDuplicates();
      showRows();
      restorePosition(saved);
    }
  }
  void moveSelection() {
    if (!active || failed || stop || editor || recovering() || browserReply ||
        (inTrash!=(kinds.currentIndex()==trashType)) || (movingOp && inTrash)) return;
    auto selected=selectedEntries();
    if (selected.isEmpty()) return;
    if (!inTrash && selected.size()+moves.size()>4096) {
      status.setStatusMessage("Select up to 4096 items to move to Trash at once.");return;
    }
    if (!inTrash && (selected.size()>1 || reviewing())) {
      const auto owner=generation, epoch=selectionEpoch;
      auto question=selected.size()==1 ? QStringLiteral("Move this login to Trash?")
                                       : QString("Move %1 selected items to Trash?").arg(selected.size());
      if (reviewing()) {
        QHash<int,int> remaining;
        for (auto it=duplicateGroups.cbegin();it!=duplicateGroups.cend();++it)
          if (!hiddenMoves.contains(it.key())) ++remaining[it.value()];
        for (const auto &ref:selected) --remaining[duplicateGroups.value(reference(ref))];
        if (remaining.values().contains(0))
          question+="\nThis removes every login in at least one matching group.";
        question+="\nNotes, passkeys and other fields may differ.";
      }
      QMessageBox box(QMessageBox::Question,"Move to Trash",question,
                      QMessageBox::Yes|QMessageBox::Cancel,this);
      box.setObjectName("confirmTrash");
      box.setDefaultButton(QMessageBox::Cancel);
      QShortcut lockPrompt(QKeySequence("Ctrl+L"),&box);
      connect(&lockPrompt,&QShortcut::activated,this,[this]{seal();});
      setVaultEditor(&box);
      const int answer=box.exec();
      setVaultEditor(nullptr);
      if (answer!=QMessageBox::Yes || owner!=generation || epoch!=selectionEpoch || !active || stop) return;
      const auto confirmed=selectedEntries();
      if (confirmed.size()!=selected.size() || !std::equal(confirmed.cbegin(),confirmed.cend(),selected.cbegin(),
          [](const Ref &a,const Ref &b){return a.id==b.id && a.revision==b.revision;})) return;
    }
    const auto saved=listPosition();
    if (!movingOp) {
      movingTotal=0;
      movingOp=inTrash ? MYPASS_RESTORE : MYPASS_DELETE;
    }
    // Clicks can arrive while the worker owns the previous prefix.
    // Only its own receipt can retire that prefix.
    for (const auto &ref:std::as_const(selected)) hiddenMoves.insert(reference(ref));
    movingTotal+=selected.size();
    moves.append(std::move(selected));
    ++selectionEpoch;
    pendingDetail=false;
    restoreSelection={};
    auto *anchor=tree.itemAt(QPoint(tree.viewport()->width()/2,0));
    {
      QSignalBlocker block(&tree);
      const auto items=tree.selectedItems();
      tree.clearSelection();
      tree.setCurrentItem(nullptr);
      if (!grouped()) for (auto *item:items) {
        const int i=item->data(0,Qt::UserRole).toInt();
        if (i>=0 && i<rows.size() && !item->isHidden() && hiddenMoves.contains(reference(rows.at(i).ref))) {
          item->setHidden(true);
          --visibleItems;
        }
      }
    }
    if (grouped()) {
      filter();
      restorePosition(saved);
    } else {
      showDetail();
      controls();
      if (saved.scroll) {
        tree.doItemsLayout();
        auto *bar=tree.verticalScrollBar();
        bar->setValue(anchor && !anchor->isHidden() ?
            bar->value()+tree.visualItemRect(anchor).top()-saved.offset : saved.scroll);
      }
    }
    continueActions();
  }
  void rowActions(QPoint pos) {
    if (!active || failed || stop || editor || recovering() || (movingOp && inTrash) || browserReply) return;
    auto *item=tree.itemAt(pos);
    if (!item || item->childCount()) return;
    if (!item->isSelected()) tree.setCurrentItem(item,0,QItemSelectionModel::ClearAndSelect|QItemSelectionModel::Rows);
    else tree.setCurrentItem(item,0,QItemSelectionModel::NoUpdate);
    const auto selected=selectedEntries();
    if (selected.isEmpty() || index()<0 || index()>=rows.size()) return;
    if (rowMenu) rowMenu->close();
    auto *menu=new QMenu(&tree);
    rowMenu=menu;
    menu->setObjectName("entryMenu");
    menu->setAttribute(Qt::WA_DeleteOnClose);
    const auto epoch=selectionEpoch;
    const auto owner=generation;
    auto action=[&](const QString &title,auto run) {
      menu->addAction(title,this,[this,epoch,owner,run]{
        if (owner==generation && epoch==selectionEpoch && active && !stop && !editor) run();
      });
    };
    if (!inTrash && selected.size()==1) {
      const auto kind=rows.at(index()).kind;
      if (kind==1) {
        action("Copy username",[this]{copyUser->click();});
        action("Copy password",[this]{copy.click();});
        menu->addSeparator();
      }
      action("Edit",[this,kind]{(kind==5?replaceSeed:edit).click();});
      action(rows.at(index()).archived?"Unarchive":"Archive",[this]{archiveItem.click();});
      menu->addSeparator();
    }
    const int n=selected.size();
    action(inTrash ? (n==1?QStringLiteral("Restore"):QString("Restore %1 items").arg(n)) :
                     (n==1?QStringLiteral("Move to Trash"):QString("Move %1 items to Trash").arg(n)),
           [this]{moveSelection();});
    smallthingz::compact(*menu);
    menu->popup(tree.viewport()->mapToGlobal(pos));
  }
  int index() const {
    auto item = tree.currentItem();
    if (!item || item->isHidden() || (item->parent() && !item->parent()->isExpanded())) return -1;
    return item->data(0,Qt::UserRole).toInt();
  }
  bool selectedRef(const Ref &expected) const {
    const auto i = index();
    return active && !busy && !recovering() && !failed && !stop &&
           !inTrash && expected.id != Id{} &&
           expected.revision != Id{} && i >= 0 && i < rows.size() &&
           !rows.at(i).trashed && !rows.at(i).conflict && rows.at(i).ref.id == expected.id &&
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
    if(portableValue){clearLocked(portableValue,"••••••••");portableValue.clear();}
    revealed.clearSecret();
    revealed.hide(); masked.show();
    for(const auto &entry:supplementalRows) if(entry.value) clearLocked(entry.value,"••••••••");
    revealLease.clear();
    linkedCode.clearSecret(); linkedCode.hide();
    codeTimer.stop(); codeWindow={};
    codeTime.clear(); codeTime.hide();
  }
  void updateCodeTime() {
    if (!codeWindow.end || !isActiveWindow() || !active || busy || stop) { hideReveal(); return; }
    const int left=codeWindow.remaining();
    if (left<=0) { hideReveal(); status.setStatusMessage("Code expired. Show a new code."); return; }
    codeTime.setText(QString("%1 s").arg((left+999)/1000));
    codeTime.show();
    codeTimer.start(qMin(250,left));
  }
  void updateSupplemental(quint8 kind,bool selected,bool ready) {
    const bool visible=selected&&(kind==3||kind==4)&&!inTrash;
    if(supplementalPanel) supplementalPanel->setVisible(visible);
    for(const auto &entry:supplementalRows) {
      entry.panel->setVisible(visible&&entry.kind==kind);
      entry.show->setEnabled(ready&&visible&&entry.kind==kind);
      entry.copy->setEnabled(ready&&visible&&entry.kind==kind);
    }
  }
  void showDetail() {
    pendingDetail=false;
    hideReveal();
    loginUser.clear(); loginSite.clear();
    const int i = index();
    const bool eligible=active && !inTrash && i>=0 && i<rows.size() &&
                        !rows.at(i).trashed && !rows.at(i).conflict;
    const bool same=eligible && inlineRef.id==rows.at(i).ref.id && inlineRef.revision==rows.at(i).ref.revision;
    const bool staged=eligible && stagedRef.id==rows.at(i).ref.id && stagedRef.revision==rows.at(i).ref.revision;
    if (!same && !staged) {
      clearPortableDetails();
      detailPane->verticalScrollBar()->setValue(0);
    }
    if (!active || i < 0 || i >= rows.size()) {
      detailTitle.clear();
      detailInfo.clear();
      updateSupplemental(0,false,false);
      return;
    }
    const auto &r = rows.at(i);
    detailTitle.setText(categoryIndex(r.kind)==1 ? loginDisplay(r.origin,r.username) :
                        r.title.isEmpty() ? kindName(r.kind) : r.title);
    const auto mark=categoryIndex(r.kind)==1 && tree.currentItem() ?
        tree.currentItem()->icon(0) : glyph(typeSymbol(categoryIndex(r.kind)));
    detailMark->setPixmap(mark.pixmap(26));
    const bool login = r.kind == 1 && !r.conflict;
    auto slot = login ? passwordSlot : codeSlot;
    if (slot->indexOf(&revealed) < 0) {
      (login ? codeSlot : passwordSlot)->removeWidget(&revealed);
      if (login) slot->addWidget(&revealed);
      else slot->insertWidget(slot->indexOf(&codeTime), &revealed);
      revealed.hide();
    }
    loginFields->setVisible(login);
    const bool supplemental=(r.kind==3||r.kind==4)&&!r.conflict&&!inTrash;
    // Never paint the generic type label between selection and field delivery.
    const bool inlineDetails=!r.conflict && !inTrash && (r.kind==2 || r.kind>=6);
    detailInfo.setVisible(!login && !supplemental && (!inlineDetails ||
        (same && (r.kind==2 || !portablePanel->layout()->count()))));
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
    if (!same || r.kind!=2) detailInfo.setText(info);
    if (!same && (inlineDetails || (eligible && r.kind==1 && r.hasNotes))) {
      if (!staged && r.kind==6) showPortableDetails({},r.ref,&r);
      pendingDetail=busy || editor;
      if (!pendingDetail && selectedRef(r.ref)) readSelected(ReadIntent::View);
    }
  }
  void clearRows(bool keepLogin=false,bool replacing=false) {
    restoreSelection = {};
    pendingDetail=false;
    ++selectionEpoch;
    if (rowMenu) rowMenu->close();
    if (!keepLogin) clearPortableDetails();
    QSignalBlocker block(&tree);
    if (!replacing) tree.clear();
    for (auto &r : rows)
      for (auto *v : {&r.title, &r.username, &r.origin}) wipeText(*v);
    rows.clear();
    clearSearchKeys();
    visibleItems=0;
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
      if (next == ReadIntent::Edit && isActiveWindow()) {
        codeIntentEpoch=revealEpoch;
        request(MYPASS_TOTP_OPTIONS,reference(rows.at(i).ref));
      } else if (next == ReadIntent::View) { codeIntentEpoch=revealEpoch; request(MYPASS_TOTP_CODE,reference(rows.at(i).ref)); }
      return;
    }
    if (next==ReadIntent::View && kind==1) {
      if (rows.at(i).hasNotes) request(MYPASS_LOGIN_NOTES,reference(rows.at(i).ref));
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
    const bool create=passkeyRequest->create;
    if(rows.isEmpty()&&!create){finishPasskey(nullptr,true);return;}
    QDialog dialog(this);setVaultEditor(&dialog);passkeyDialog=&dialog;
    dialog.setWindowTitle(create?"Create a passkey":"Use a passkey");
    dialog.setObjectName(create?"portablePasskeyCreate":"portablePasskeyChooser");
    QVBoxLayout layout(&dialog);
    auto origin=new QLabel(passkeyRequest->origin,&dialog);origin->setTextFormat(Qt::PlainText);layout.addWidget(origin);
    LoginChoiceList choices;smallthingz::compact(choices);
    if(create){
      auto target=new QLabel("Save a passkey in MyPass for "+passkeyRequest->rpId,&dialog);
      target->setTextFormat(Qt::PlainText);target->setWordWrap(true);layout.addWidget(target);
      choices.addItem(passkeyRequest->username);
    }
    layout.addWidget(&choices);
    bool valid=true;
    for(const auto &value:rows){
      const auto row=value.toObject();
      const auto item=passkeyBase64(row["itemId"].toString(),16,16),revision=passkeyBase64(row["revisionId"].toString(),16,16);
      const auto credential=passkeyBase64(row["credentialId"].toString(),1,1023);
      if(row.size()!=8||!item||!revision||!credential||!passkeyRequest->validHandle(row)||row["rpId"]!=passkeyRequest->rpId||
         !row["reprompt"].isBool()){valid=false;break;}
      QString label=row["username"].toString();
      if(label.isEmpty())label=row["displayName"].toString();
      if(label.isEmpty())label="Passkey";
      auto option=new QListWidgetItem(label,&choices);
      option->setData(Qt::UserRole,*item+*revision);
      option->setData(Qt::UserRole+1,*credential);
    }
    if(!valid){passkeyDialog.clear();setVaultEditor(nullptr);finishPasskey(nullptr);return;}
    if(choices.count()==1)choices.setCurrentRow(0,QItemSelectionModel::ClearAndSelect);
    LockedPasswordEdit verify;
    verify.setPlaceholderText("MyPass password");verify.setAccessibleName("Verify MyPass password");
    layout.addWidget(&verify);
    QDialogButtonBox buttons(QDialogButtonBox::Ok|QDialogButtonBox::Cancel);
    buttons.button(QDialogButtonBox::Ok)->setText(create?"Create passkey":"Use passkey");
    auto browser=buttons.addButton("Use browser",QDialogButtonBox::ActionRole);
    bool browserFallback=false;connect(browser,&QPushButton::clicked,&dialog,[&]{browserFallback=true;dialog.reject();});
    layout.addWidget(&buttons);
    auto enabled=[&]{buttons.button(QDialogButtonBox::Ok)->setEnabled(selectedLoginChoice(choices)&&!verify.text().isEmpty());};
    connect(&choices,&QListWidget::currentItemChanged,&dialog,[&](QListWidgetItem*,QListWidgetItem*){verify.clearSecret();enabled();});
    connect(&choices,&QListWidget::itemSelectionChanged,&dialog,[&]{verify.clearSecret();enabled();});
    connect(&verify,&QLineEdit::textChanged,&dialog,[&](const QString&){enabled();});
    connect(&buttons,&QDialogButtonBox::accepted,&dialog,&QDialog::accept);
    connect(&buttons,&QDialogButtonBox::rejected,&dialog,&QDialog::reject);
    connect(qApp,&QGuiApplication::applicationStateChanged,&dialog,[&](Qt::ApplicationState state){if(state!=Qt::ApplicationActive)dialog.reject();});
    QShortcut lockEditor(QKeySequence("Ctrl+L"),&dialog);connect(&lockEditor,&QShortcut::activated,this,[this]{seal();});
    QTimer::singleShot(55000,&dialog,&QDialog::reject);
    enabled();dialog.resize(380,280);
    const bool accepted=dialog.exec()==QDialog::Accepted;
    auto localPassword=accepted?verify.takeSecret():std::shared_ptr<LockedSecret>{};verify.clearSecret();
    auto choice=selectedLoginChoice(choices);
    QByteArray ref,credential;
    if(choice){ref=choice->data(Qt::UserRole).toByteArray();credential=choice->data(Qt::UserRole+1).toByteArray();}
    passkeyDialog.clear();setVaultEditor(nullptr);
#ifdef MYPASS_TEST_HARNESS
    std::fprintf(stderr,"Portable native passkey selection: accepted=%d ref=%d credential=%d active=%d\n",int(accepted),int(ref.size()==32),int(!credential.isEmpty()),int(active));
#endif
    if(browserFallback){finishPasskey(nullptr,true);return;}
    if(!accepted||!choice||!passkeyRequest||!passkeyReply||passkeyRequest->id!=requestId||
       (!create&&(ref.size()!=32||credential.isEmpty()||credential.size()>1023))||
       !localPassword||!active||stop){
      finishPasskey(nullptr);return;
    }
    Buffer body;body.bytes.resize(4);qToLittleEndian<quint32>(quint32(requestBytes.size()),body.bytes.data());
    body.bytes.append(requestBytes);
    if(!create){
      body.bytes.append(ref);
      char len[2];qToLittleEndian<quint16>(quint16(credential.size()),len);body.bytes.append(len,2);
      body.bytes.append(credential);
    }else cancelRegistration=false;
    if(!requestWithProof(create?MYPASS_DESKTOP_PASSKEY_CREATE:MYPASS_DESKTOP_PASSKEY_ASSERT,body.bytes,localPassword))finishPasskey(nullptr);
  }
  // Match a fresh public key, never a display name. The actor rechecks
  // this exact revision and the vault password before each signature.
  void approveSsh(const QByteArray &identities) {
    if (!sshReply || !active || stop || editor || !sshAgent->isChecked()) return finishSsh(nullptr);
    if (sshPublic.isEmpty()) return finishSsh(&identities);
    const auto key=QString::fromLatin1(sshPublic.toBase64());
    QByteArray ref;
    for (const auto &value:QJsonDocument::fromJson(identities).array()) {
      auto row=value.toObject();
      if (row["key"].toString()!=key) continue;
      auto hex=row["ref"].toString().toLatin1();
      if (!ref.isEmpty() || hex.size()!=64 || QByteArray::fromHex(hex).toHex()!=hex) return finishSsh(nullptr);
      ref=QByteArray::fromHex(hex);
    }
    if (ref.size()!=32) return finishSsh(nullptr);
    const auto digest=QCryptographicHash::hash(sshPublic,QCryptographicHash::Sha256)
        .toBase64(QByteArray::OmitTrailingEquals);
    auto *dialog=new QDialog(this);
    sshPrompt=dialog;
    setVaultEditor(dialog);
    dialog->setWindowTitle("Sign with SSH key");
    dialog->setObjectName("sshApproval");
    dialog->setAttribute(Qt::WA_ShowWithoutActivating);
    auto *layout=new QVBoxLayout(dialog);
    layout->addWidget(new QLabel(QString("Allow process %1 to sign %2 bytes?").arg(sshPid).arg(sshData.bytes.size()),dialog));
    auto *fingerprint=new QLabel("SHA256:"+QString::fromLatin1(digest),dialog);
    fingerprint->setTextFormat(Qt::PlainText);
    fingerprint->setTextInteractionFlags(Qt::TextSelectableByMouse);
    layout->addWidget(fingerprint);
    auto *proof=new LockedPasswordEdit;
    proof->setPlaceholderText("MyPass password");
    proof->setAccessibleName(proof->placeholderText());
    proof->setMaxLength(1024);
    layout->addWidget(proof);
    auto *buttons=new QDialogButtonBox(QDialogButtonBox::Cancel|QDialogButtonBox::Ok,dialog);
    auto *sign=buttons->button(QDialogButtonBox::Ok);
    sign->setText("Sign once");
    sign->setEnabled(false);
    connect(proof,&QLineEdit::textChanged,sign,[sign](const QString &s){sign->setEnabled(!s.isEmpty());});
    layout->addWidget(buttons);
    connect(buttons,&QDialogButtonBox::accepted,dialog,&QDialog::accept);
    connect(buttons,&QDialogButtonBox::rejected,dialog,&QDialog::reject);
    connect(new QShortcut(QKeySequence("Ctrl+L"),dialog),&QShortcut::activated,this,[this]{seal();});
    connect(dialog,&QDialog::finished,this,[this,dialog,proof,ref](int code){
      auto passwordBytes=code==QDialog::Accepted?proof->takeSecret():std::shared_ptr<LockedSecret>{};
      proof->clearSecret();
      dialog->deleteLater();
      if (sshPrompt!=dialog) return;
      sshPrompt.clear();
      setVaultEditor(nullptr);
      if (!sshReply || !active || stop || busy || !sshAgent->isChecked() ||
          !passwordBytes) return finishSsh(nullptr);
      Buffer body;
      body.bytes.resize(40);
      memcpy(body.bytes.data(),ref.constData(),32);
      qToLittleEndian<quint32>(sshFlags,body.bytes.data()+32);
      qToLittleEndian<quint32>(quint32(sshData.bytes.size()),body.bytes.data()+36);
      body.bytes.append(sshData.bytes);
      wipe(sshData.bytes);
      if(!requestWithProof(MYPASS_SSH_SIGN,body.bytes,passwordBytes))finishSsh(nullptr);
    });
    dialog->open();
    QApplication::alert(window());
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
    LoginChoiceList choices;smallthingz::compact(choices);layout.addWidget(&choices);bool valid=true;
    for(const auto &value:rows){
      const auto row=value.toObject();const auto id=passkeyBase64(row["itemId"].toString(),16,16),revision=passkeyBase64(row["revisionId"].toString(),16,16);
      if(row.size()!=5||!id||!revision||!row["reprompt"].isBool()||!row["title"].isString()||!row["username"].isString()){valid=false;break;}
      auto choice=new QListWidgetItem(row["title"].toString()+" — "+row["username"].toString(),&choices);
      choice->setData(Qt::UserRole,*id+*revision);choice->setData(Qt::UserRole+1,row["reprompt"].toBool());
    }
    if(!valid){nativeFillDialog.clear();setVaultEditor(nullptr);finishNativeFill(nullptr);return;}
    if(choices.count()==1)choices.setCurrentRow(0,QItemSelectionModel::ClearAndSelect);
    LockedPasswordEdit verify;verify.setPlaceholderText("MyPass password");layout.addWidget(&verify);
    QDialogButtonBox buttons(QDialogButtonBox::Ok|QDialogButtonBox::Cancel);buttons.button(QDialogButtonBox::Ok)->setText("Fill");layout.addWidget(&buttons);
    auto reprompt=[&]{auto *choice=selectedLoginChoice(choices);return choice&&choice->data(Qt::UserRole+1).toBool();};
    auto enabled=[&]{verify.setVisible(reprompt());buttons.button(QDialogButtonBox::Ok)->setEnabled(selectedLoginChoice(choices)&&(!reprompt()||!verify.text().isEmpty()));};
    connect(&choices,&QListWidget::currentItemChanged,&dialog,[&](QListWidgetItem*,QListWidgetItem*){verify.clearSecret();enabled();});
    connect(&choices,&QListWidget::itemSelectionChanged,&dialog,[&]{verify.clearSecret();enabled();});
    connect(&verify,&QLineEdit::textChanged,&dialog,[&](const QString&){enabled();});
    connect(&buttons,&QDialogButtonBox::accepted,&dialog,&QDialog::accept);connect(&buttons,&QDialogButtonBox::rejected,&dialog,&QDialog::reject);
    connect(qApp,&QGuiApplication::applicationStateChanged,&dialog,[&](Qt::ApplicationState state){if(state!=Qt::ApplicationActive)dialog.reject();});
    QShortcut lockEditor(QKeySequence("Ctrl+L"),&dialog);connect(&lockEditor,&QShortcut::activated,this,[this]{seal();});
    QTimer::singleShot(55000,&dialog,&QDialog::reject);enabled();dialog.resize(380,280);
    const bool accepted=dialog.exec()==QDialog::Accepted;
    auto proof=accepted&&reprompt()?verify.takeSecret():std::shared_ptr<LockedSecret>{};verify.clearSecret();
    const auto choice=selectedLoginChoice(choices);const auto ref=choice?choice->data(Qt::UserRole).toByteArray():QByteArray{};
    const bool need=reprompt();nativeFillDialog.clear();setVaultEditor(nullptr);
#ifdef MYPASS_TEST_HARNESS
    std::fprintf(stderr,"Portable native fill selection: accepted=%d ref=%d proof=%d active=%d\n",int(accepted),int(ref.size()==32),int(bool(proof)),int(active));
#endif
    if(!accepted||!choice||!nativeFillRequest||!nativeFillReply||nativeFillRequest->id!=requestId||ref.size()!=32||
       (need&&!proof)||!active||stop){finishNativeFill(nullptr);return;}
    Buffer body;body.bytes.resize(4);qToLittleEndian<quint32>(quint32(requestBytes.size()),body.bytes.data());
    body.bytes.append(requestBytes);body.bytes.append(ref);
    if(!requestWithProof(MYPASS_DESKTOP_FILL_SELECTED,body.bytes,proof))finishNativeFill(nullptr);
  }
  bool portableReauth(std::shared_ptr<LockedSecret> &proof) {
    QDialog prompt(this);
    setVaultEditor(&prompt);
    QShortcut lockPrompt(QKeySequence("Ctrl+L"),&prompt);
    connect(&lockPrompt,&QShortcut::activated,this,[this]{seal();});
    prompt.setWindowTitle("Verify password");
    QVBoxLayout layout(&prompt);
    LockedPasswordEdit input;
    input.setPlaceholderText("MyPass password");input.setAccessibleName("MyPass password");
    layout.addWidget(&input);
    QDialogButtonBox buttons(QDialogButtonBox::Ok|QDialogButtonBox::Cancel);
    layout.addWidget(&buttons);
    connect(&buttons,&QDialogButtonBox::accepted,&prompt,&QDialog::accept);
    connect(&buttons,&QDialogButtonBox::rejected,&prompt,&QDialog::reject);
    connect(qApp,&QGuiApplication::applicationStateChanged,&prompt,[&](Qt::ApplicationState x){if(x!=Qt::ApplicationActive)prompt.reject();});
    input.setFocus();
    const bool accepted=prompt.exec()==QDialog::Accepted;
    setVaultEditor(draft);
    proof=accepted?input.takeSecret():std::shared_ptr<LockedSecret>{};input.clearSecret();
    return bool(proof);
  }
  void closePortableEditor() {
    if(!draft)return;
    auto form=std::exchange(draft,nullptr);
    if(editor==form)setVaultEditor(nullptr);
    detailStack->removeWidget(form);
    form->clear();form->hide();form->deleteLater();
  }
  void submitPortable() {
    if(!draft||!selectedRef(draft->ref)||draft->grant.bytes.size()!=16||draft->pending.bytes.isEmpty())return;
    Buffer payload;payload.bytes=reference(draft->ref);
    payload.bytes.append(draft->grant.bytes).append(draft->pending.bytes);
    wipe(draft->grant.bytes);wipe(draft->pending.bytes);
    request(MYPASS_PORTABLE_EDIT_BATCH,std::move(payload.bytes));
  }
  void savePortable() {
    if(!draft||editor!=draft||!isActiveWindow()||!selectedRef(draft->ref))return;
    auto form=draft;
    form->warn({});
    QJsonArray changes;bool sensitive=false;
    if(!form->changes(changes,sensitive))return;
    if(changes.isEmpty()){closePortableEditor();controls();return;}
    Buffer encoded;encoded.bytes=QJsonDocument(changes).toJson(QJsonDocument::Compact);
    changes={};
    if(encoded.bytes.size()>MYPASS_LOCAL_MAX_REQUEST-59-48){form->warn("The changes are too large to save.");return;}
    if(sensitive){
      QMessageBox prompt(QMessageBox::Question,"Save changes","Replace protected values or remove the selected fields?",
                         QMessageBox::Yes|QMessageBox::No,this);
      prompt.setDefaultButton(QMessageBox::No);setVaultEditor(&prompt);
      QShortcut lockPrompt(QKeySequence("Ctrl+L"),&prompt);
      connect(&lockPrompt,&QShortcut::activated,this,[this]{seal();});
      const bool confirmed=prompt.exec()==QMessageBox::Yes;
      setVaultEditor(draft);
      if(!confirmed||draft!=form||!selectedRef(form->ref))return;
    }
    if(form->reprompt&&!form->expires.hasExpired()&&!form->grant.bytes.isEmpty()){
      form->pending=std::move(encoded);submitPortable();return;
    }
    std::shared_ptr<LockedSecret> proof;
    if(form->reprompt&&!portableReauth(proof))return;
    if(form!=draft||!selectedRef(form->ref))return;
    form->pending=std::move(encoded);
    auto body=reference(form->ref);
    if(!requestWithProof(MYPASS_PORTABLE_EDIT_FORM,body,proof))portableEditError("Could not start the protected request.");
  }
  void portableEditError(const QString &text) {
#ifdef MYPASS_TEST_HARNESS
    std::fprintf(stderr,"Portable inline editor rejected: active=%d selected=%d draft=%d reason=%s\n",
                 int(isActiveWindow()),int(draft&&selectedRef(draft->ref)),int(draft!=nullptr),qPrintable(text));
#endif
    if(draft&&draft->inputs.isEmpty())closePortableEditor();
    if(draft){
      wipe(draft->grant.bytes);wipe(draft->pending.bytes);
      draft->warn(text);
    }else status.setStatusMessage(text);
    controls();
  }
  void receivePortableForm(const QByteArray &bytes,Ref expected) {
    if(!draft||!selectedRef(expected)||reference(expected)!=reference(draft->ref)||!isActiveWindow()){
      portableEditError("Return to the entry and try again.");return;
    }
    const auto data=QJsonDocument::fromJson(bytes).object();
    const auto token=passkeyBase64(data.value("grant").toString(),16,16);
    const auto fields=data.value("editors").toArray();
    if(!token||fields.isEmpty()||fields.size()>4096){
      portableEditError("Could not open this entry for editing.");return;
    }
    draft->grant.bytes=*token;draft->expires=QDeadlineTimer(115000);
    if(!draft->pending.bytes.isEmpty()){submitPortable();return;}
    if(!draft->populate(fields)){
      closePortableEditor();portableEditError("Could not read the editable fields.");return;
    }
    detailStack->addWidget(draft);
    connect(draft->buttons,&QDialogButtonBox::accepted,this,[this]{savePortable();});
    connect(draft->buttons,&QDialogButtonBox::rejected,this,[this]{
      if(!draft||busy)return;
      closePortableEditor();controls();
    });
    controls();
    if(auto title=draft->findChild<QLineEdit*>("portableTitle"))title->setFocus();
#ifdef MYPASS_TEST_HARNESS
    std::fprintf(stderr,"Portable inline editor opened: visible=%d selected=%d\n",int(draft->isVisible()),int(detailStack->currentWidget()==draft));
#endif
  }
  static constexpr int maxAttachment=1024*1024;
  QWidget *attachments=nullptr;
  QVBoxLayout *attachmentRows=nullptr;
  QString savePath;
  qint64 saveSize=-1;
  static bool attachmentName(const QString &name) {
    if (name.trimmed().isEmpty() || name=="." || name==".." || name.toUtf8().size()>255 ||
        name.contains('/') || name.contains('\\')) return false;
    for (auto ch:name) if (ch.category()==QChar::Other_Control) return false;
    return true;
  }
  void clearAttachments() {
    wipeText(savePath);saveSize=-1;
    attachments->hide();
    while (auto *item=attachmentRows->takeAt(0)) {
      auto *row=item->widget();
      for (auto *label:row->findChildren<QLabel*>()) label->clear();
      row->hide();row->deleteLater();delete item;
    }
  }
  void chooseAttachment(Ref expected,const QByteArray &id={},const QString &name={},int size=0) {
    if (editor || !selectedRef(expected) || !attachments->isVisible()) return;
    const auto owner=generation;
    const bool save=!id.isEmpty();
    hideReveal();
    QFileDialog picker(this,save?"Save attachment as":"Attach file (up to 1 MiB)");
    picker.setAcceptMode(save?QFileDialog::AcceptSave:QFileDialog::AcceptOpen);
    picker.setFileMode(save?QFileDialog::AnyFile:QFileDialog::ExistingFile);
    picker.setSupportedSchemes({"file"});
    if (save) picker.selectFile(name);
    else picker.setNameFilters({"All files (*)","Photos (*.jpg *.jpeg *.png *.webp *.heic *.avif)"});
    QShortcut lockPicker(QKeySequence("Ctrl+L"),&picker);
    connect(&lockPicker,&QShortcut::activated,this,[this]{seal();});
    setVaultEditor(&picker);
    const bool accepted=picker.exec()==QDialog::Accepted;
    setVaultEditor(nullptr);
    if (!accepted || owner!=generation || !selectedRef(expected) || picker.selectedFiles().size()!=1) return;
    const auto file=picker.selectedFiles().first();
    const QFileInfo info(file);
    if (!info.isAbsolute() || info.isSymLink() || !attachmentName(info.fileName())) {
      status.setStatusMessage("Choose a local file with a valid name.");return;
    }
    if (save) {
      const auto dest=info.dir().canonicalPath();
      const auto vault=QFileInfo(QFile::decodeName(path)).dir().canonicalPath();
      if (dest.isEmpty() || (!vault.isEmpty() && (dest==vault || dest.startsWith(vault+"/")))) {
        status.setStatusMessage("Choose a folder outside the vault.");return;
      }
      savePath=file;saveSize=size;
      request(MYPASS_READ_ATTACHMENT,reference(expected)+id);
      return;
    }
    local::Fd fd(::open(QFile::encodeName(file).constData(),O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK));
    struct stat st{};
    QFile input;
    if (fd.get()<0 || fstat(fd.get(),&st) || !S_ISREG(st.st_mode) ||
        !input.open(fd.get(),QIODevice::ReadOnly,QFileDevice::DontCloseHandle)) {
      status.setStatusMessage("Could not open that file.");return;
    }
    if (st.st_size>maxAttachment) {status.setStatusMessage("Choose a file no larger than 1 MiB.");return;}
    Buffer raw,encoded,payload;
    raw.bytes=input.read(maxAttachment+1);
    if (input.error()!=QFileDevice::NoError || raw.bytes.size()!=st.st_size) {
      status.setStatusMessage("Could not read the complete file. Try again.");return;
    }
    encoded.bytes=raw.bytes.toBase64();
    payload.bytes=reference(expected);
    auto header=QJsonDocument(QJsonObject{{"name",info.fileName()}}).toJson(QJsonDocument::Compact);
    header.chop(1);
    payload.bytes.reserve(32+header.size()+encoded.bytes.size()+12);
    payload.bytes.append(header).append(",\"data\":\"").append(encoded.bytes).append("\"}");
    request(MYPASS_ATTACH,std::move(payload.bytes));
  }
  void showAttachments(const QByteArray &bytes,Ref expected) {
    clearAttachments();
    const auto doc=QJsonDocument::fromJson(bytes);
    if (!doc.isArray()) {status.setStatusMessage("Could not list attachments.");return;}
    for (const auto &entry:doc.array()) {
      const auto obj=entry.toObject();
      const auto name=obj.value("name").toString();
      const int size=obj.value("size").toInt(-1);
      const auto text=obj.value("id").toString().toLatin1();
      const auto id=QByteArray::fromHex(text);
      if (obj.size()!=3 || !attachmentName(name) || size<0 || size>maxAttachment ||
          id.size()!=32 || id.toHex()!=text) {
        clearAttachments(); status.setStatusMessage("Invalid attachment list.");return;
      }
      auto *panel=new smallthingz::Panel(smallthingz::Surface::Content);
      auto *row=panel->box();row->setDirection(QBoxLayout::LeftToRight);
      row->setContentsMargins(12,8,8,8);
      auto *label=new QLabel;label->setTextFormat(Qt::PlainText);
      label->setWordWrap(true);label->setMinimumWidth(0);
      label->setText(name+"\n"+QLocale().formattedDataSize(size));
      auto *save=new smallthingz::IconButton("Save as…","document-save-as",QStyle::SP_DialogSaveButton);
      save->setObjectName("saveAttachment");
      row->addWidget(label,1);row->addWidget(save);
      attachmentRows->addWidget(panel);
      connect(save,&QToolButton::clicked,this,[this,expected,id,name,size]{chooseAttachment(expected,id,name,size);});
    }
    attachments->show();
  }
  void saveAttachment(Answer &a) {
    const auto destination=std::exchange(savePath,QString{});
    const auto size=std::exchange(saveSize,qint64(-1));
    if (!selectedRef({a.readItem,a.readRevision}) || destination.isEmpty() || !isVisible() ||
        size!=a.payload.bytes.size() || size>maxAttachment || QFileInfo(destination).isSymLink()) {
      status.setStatusMessage("Attachment was not saved.");return;
    }
    QSaveFile file(destination);
    if (!file.open(QIODevice::WriteOnly) ||
        !file.setPermissions(QFileDevice::ReadOwner|QFileDevice::WriteOwner) ||
        file.write(a.payload.bytes)!=size || stop || mypass_local_v2_now_ms()>=a.deadline || !file.commit()) {
      status.setStatusMessage("Could not save the attachment.");return;
    }
    status.setStatusMessage("Attachment saved.");
  }
  // A summary has at most one card per kind. These pointers refer only to
  // inert cards owned by portablePanel, never to fields from an earlier view.
  struct StagedCard {
    smallthingz::Panel *card=nullptr;
    QLabel *name=nullptr, *value=nullptr;
  };
  Ref stagedRef{};
  QHash<int,StagedCard> stagedCards;
  void discardPortableCard(QLayoutItem *item) {
    if (auto *widget=item->widget()) {
      // A verification dialog may still be unwinding a button callback.
      widget->hide();
      for (auto *button:widget->findChildren<QPushButton*>())
        QObject::disconnect(button,nullptr,this,nullptr);
      for (auto *label:widget->findChildren<QLabel*>()) {
        auto old=label->text(); label->clear(); wipeText(old);
      }
      widget->deleteLater();
    }
    delete item;
  }
  void clearPortableDetails() {
    stagedCards.clear(); stagedRef={};
    auto oldNotes=loginNotes.text(); loginNotes.clear(); loginNotes.hide(); wipeText(oldNotes);
    barcode.clear(); barcode.hide();
    clearAttachments();
    if (!portablePanel) return;
    portablePanel->hide();
    inlineRef={};
    while (auto *item=portablePanel->layout()->takeAt(0)) discardPortableCard(item);
  }
  void accessPortable(Ref expected,QPointer<QLabel> label,int kind,int pos,bool reprompt,bool clipboard) {
    if (!label || !isActiveWindow() || editor || !selectedRef(expected)) return;
    if (!clipboard && portableValue==label) { hideReveal(); return; }
    hideReveal();
    const auto epoch=generation;
    std::shared_ptr<LockedSecret> proof;
    if (reprompt && !portableReauth(proof)) return;
    if (!label || !label->isVisible() || generation!=epoch || !selectedRef(expected) || QApplication::activeModalWidget() ||
        inlineRef.id!=expected.id || inlineRef.revision!=expected.revision) return;
    portableValue=label;
    portableEpoch=revealEpoch; portableKind=quint8(kind); portableIndex=quint16(pos); portableCopy=clipboard;
    auto body=reference(expected);
    if (kind!=8) {
      body.append(char(kind));
      char indexBytes[2]; qToLittleEndian<quint16>(quint16(pos),indexBytes); body.append(indexBytes,2);
    }
    if(!requestWithProof(kind==8 ? MYPASS_PORTABLE_TOTP : MYPASS_PORTABLE_FIELD,body,proof))hideReveal();
  }
  void showPortableDetails(const QJsonObject &object,Ref expected,const Row *summary=nullptr) {
    auto *layout=static_cast<QVBoxLayout*>(portablePanel->layout());
    if (summary) {
      if (layout->count()) clearPortableDetails();
      stagedRef=expected;
    } else {
      if (!selectedRef(expected)) return;
      if (stagedRef.id!=expected.id || stagedRef.revision!=expected.revision)
        clearPortableDetails();
    }
    const bool reprompt=object.value("reprompt").toBool();
    int placed=0;
    auto field=[&](const QString &caption,const QString &text,int kind=0,int pos=0,bool maskedField=false) {
      // Only the first website can reuse the summary. Its final URL index
      // and every action come exclusively from this revision's preview.
      auto slot=summary ? StagedCard{} : stagedCards.take(kind);
      if (!slot.card) {
        slot.card=new smallthingz::Panel(smallthingz::Surface::Content);
        auto *row=slot.card->box();
        row->setDirection(QBoxLayout::LeftToRight);
        row->setContentsMargins(12,10,8,10); row->setSpacing(4);
        auto *pair=new QVBoxLayout; pair->setSpacing(3);
        slot.name=new QLabel;
        slot.value=new LockedDisplay;
        for (auto *label:{slot.name,slot.value}) {
          label->setTextFormat(Qt::PlainText);
          label->setWordWrap(true);
          label->setTextInteractionFlags(Qt::NoTextInteraction);
          label->setMinimumWidth(0);
          label->setSizePolicy(QSizePolicy::Ignored,QSizePolicy::Preferred);
          pair->addWidget(label);
        }
        slot.name->setFont(captionFont(font()));
        auto emphasis=font();emphasis.setBold(kind!=1);slot.value->setFont(emphasis);
        row->addLayout(pair,1);
        layout->insertWidget(placed,slot.card);
      } else {
        auto *row=slot.card->box();
        delete row->takeAt(row->count()-1); // summary's action spacer
        if (layout->itemAt(placed)->widget()!=slot.card) {
          layout->removeWidget(slot.card);
          layout->insertWidget(placed,slot.card);
        }
      }
      ++placed;
      auto *row=slot.card->box();
      auto *value=slot.value;
      slot.name->setText(caption);
      value->setAccessibleName(caption);
      if (!summary) value->setObjectName(QString("portableValue_%1_%2").arg(kind).arg(pos));
      clearLocked(value,maskedField ? QStringLiteral("••••••••") : text);
      if (summary) {
        row->addSpacing(maskedField?68:34);
        stagedCards.insert(kind,slot);
        return;
      }
      if (kind<=0) return;
      for (const bool clipboard:{false,true}) {
        if (!clipboard && !maskedField) continue;
        auto *button=new QPushButton;
        symbol(*button,clipboard?"edit-copy":"view-reveal",(clipboard?"Copy ":"Reveal ")+caption);
        button->setFixedSize(30,30);row->addWidget(button);
        connect(button,&QPushButton::clicked,this,[this,expected,value,button,kind,pos,reprompt,clipboard,maskedField]{
          if (!button->isVisible() || !selectedRef(expected) || !isActiveWindow() ||
              inlineRef.id!=expected.id || inlineRef.revision!=expected.revision) return;
          if (maskedField) accessPortable(expected,value,kind,pos,reprompt,clipboard);
          else { ClipboardLease::instance().publish(value->text()); copied(*button); }
        });
      }
    };
    // Use only the already authorized row metadata until the exact-revision
    // preview arrives. These cards have no callbacks or previous entry data.
    if (summary) {
      if (!summary->username.isEmpty()) field("Username",summary->username,2);
      if (summary->hasPassword) field("Password",{},3,0,true);
      if (summary->hasTotp) field("One-time code",{},8,0,true);
      if (!summary->origin.isEmpty()) field("Website",summary->origin,4);
      if (summary->hasPasskey) field("Passkey","Saved on this login",-1);
      portablePanel->setVisible(layout->count()>0);
      return;
    }
    const auto fields=object.value("fields").toArray();
    auto section=[&](int kind) {
      for (const auto &item:fields) {
        const auto f=item.toObject();
        if (f.value("kind").toInt()!=kind) continue;
        const int pos=f.value("index").toInt();
        const auto value=f.value("value");
        const bool hidden=reprompt || kind==3 || kind==6 || f.value("concealed").toBool() || !value.isString();
        auto caption=f.value("label").toString();
        if (kind==6 && caption!="Previous password") caption="Previous password · "+caption;
        field(caption,hidden?QString():value.toString(),kind,pos,hidden);
        if (kind==1 && !hidden) displayBarcode(value.toString());
      }
    };
    section(2); section(3);
    if (object.value("totp").toBool()) field("One-time code",{},8,0,true);
    else if (object.value("totp_present").toBool()) field("Authenticator","Unsupported format");
    section(4); section(7); section(5); section(1);
    int keyIndex=0;
    for (const auto &entry:object.value("passkeys").toArray()) {
      field("Passkey",passkeyCaption(entry.toObject(),reprompt),-1,keyIndex++);
    }
    const auto folder=object.value("folder").toString();
    if (!folder.isEmpty()) field("Folder",folder);
    section(6);
    // A missing or unsupported field must not leave its summary on screen.
    stagedCards.clear(); stagedRef={};
    while (layout->count()>placed) discardPortableCard(layout->takeAt(placed));
    inlineRef=expected;
    detailInfo.setVisible(!layout->count());
    portablePanel->setVisible(layout->count()>0);
    if (!reprompt && rows.at(index()).kind==7) request(MYPASS_ATTACHMENTS,reference(expected));
  }
  void openPortable(const QByteArray &bytes,Ref expected) {
    if(!selectedRef(expected))return;
    QJsonParseError error;const auto doc=QJsonDocument::fromJson(bytes,&error);
    const auto object=doc.object();
    const auto fields=object.value("fields").toArray(),keys=object.value("passkeys").toArray();
    if(error.error!=QJsonParseError::NoError||object.size()!=11||!object.value("title").isString()||
       !object.value("category").isString()||!object.value("reprompt").isBool()||
       !object.value("totp").isBool()||!object.value("totp_present").isBool()||!object.value("fields").isArray()||!object.value("passkeys").isArray()||
       fields.size()>4096||keys.size()>64)return;
    for (const auto &row:fields) {
      const auto f=row.toObject();
      const auto k=f.value("kind").toInt(-1), i=f.value("index").toInt(-1);
      const auto value=f.value("value");
      if (f.size()!=(value.isUndefined()?4:5) || k<1 || k>7 || i<0 || i>65535 ||
          !f.value("label").isString() || f.value("label").toString().size()>8192 ||
          !f.value("concealed").isBool() || !(value.isUndefined()||value.isNull()||value.isString())) return;
    }
    for(const auto &row:keys) {
      const auto key=row.toObject();
      if(key.size()!=3||!key.value("rp_id").isString()) return;
    }
    if (intent==ReadIntent::View) { showPortableDetails(object,expected); return; }
    if (intent!=ReadIntent::Edit || !isActiveWindow()) return;
    const bool reprompt=object.value("reprompt").toBool();
    std::shared_ptr<LockedSecret> proof;
    const bool approved=!reprompt||portableReauth(proof);
#ifdef MYPASS_TEST_HARNESS
    std::fprintf(stderr,"Portable inline editor proof: approved=%d selected=%d editor=%d modal=%d\n",
                 int(approved),int(selectedRef(expected)),int(bool(editor)),int(QApplication::activeModalWidget()!=nullptr));
#endif
    if(!approved||editor||!selectedRef(expected)||QApplication::activeModalWidget())return;
    draft=new PortableEditor(expected,isBarcode(rows.at(index())),object);
    draft->setParent(detailStack);draft->hide();
    setVaultEditor(draft);
    auto body=reference(expected);
    if(!requestWithProof(MYPASS_PORTABLE_EDIT_FORM,body,proof))portableEditError("Could not start the protected request.");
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
  static bool nativeCode(const Row &row) {
    return row.kind==5 || (row.kind==1 && row.hasTotp);
  }
  void requestCode(bool clipboard) {
    const int i=index();
    if (i<0 || i>=rows.size() || !nativeCode(rows.at(i)) ||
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
    const bool browse=active && !failed && !recovering() && !stop && !draft && !native;
    if(native)native->setEnabled(!busy&&!stop);
    if(draft)draft->setEnabled(!busy&&!stop);
    const bool ready=browse && !busy;
    const bool gate = !active && !recoveryOnly && !unsafe;
    const bool trash = inTrash;
    const int i = index();
    const bool selected = i >= 0 && i < rows.size() && !rows.at(i).conflict;
    browserBar->setVisible(active && bool(browserReply));
    fillLogin.setEnabled(ready && fillable());
    gateScroll->setVisible(gate);
    vaultPanel.setVisible(active);
    heading->setVisible(active || recoveryOnly);
    const bool empty = rows.isEmpty();
    const bool noItems=active && !visibleItems && trash==(kinds.currentIndex()==trashType);
    if (noItems) {
      emptyTitle->setText(!search.text().trimmed().isEmpty() ? "No matching items" :
          trash ? (empty ? "Trash is empty" : "No recent items in Trash") :
          kinds.currentIndex()==archiveType ? "Archive is empty" :
          empty && kinds.currentIndex()==0 ? "Use + to add your first item" : "No items in this folder");
      layoutEmptyList();
    } else emptyGlyph->hide();
    emptyTitle->setVisible(noItems);
    navigation->setEnabled(browse);
    findButton->setVisible(active && !empty);
    findButton->setEnabled(browse);
    groupButton->setVisible(active && !empty);
    groupButton->setEnabled(ready && !reviewing());
    reviewAction->setEnabled(ready && !trash && !reviewing() && !browserReply);
    reviewLabel.setVisible(active && reviewing());
    doneReview.setVisible(active && reviewing());
    doneReview.setEnabled(ready);
    newButton->setVisible(active && kinds.currentIndex()!=trashType);
    newButton->setEnabled(ready && !trash);
    const bool unlock = created || requiresUnlock;
    gateTitle.setText(!unlock && !incoming.isEmpty() ? tr("Unlock from MySync") : vaultName.text());
    if (gateOverlay) gateOverlay->setActive(gate && busy);
    if (syncOverlay && (!active || !busy || stop)) syncOverlay->setActive(false);
    adapt();
    status.setAlignment(active ? Qt::AlignLeft : Qt::AlignCenter);
    password.setVisible(gate);
    confirmation.setVisible(gate && directory && !unlock && incoming.isEmpty());
    confirmation.setEnabled(gate && !busy && !failed);
    settings->setVisible(active && directory);
    settings->setEnabled(ready);
    checkMySync.setVisible(gate && directory && isCreating() && incoming.isEmpty() &&
                           path.endsWith("/personal/vault.mypass"));
    checkMySync.setEnabled(!discovery && !busy && !failed && !stop);
    syncNow->setVisible(!linked.isEmpty());
    syncNow->setEnabled(ready && !linked.isEmpty() && !stop && !editor);
    sync->setChecked(!configuredLink.account.isEmpty());
    sync->setEnabled(ready && (configuredLink.state==LinkState::Unlinked || canUnlinkConfigured()));
    depositLogin.setVisible(gate && unlock && directory && !recovering() && directory->hasDepositKey());
    depositLogin.setEnabled(!busy && !failed && !stop);
    enter.setVisible(gate);
    enter.setEnabled(gate && !busy && !failed);
    password.setEnabled(gate && !busy && !failed);
    enter.setText(unlock || !incoming.isEmpty() ? "&Unlock" : "&Create vault");

    lock.setVisible(active || recoveryOnly);
    lock.setEnabled((active || recoveryOnly) && !stop.load());
    tree.setEnabled(browse);
    search.setEnabled(browse);
    add.setEnabled(ready && !trash);
    addLogin.setEnabled(ready && !trash);
    addCard.setEnabled(ready && !trash);
    addIdentity.setEnabled(ready && !trash);
    addTotp.setEnabled(ready && !trash);
    const auto kind = selected ? rows.at(i).kind : 0;
    edit.setEnabled(ready && !trash && selected && kind && kind!=5);
    reveal.setEnabled(ready && !trash && selected && kind == 1);
    copy.setEnabled(reveal.isEnabled());
    const bool authenticator=selected && !trash && nativeCode(rows.at(i));
    for(auto *b:{&showCode,&copyCode}) {
      b->setVisible(authenticator); b->setEnabled(ready&&authenticator);
    }
    codeCaption.setVisible(authenticator && kind==1);
    replaceSeed.setVisible(authenticator && kind==5);
    replaceSeed.setEnabled(ready && authenticator && kind==5);
    edit.setVisible(selected && kind!=5 && !trash);
    portablePanel->setEnabled(browse && !trash && selected);
    attachments->setEnabled(ready && !trash && selected);
    updateSupplemental(kind,selected,ready);
    copyUser->setEnabled(ready && kind==1 && !trash && !rows.at(i).username.isEmpty());
    for(auto *b:{&reveal,&copy}) b->setVisible(selected && kind == 1 && !trash);
    archiveItem.setVisible(selected && !trash);
    archiveItem.setEnabled(ready && !trash && selected);
    const bool archived=selected && rows.at(i).archived;
    symbol(archiveItem,archived?"archive-extract":"archive-insert",archived?"Unarchive":"Archive");
    move.setVisible(selected);
    kinds.setEnabled(browse);
    symbol(move,trash?"edit-undo":"edit-delete",trash?"Restore":"Move to Trash");
    move.setEnabled(browse && selected && (!movingOp || !inTrash) && !browserReply);
    resolve.setVisible(recoveryOnly && recovering());
    resolve.setEnabled(recoveryOnly && !busy && !failed && recovering());
    armPendingSync();
    if (ready && !editor && (pendingDetail || movingOp || refreshAfterMove || inTrash!=(kinds.currentIndex()==trashType)))
      QTimer::singleShot(0,this,[this]{continueActions();});
    if (switchState) switchState(canSwitch());
    if (createAfterLock && canSwitch()) {
      createAfterLock = false;
      QTimer::singleShot(0,this,[this]{if (anotherVault) anotherVault();});
    }
  }
  void filter(Id restore = {},bool openRestored=false) {
    visibleItems=0;
    QTreeWidgetItem *restoreItem = nullptr;

    const auto query=search.text().trimmed();
    const auto needle=foldSearch(query);
    const bool fuzzy=fuzzySearch && fuzzySearch->isChecked();
    bool reorder=false;
    const int category=kinds.currentIndex();
    const auto cutoff=recentTrash && recentTrash->isChecked() ?
        quint64(QDateTime::currentSecsSinceEpoch()-30*86400) : quint64(0);
    for (QTreeWidgetItemIterator iter(&tree,QTreeWidgetItemIterator::NoChildren); *iter; ++iter) {
      auto *it=*iter;
      const auto index=it->data(0,Qt::UserRole).toInt();
      const auto &r = rows.at(index);
      const bool included=categoryContains(r,category,cutoff);
      // Rank only visible candidates. Category changes run this filter again.
      if (!included || (!hiddenMoves.isEmpty() && hiddenMoves.contains(reference(r.ref)))) {
        it->setHidden(true);
        continue;
      }
      int rank=query.isEmpty()?0:4;
      if (!query.isEmpty() && index>=0 && size_t(index)<searchKeys.size())
        for (const auto &key:searchKeys[size_t(index)]) {
          rank=searchRank<char16_t>(key,needle,fuzzy,rank);
          if (!rank) break;
        }
      const bool match=rank<4;
      if (it->data(0,SearchRankRole).toInt()!=rank) {it->setData(0,SearchRankRole,rank);reorder=true;}
      it->setHidden(!match);
      if (!it->isHidden()) ++visibleItems;
      if (restore != Id{} && r.ref.id == restore && !r.conflict && !it->isHidden())
        restoreItem = it;

    }
    if (reorder) {
      QSignalBlocker silent(&tree);
      if (grouped()) {
        for (int i=0;i<tree.topLevelItemCount();++i) tree.topLevelItem(i)->sortChildren(0,Qt::AscendingOrder);
      } else tree.sortItems(0,Qt::AscendingOrder);
    }
    if (grouped()) {
      for (int i=0;i<tree.topLevelItemCount();++i) {
        auto *group=tree.topLevelItem(i);
        int count=0;
        for (int n=0;n<group->childCount();++n) count+=!group->child(n)->isHidden();
        group->setHidden(!count);
        group->setData(0,smallthingz::SummaryDelegate::Subtitle,
                       count==1 ? QStringLiteral("1 item") : QString::number(count)+" items");
        if (count && !query.isEmpty()) group->setExpanded(true);
      }
    }
    if (tree.currentItem() && tree.currentItem()->isHidden()) {
      ++selectionEpoch;
      if (rowMenu) rowMenu->close();
    }
    if (restore != Id{}) {
      // No stale revision, reveal or read intent is carried into new rows.
      QSignalBlocker block(&tree);
      if(openRestored&&restoreItem){
        if(restoreItem->parent())restoreItem->parent()->setExpanded(true);
        tree.setCurrentItem(restoreItem,0,QItemSelectionModel::ClearAndSelect);
      }else if (tree.currentItem()!=restoreItem) tree.setCurrentItem(restoreItem);
    }
    if (active && !busy && !recovering()) {
      status.setStatusMessage(currentStatus());
    }
    showDetail();
    controls();
    scheduleIconRefresh();
  }
  void currentIconViewport(bool admit) {
    if (!active || !fetchIcons || !fetchIcons->isChecked() || !tree.isVisible()) {
      mp::pauseFavicons(&tree);return;
    }
    mp::beginVisibleFavicons();
    QList<QPair<QTreeWidgetItem*,QString>> targets;
    const int bottom=tree.viewport()->height();
    for (auto *item=tree.itemAt(1,0); item && tree.visualItemRect(item).top()<bottom; item=tree.itemBelow(item)) {
      if (!item->data(0,Qt::UserRole).isValid()) continue;
      const int i=item->data(0,Qt::UserRole).toInt();
      if (i<0 || i>=rows.size()) continue;
      const auto &row=rows.at(i);
      if (categoryIndex(row.kind)==1 && !row.trashed && !row.conflict && !row.archived) {
        mp::markVisibleFavicon(row.origin);
        targets.append({item,row.origin});
      }
    }
    // Retire old viewport candidates before admitting the new ones. A full
    // previous viewport cannot block the current viewport's cache requests.
    mp::endVisibleFavicons(&tree);
    if(admit)for(const auto &target:targets)mp::favicon(&tree,target.first,target.second);
  }
  void updateLoginIcons(){currentIconViewport(true);}
  void scheduleIconRefresh(){
    currentIconViewport(false); // Cancel stale work even during endless scrolling.
    iconRefresh.start();      // Debounce only admission, not cancellation.
  }
  void showRows(bool openRestored=false) {
    // Reuse unchanged revisions, including their cached icons and selection.
    QSignalBlocker silent(&tree);
    if (restoreSelection==Id{}) { tree.clearSelection(); tree.setCurrentItem(nullptr); }
    constexpr int Revision=Qt::UserRole+2, GroupName=Qt::UserRole+3;
    QHash<QByteArray,QTreeWidgetItem*> previous;
    QMap<QString,QTreeWidgetItem*> oldGroups;
    for (QTreeWidgetItemIterator it(&tree); *it; ++it) {
      auto *item=*it;
      if (item->childCount()) oldGroups.insert(item->data(0,GroupName).toString(),item);
      else previous.insert(item->data(0,Revision).toByteArray(),item);
    }
    // Remove stale rows first. Deleting a first row must not move all survivors.
    QSet<QByteArray> wanted;
    for (const auto &row:std::as_const(rows)) {
      const auto key=reference(row.ref);
      if (!reviewing() || duplicateGroups.contains(key)) wanted.insert(key);
    }
    for (auto it=previous.begin();it!=previous.end();) {
      if (wanted.contains(it.key())) { ++it; continue; }
      delete it.value();
      it=previous.erase(it);
    }
    QHash<QTreeWidgetItem*,int> offsets;
    auto place=[](QTreeWidgetItem *parent,int pos,QTreeWidgetItem *item){
      if (parent->child(pos)==item) return;
      if (item->treeWidget()) {
        auto *owner=item->parent() ? item->parent() : item->treeWidget()->invisibleRootItem();
        owner->takeChild(owner->indexOfChild(item));
      }
      parent->insertChild(pos,item);
    };
    tree.setRootIsDecorated(grouped());
    QMap<QString,QTreeWidgetItem *> groups;
    clearSearchKeys();
    searchKeys.reserve(rows.size());
    for (int i = 0; i < rows.size(); ++i) {
      const auto &r = rows.at(i);
      const bool login=categoryIndex(r.kind)==1;
      const auto hosts=loginHosts(r.origin);
      const auto primaryHost=hosts.value(0);
      std::vector<std::u16string> keys;
      keys.reserve(hosts.size()+1+(!login || hosts.isEmpty())+(r.kind==0)+
                   (login && hosts.isEmpty() && r.username.isEmpty()));
      for (const auto &host:hosts) keys.push_back(foldSearch(host));
      keys.push_back(foldSearch(r.username));
      if (!login || hosts.isEmpty()) keys.push_back(foldSearch(r.title));
      if (r.kind==0) keys.push_back(foldSearch(kindName(0)));
      if (login && hosts.isEmpty() && r.username.isEmpty()) keys.push_back(u"login");
      searchKeys.push_back(std::move(keys));
      const auto ref=reference(r.ref);
      const int duplicate=duplicateGroups.value(ref);
      if (reviewing() && !duplicate) continue;
      auto hex = ref.left(16).toHex();
      auto *parent=tree.invisibleRootItem();
      if (grouped()) {
        const auto key=duplicate ? QString::number(duplicate).rightJustified(6,'0') : groupKey(r,grouping,primaryHost);
        auto &group=groups[key];
        if (!group) {
          auto label=key.isEmpty() ? QStringLiteral("Ungrouped") : key;
          if (duplicate) {
            const auto host=groupKey(r,Group::Site,primaryHost);
            label=QString("Group %1").arg(duplicate);
            if (!host.isEmpty()) label+=" · "+host;
          }
          group=oldGroups.take(key);
          if (group) group->setText(0,label);
          else {
          group=new QTreeWidgetItem(QStringList{label});
          group->setData(0,GroupName,key);
          group->setData(0,Qt::UserRole,-1);
          group->setFlags(Qt::ItemIsEnabled);
          group->setIcon(0,glyph("folder"));
          }
        }
        parent=group;
      }
      auto *item=previous.take(ref);
      const bool fresh=!item;
      if (fresh) {
        item=new RankedRow;
        item->setData(0,Revision,ref);
        item->setData(0,Qt::UserRole+1,QString::fromLatin1(hex));
        item->setText(0,login ? loginLabel(primaryHost,r.username) :
                        r.title.isEmpty() ? kindName(r.kind) : r.title);
        item->setText(2,r.username);
        item->setIcon(0,login ? loginIcon(primaryHost) : glyph(typeSymbol(categoryIndex(r.kind))));
      }
      item->setText(1,r.conflict ? "Conflict" : kindName(r.kind));
      item->setData(0,Qt::UserRole,i);
      item->setData(0,SearchRankRole,-1);
      place(parent,offsets[parent]++,item);
      QString subtitle = r.conflict ? QString("Conflict") : !r.username.isEmpty() ? r.username :
                         categoryIndex(r.kind)==1 ? kindName(r.kind) :
                         !r.origin.isEmpty() ? r.origin : kindName(r.kind);
      if (categoryIndex(r.kind)==1 && !r.conflict && subtitle==item->text(0)) subtitle=kindName(r.kind);
      item->setData(0, smallthingz::SummaryDelegate::Subtitle, subtitle);
      item->setData(0, Qt::AccessibleDescriptionRole, subtitle);
    }
    qDeleteAll(previous);
    qDeleteAll(oldGroups);
    if (!groups.isEmpty()) {
      auto *other=groups.take(QString());
      auto ordered=groups.values();
      if (other) ordered.append(other);
      int n=0;
      for (auto *group:ordered) {
        const bool fresh=!group->treeWidget();
        place(tree.invisibleRootItem(),n++,group);
        if (fresh) group->setExpanded(true);
      }
    }
    silent.unblock();
    tree.header()->setSectionResizeMode(0, QHeaderView::Stretch);
    tree.header()->setVisible(false);
    tree.setColumnHidden(1,true);
    tree.setColumnHidden(2,true);
    tree.header()->setStretchLastSection(false);
    filter(std::exchange(restoreSelection, Id{}),openRestored);
    verifyRememberedLive();
  }
  void reload(bool preserveSelection = true) {
    refreshAfterMove=false;
    Id previous{};
    const auto i = index();
    if (preserveSelection && active && i >= 0 && i < rows.size() && !rows.at(i).conflict)
      previous = rows.at(i).ref.id;
    hideReveal();
    previewTotal=0;
    refreshingList=true;
    loadingRows.clear();
    restoreSelection = previous;
    request(inTrash ? MYPASS_PREVIEW_PORTABLE_TRASH : MYPASS_PREVIEW_PORTABLE_LIVE,
            previewOffset(0));
  }
  void seal() {
    // Explicit Lock owns root revocation even when an independent
    // non-revoking actor retirement already holds the local stop gate.
    if(!cache.forget())setResumeUnavailable(false);else sessionWarning.clear();
    if(active||recoveryOnly||busy)retire(false,false,false);
  }
  // This path also handles a failed promotion, when active was never true.
  void retire(bool afterFailure = false, bool missing = false, bool revokeBoot = false) {
    if (stop.exchange(true))
      return;
    const bool interruptedGateAuthentication=std::exchange(gateAuthenticationInFlight,false);
    bootGatePending=false;bootGateInput=false;
    finishList(nullptr);
    finishBrowser(nullptr);
    finishPasskey(nullptr);
    finishNativeFill(nullptr);
    if (revokeSsh) revokeSsh();
    finishSsh(nullptr);
    ++generation;
    moves.clear();movingOp=dispatchedMoves=0;refreshAfterMove=false;
    hiddenMoves.clear();moveWarning.clear();cleanupRequested=false;
    refreshingList=false;
    duplicateGroups.clear();
    iconRefresh.stop();
    if (fetchIcons && fetchIcons->isChecked()) mp::clearFavicons(&tree);
    for (auto &r:loadingRows) for(auto *v:{&r.title,&r.username,&r.origin}) wipeText(*v);
    loadingRows.clear();
    active = false;
    openItemKey.clear();rememberedOpen=initialOpen={};deferredOpen=false;
    recoveryOnly = false;
    if(revokeBoot){
      if (!cache.forget()) setResumeUnavailable(false);
      else sessionWarning.clear();
    }
    syncWake.stop();
    syncRetry.stop();
    pendingSync = false;
    staleItemRefresh = false;
    importNotice.clear();
    linked.clear();
    syncWarning.clear();
    busy = true;
    controls();
    if(auto modal=qobject_cast<QDialog*>(editor.data()))modal->reject();
    closeNative();closePortableEditor();
    clearRows();
    findButton->setChecked(false);
    search.setText({});
    password.clearSecret();
    confirmation.clearSecret();
    status.setStatusMessage({});
    QMetaObject::invokeMethod(
        worker,
        [this, afterFailure, missing, interruptedGateAuthentication] {
          // An interrupted unlock/create may have returned canceled while
          // its original Rust worker is still Working. Join that one actor
          // before the gate can accept a new password. An ordinary lock
          // keeps the existing bound worker and its secure generation.
          int closed = MYPASS_OK;
          if (opened && (interruptedGateAuthentication || core.lock() != MYPASS_OK)) {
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
                  status.setStatusMessage("Shutdown unconfirmed. Quit MyPass.");
                else if (missing)
                  status.setStatusMessage("Receipt or vault missing. Writes remain "
                                 "blocked. Restore the original vault before "
                                 "retrying verification.");
                else if (recovering())
                  status.setStatusMessage("Locked. Unlock this vault to check the "
                                 "pending receipt.");
                else if (afterFailure)
                  status.setStatusMessage("Request failed. Vault locked.");
                else
                  status.setStatusMessage(sessionWarning);
                status.setStatusMessage(withRetirementWarning(status.statusMessage(),sessionWarning));
                controls();
                if (!failed && !unsafe) password.setFocus();
              },
              Qt::QueuedConnection);
        },
        Qt::QueuedConnection);
  }
  struct NativeEditor : EditorPanel {
    Ref ref;
    int pending=0;
    bool stale=false;
    QLineEdit *title;
    QLabel *revealed=nullptr;
    QTimer hideTimer;
    MaskOnDeactivate revealGuard;
    NativeEditor(const QString &heading,Ref expected,const QString &titleName,const QString &initial={})
        :EditorPanel(heading,"native"),ref(expected),revealGuard([this]{mask();}) {
      title=line(titleName,initial);
      hideTimer.setSingleShot(true);hideTimer.setInterval(5000);
      connect(&hideTimer,&QTimer::timeout,this,[this]{mask();});
      connect(qApp,&QGuiApplication::applicationStateChanged,this,[this](Qt::ApplicationState state){
        if(state!=Qt::ApplicationActive)mask();
      });
      installEventFilter(&revealGuard);
    }
    QFormLayout *group(){
      auto panel=new smallthingz::Panel(smallthingz::Surface::Content);content->addWidget(panel);
      auto box=panel->box();box->setContentsMargins(12,10,12,10);
      auto rows=new QFormLayout;box->addLayout(rows);
      smallthingz::compactForm(*rows);rows->setContentsMargins(0,0,0,0);
      rows->setRowWrapPolicy(QFormLayout::WrapAllRows);
      rows->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
      rows->setVerticalSpacing(5);return rows;
    }
    static QLineEdit *line(const QString &name,const QString &text={},int limit=512,bool secret=false){
      QLineEdit *input=secret?new SecretLineEdit(QString{}):new QLineEdit;
      input->setObjectName(name);input->setMaxLength(limit+1);input->setText(text);
      input->setInputMethodHints(input->inputMethodHints()|Qt::ImhSensitiveData|Qt::ImhNoPredictiveText);
      input->setDragEnabled(false);return input;
    }
    static QPlainTextEdit *multiline(const QString &name,const QString &text,int lines=4){
      auto input=new QPlainTextEdit;input->setObjectName(name);input->setUndoRedoEnabled(false);
      input->setInputMethodHints(Qt::ImhSensitiveData|Qt::ImhNoPredictiveText);
      input->setPlainText(text);input->setFixedHeight(input->fontMetrics().lineSpacing()*lines+14);
      return input;
    }
    void mask(){
      hideTimer.stop();
      if(revealed){clearLocked(revealed);revealed->hide();}
    }
    // Never expose a password or card secret in a selectable text widget.
    QPushButton *revealButton(QLineEdit *field,const QString &name,const QString &labelName){
      if(!revealed){
        revealed=new LockedDisplay;revealed->setObjectName(labelName);
        revealed->setTextFormat(Qt::PlainText);revealed->setTextInteractionFlags(Qt::NoTextInteraction);
        revealed->setOpenExternalLinks(false);revealed->setWordWrap(true);
        revealed->setSizePolicy(QSizePolicy::Ignored,QSizePolicy::Preferred);revealed->hide();
      }
      auto button=new QPushButton;button->setObjectName(name);button->setAutoDefault(false);
      symbol(*button,"view-reveal","Hold to reveal");button->setFixedSize(30,30);
      connect(button,&QPushButton::pressed,this,[this,field]{
        mask();
        if(isActiveWindow()&&isEnabled()&&field->isVisible()&&!field->text().isEmpty()){
          if(revealLocked(revealed,field->text())){revealed->show();hideTimer.start();}
        }
      });
      connect(button,&QPushButton::released,this,[this]{mask();});
      connect(field,&QLineEdit::textChanged,this,[this]{mask();});
      return button;
    }
    virtual void clear(){
      mask();
      for(auto field:findChildren<QLineEdit*>()){
        auto text=field->text();field->setText({});wipeText(text);
      }
      for(auto field:findChildren<QPlainTextEdit*>())field->clear();
    }
  };
  NativeEditor *native=nullptr;
  bool canEditNative(bool fresh,Ref expected) const {
    return active&&!editor&&!inTrash&&!busy&&!stop&&!failed&&!recovering()&&(fresh||selectedRef(expected));
  }
  bool ownsNative(NativeEditor *form) const {
    return form&&native==form&&editor==form&&active&&!busy&&!stop&&!failed&&!inTrash&&!recovering()&&
           (form->ref.id==Id{}||selectedRef(form->ref));
  }
  void closeNative() {
    if(!native)return;
    auto form=std::exchange(native,nullptr);setVaultEditor(nullptr);
    detailStack->removeWidget(form);form->hide();form->clear();form->deleteLater();
  }
  void cancelNative(NativeEditor *form) {
    if(native!=form||busy)return;
    const bool refresh=form->stale;
    closeNative();
    if(refresh)reload();else controls();
  }
  void showNative(NativeEditor *form) {
    hideReveal();native=form;setVaultEditor(form);
    form->content->addStretch();
    detailStack->addWidget(form);window()->installEventFilter(&form->revealGuard);
    connect(form->buttons,&QDialogButtonBox::rejected,form,[this,form]{cancelNative(form);});
    auto escape=new QShortcut(QKeySequence(Qt::Key_Escape),form);
    escape->setContext(Qt::WidgetWithChildrenShortcut);
    connect(escape,&QShortcut::activated,form,[this,form]{cancelNative(form);});
    controls();form->title->setFocus();
  }
  void writeNative(NativeEditor *form,int op,QByteArray bytes) {
    if(!ownsNative(form)){wipe(bytes);return;}
    form->mask();form->warn({});form->pending=op;
    request(op,std::move(bytes));
  }
  void newBarcode() { editNote(true,{},{},{},true); }
  void editNote(bool fresh,QString title={},QString body={},Ref expected={},bool creatingBarcode=false) {
    if(!canEditNative(fresh,expected))return;
    const auto initialKind=!fresh&&title.startsWith("Barcode: ")?barcodeKind(body):QString{};
    const bool code=creatingBarcode||!initialKind.isEmpty();
    if(!initialKind.isEmpty()){title.remove(0,9);body.remove(0,initialKind.size()+1);}
    struct NoteForm final : NativeEditor {
      using NativeEditor::NativeEditor;
      QString titleText,body,shown;
      void clear() override {
        NativeEditor::clear();wipeText(titleText);wipeText(body);wipeText(shown);
      }
    };
    auto form=new NoteForm(code?(fresh?"New barcode":"Edit barcode"):(fresh?"New secure note":"Edit secure note"),
                           expected,"noteTitle",title);
    form->titleText=std::move(title);form->body=std::move(body);
    auto text=NativeEditor::multiline("noteBody",form->body,code?5:10);
    form->shown=editablePlainText(*text);
    auto fields=form->group();fields->addRow(code?"&Name":"&Title",form->title);
    fields->addRow(code?"&Value":"&Body",text);
    auto formats=code?barcodeFormats(*form->buttons,initialKind):nullptr;
    connect(form->buttons,&QDialogButtonBox::accepted,form,[this,form,text,formats,fresh,initialKind]{
      if(!ownsNative(form))return;
      auto name=form->title->text();
      if(name.trimmed().isEmpty()||!SupplementalData::fits(name,formats?503:512)){
        form->warn("Enter a valid title.");form->title->setFocus();wipeText(name);return;
      }
      auto body=unchangedField(editablePlainText(*text),form->shown,form->body);
      const auto kind=formats?selectedBarcode(*formats,body):QString{};
      if((formats&&!validBarcode(kind,body))||!SupplementalData::fits(body,65536)){
        form->warn(formats?"Check the value or change the barcode format.":"The note exceeds 65,536 UTF-8 bytes.");
        text->setFocus();wipeText(name);wipeText(body);return;
      }
      if(!fresh&&form->titleText==name&&form->body==body&&initialKind==kind){
        wipeText(name);wipeText(body);cancelNative(form);return;
      }
      if(formats){name.prepend("Barcode: ");body.prepend(kind+"\n");}
      auto bytes=note(name,body);wipeText(name);wipeText(body);
      if(!fresh)bytes.prepend(reference(form->ref));
      writeNative(form,fresh?MYPASS_INSERT:MYPASS_REPLACE,std::move(bytes));
    });
    showNative(form);
  }
  // Only the append-only helper sees the new login. It cannot open the vault.
  bool sendDeposit(const QByteArray &bytes) {
    Id origin{};
    PendingWrite pending;
    if (stop || bytes.size() > 65536 || !directory->prepare(false, origin, pending) ||
        origin == Id{} || origin != expectedOrigin || pending.id != Id{} ||
        !directory->hasDepositKey()) return false;
    QProcess child;
    child.setStandardErrorFile(QProcess::nullDevice());
    child.start(ownCommand(), {"sync", "deposit"});
    if (!child.waitForStarted(3000) || stop || child.write(bytes) != bytes.size()) return false;
    child.closeWriteChannel();
    QDeadlineTimer deadline(10000);
    while (child.state() != QProcess::NotRunning) {
      if (stop || deadline.hasExpired() || child.bytesAvailable() > 3) {
        child.kill();
        child.waitForFinished();
        return false;
      }
      child.waitForFinished(50);
    }
    return child.exitStatus() == QProcess::NormalExit && child.exitCode() == 0 &&
           child.readAllStandardOutput() == "OK\n" && directory->check(false);
  }

  void queueLogin(const LoginData &login) {
    auto input = std::make_shared<Buffer>();
    input->bytes = QJsonDocument(QJsonObject{
        {"op", "deposit"}, {"path", QString::fromUtf8(path)}, {"title", login.title},
        {"origin", login.origin}, {"username", login.username}, {"password", login.password}
    }).toJson(QJsonDocument::Compact);
    input->bytes.append('\n');
    busy = true;
    status.setStatusMessage({});
    progress.setAccessibleName("Saving login");
    controls();
    QMetaObject::invokeMethod(worker, [this, input, epoch = generation] {
      const bool saved = sendDeposit(input->bytes);
      wipe(input->bytes);
      QMetaObject::invokeMethod(this, [this, epoch, saved] {
        if (epoch != generation) return;
        busy = false;
        progress.setAccessibleName("Opening vault");
        controls();
        status.setStatusMessage(saved ? "Login saved. Unlock to add it to the vault."
                             : "Could not confirm the save. Unlock and check before retrying.");
        password.setFocus();
      }, Qt::QueuedConnection);
    }, Qt::QueuedConnection);
  }

  void editLogin(bool fresh,LoginData &original,Ref expected={},bool deposit=false) {
    const auto epoch=generation;
    auto mayDeposit=[this,epoch]{
      return generation==epoch&&!busy&&!recovering()&&!failed&&!stop&&!active&&!unsafe&&
             !recoveryOnly&&(created||requiresUnlock)&&directory&&directory->hasDepositKey();
    };
    if(deposit?(!fresh||editor||!mayDeposit()):!canEditNative(fresh,expected))return;
    struct LoginForm final : NativeEditor {
      using NativeEditor::NativeEditor;
      LoginData old;
      QString shownNotes;
      void clear() override {
        NativeEditor::clear();wipeText(shownNotes);
        for(auto value:{&old.title,&old.username,&old.origin,&old.password,&old.notes,&old.setup})wipeText(*value);
      }
    };
    auto form=new LoginForm(deposit?"Save a login while locked":fresh?"New login":"Edit login",
                            expected,"loginTitle",original.title);
    form->old=std::move(original);
    auto fields=form->group();
    if(deposit){
      auto help=new QLabel("Unlock this vault later to add the saved login.");help->setWordWrap(true);
      fields->addRow(help);
    }
    auto origin=NativeEditor::line("loginOrigin",form->old.origin,2048);
    auto user=NativeEditor::line("loginUsername",form->old.username,1024);
    auto secret=NativeEditor::line("loginPassword",form->old.password,4096,true);
    origin->setPlaceholderText("example.com");
    form->title->setParent(form);form->title->hide();
    fields->addRow("&Site / app",origin);
    fields->addRow("&Username",user);
    auto passwordRow=new QHBoxLayout;passwordRow->addWidget(secret,1);
    passwordRow->addWidget(form->revealButton(secret,"loginReveal","loginRevealedPassword"));
    fields->addRow("Password",passwordRow);fields->addRow(form->revealed);
    auto length=new QSpinBox;length->setRange(12,64);length->setObjectName("generatorLength");
    if(auto current=generatorSettings())length->setValue(current->length);else length->setValue(24);
    auto generate=new QPushButton("Generate");generate->setIcon(glyph("view-refresh"));
    generate->setObjectName("generatePassword");generate->setAutoDefault(false);
    auto generatorOptions=new QPushButton(glyph("configure"),"Options");generatorOptions->setAutoDefault(false);
    generatorOptions->setObjectName("generatorOptions");
    auto menu=new QMenu(generatorOptions);generatorOptions->setMenu(menu);
    QList<QAction*> choices;
    for(const auto &label:QStringList{"Lowercase","Uppercase","Numbers","Symbols","Avoid similar characters"}){
      auto choice=menu->addAction(label);choice->setCheckable(true);choices.append(choice);
    }
    auto refreshGenerator=[length,choices]{if(auto x=generatorSettings()){QSignalBlocker block(length);length->setValue(x->length);
      for(int i=0;i<choices.size();++i){QSignalBlocker action(choices[i]);choices[i]->setChecked(i==4?x->avoid:bool(x->classes&(1<<i)));}}};
    connect(menu,&QMenu::aboutToShow,form,refreshGenerator);refreshGenerator();
    connect(length,&QSpinBox::valueChanged,form,[length,form,refreshGenerator](int value){if(!generatorSettings("length",value)){refreshGenerator();form->warn("Could not save generator settings.");}});
    for(int i=0;i<choices.size();++i)connect(choices[i],&QAction::toggled,form,[i,form,refreshGenerator](bool on){
      if(!generatorSettings(i==4?QString("avoid"):QString("class%1").arg(i),on)){refreshGenerator();form->warn("Keep at least one character type.");}});
    auto generatorRow=new QHBoxLayout;generatorRow->addWidget(length);generatorRow->addWidget(generatorOptions);generatorRow->addWidget(generate);
    fields->addRow("Length",generatorRow);
    connect(generate,&QPushButton::clicked,form,[form,secret,refreshGenerator]{
      auto x=generatorSettings();if(!x){form->warn("Could not read generator settings.");return;}
      refreshGenerator();auto generated=generatePassword(*x);secret->setText(generated);wipeText(generated);
    });
    QPlainTextEdit *notes=nullptr;
    QComboBox *setupMode=nullptr;
    QLineEdit *setup=nullptr;
    QDialog *locked=nullptr;
    if(deposit){
      locked=new QDialog(this);locked->setObjectName("loginEditor");locked->setWindowTitle(form->windowTitle());
      locked->setAttribute(Qt::WA_DeleteOnClose);
      auto layout=new QVBoxLayout(locked);layout->addWidget(form);locked->resize(440,550);
      setVaultEditor(locked);
      locked->installEventFilter(&form->revealGuard);
      connect(form->buttons,&QDialogButtonBox::rejected,locked,&QDialog::reject);
      auto shortcut=new QShortcut(QKeySequence("Ctrl+L"),locked);
      connect(shortcut,&QShortcut::activated,locked,&QDialog::reject);
      connect(locked,&QDialog::finished,this,[this,form,locked]{
        form->clear();if(editor==locked)setVaultEditor(nullptr);
      });
    }else{
      auto extras=form->group();
      setup=NativeEditor::line("loginTotp",{},8192,true);
      setup->setPlaceholderText("Base32 key or otpauth://totp/ URI");
      if(form->old.hasTotp){
        setupMode=new QComboBox;setupMode->setObjectName("loginTotpMode");
        setupMode->addItems({"Keep existing","Replace","Remove"});
        extras->addRow("Authenticator",setupMode);extras->addRow(setup);setup->hide();
        connect(setupMode,&QComboBox::currentIndexChanged,form,[setup](int mode){
          setup->setVisible(mode==1);if(mode!=1)setup->setText({});
        });
      }else extras->addRow("Authenticator",setup);
      notes=NativeEditor::multiline("loginNotes",form->old.notes);
      form->shownNotes=editablePlainText(*notes);extras->addRow("&Notes",notes);
    }
    connect(form->buttons,&QDialogButtonBox::accepted,form,[this,form,locked,mayDeposit,origin,user,secret,setupMode,setup,notes,fresh]{
      form->mask();
      if(locked?(!mayDeposit()||editor!=locked):!ownsNative(form))return;
      LoginData accepted;
      accepted.origin=origin->text();
      accepted.username=user->text();accepted.password=secret->text();
      accepted.title=form->old.title;
      if (fresh || accepted.title.trimmed().isEmpty()) {
        accepted.title=loginDisplay(accepted.origin,accepted.username);
        if (accepted.title.trimmed().isEmpty() || accepted.title.toUtf8().size()>512) accepted.title="Login";
      }
      if(!locked){
        accepted.notes=unchangedField(editablePlainText(*notes),form->shownNotes,form->old.notes);
        accepted.writeNotes=accepted.notes!=form->old.notes;
        accepted.setup=setup->text();
        accepted.writeSetup=setupMode?setupMode->currentIndex()!=0:!accepted.setup.isEmpty();
        if(setupMode&&setupMode->currentIndex()==1&&accepted.setup.trimmed().isEmpty()){
          form->warn("Enter a replacement setup key or choose Keep existing.");setup->setFocus();return;
        }
      }
      if(!accepted.valid()){
        form->warn("Enter a password and check the field lengths.");return;
      }
      if(locked){locked->accept();queueLogin(accepted);return;}
      if(!fresh&&accepted.same(form->old)){cancelNative(form);return;}
      auto data=accepted.encoded();
      if(!fresh)data.prepend(reference(form->ref));
      writeNative(form,fresh?MYPASS_INSERT:MYPASS_REPLACE,std::move(data));
    });
    if(locked)locked->open();
    else showNative(form);
    user->setFocus();
  }
  void editSupplemental(bool fresh,SupplementalData &original,Ref expected={}) {
    if(!canEditNative(fresh,expected))return;
    const bool card=original.card();
    struct SupplementalForm final : NativeEditor {
      using NativeEditor::NativeEditor;
      SupplementalData old{SupplementalKind::Card};
      QString shownAddress;
      void clear() override {
        NativeEditor::clear();wipeText(shownAddress);
        for(auto value:{&old.title,&old.holder,&old.number,&old.cvv,&old.name,&old.email,&old.phone,&old.address,&old.lastFour})wipeText(*value);
      }
    };
    auto form=new SupplementalForm(card?(fresh?"New card":"Edit card"):(fresh?"New identity":"Edit identity"),
                                   expected,"supplementalTitle",original.title);
    form->old=std::move(original);
    auto fields=form->group();fields->addRow("&Title",form->title);
    if(card){
      auto holder=NativeEditor::line("cardHolder",form->old.holder);
      fields->addRow("&Cardholder",holder);
      auto secrets=form->group();
      auto secretRow=[form,secrets,fresh](bool number){
        const QString name=number?"cardNumber":"cardCvv";
        auto field=NativeEditor::line(name,{},number?19:4,true);
        auto button=form->revealButton(field,number?"cardRevealNumber":"cardRevealCvv","cardRevealed");
        const QString label=number?"Card number":"Security code (optional)";
        auto row=new QHBoxLayout;row->addWidget(field,1);row->addWidget(button);
        QComboBox *mode=nullptr;
        if(fresh)secrets->addRow(label,row);
        else{
          mode=new QComboBox;mode->setObjectName(name+"Mode");
          mode->addItem(number?"Keep •••• "+form->old.lastFour:QString("Keep"),int(SupplementalSecretMode::Keep));
          mode->addItem("Replace",int(SupplementalSecretMode::Replace));
          if(!number)mode->addItem("Clear",int(SupplementalSecretMode::Clear));
          secrets->addRow(label,mode);secrets->addRow(row);
          field->hide();button->hide();
          connect(mode,&QComboBox::currentIndexChanged,form,[form,field,button,mode]{
            form->mask();field->setText({});
            const bool replace=mode->currentData().toInt()==int(SupplementalSecretMode::Replace);
            field->setVisible(replace);button->setVisible(replace);
          });
        }
        return std::make_pair(field,mode);
      };
      const auto number=secretRow(true);
      auto month=new QSpinBox;month->setObjectName("cardMonth");month->setRange(1,12);month->setValue(form->old.month);
      auto year=new QSpinBox;year->setObjectName("cardYear");year->setRange(1000,9999);year->setValue(form->old.year);
      auto expiry=new QHBoxLayout;expiry->addWidget(month);expiry->addWidget(year);secrets->addRow("Expiry month / year",expiry);
      const auto cvv=secretRow(false);
      secrets->addRow(form->revealed);
      connect(form->buttons,&QDialogButtonBox::accepted,form,[this,form,fresh,number,cvv,holder,month,year]{
        form->mask();if(!ownsNative(form))return;
        SupplementalData data(form->old.kind);data.title=form->title->text();data.holder=holder->text();
        const auto n=fresh?SupplementalSecretMode::Replace:SupplementalSecretMode(number.second->currentData().toInt());
        const auto c=fresh?(cvv.first->text().isEmpty()?SupplementalSecretMode::Clear:SupplementalSecretMode::Replace)
                          :SupplementalSecretMode(cvv.second->currentData().toInt());
        if(n==SupplementalSecretMode::Replace)data.number=number.first->text();
        if(c==SupplementalSecretMode::Replace)data.cvv=cvv.first->text();
        data.month=month->value();data.year=year->value();
        saveSupplemental(form,fresh,form->old,data,n,c);
      });
    }else{
      auto name=NativeEditor::line("identityName",form->old.name);
      auto email=NativeEditor::line("identityEmail",form->old.email);
      auto phone=NativeEditor::line("identityPhone",form->old.phone,128);
      auto address=NativeEditor::multiline("identityAddress",form->old.address);
      form->shownAddress=editablePlainText(*address);
      fields->addRow("&Name",name);fields->addRow("&Email",email);fields->addRow("&Phone",phone);fields->addRow("&Address",address);
      connect(form->buttons,&QDialogButtonBox::accepted,form,[this,form,fresh,name,email,phone,address]{
        if(!ownsNative(form))return;
        SupplementalData data(form->old.kind);
        data.title=form->title->text();data.name=name->text();data.email=email->text();data.phone=phone->text();
        data.address=unchangedField(editablePlainText(*address),form->shownAddress,form->old.address);
        saveSupplemental(form,fresh,form->old,data,SupplementalSecretMode::Keep,SupplementalSecretMode::Keep);
      });
    }
    showNative(form);
  }
  void saveSupplemental(NativeEditor *form,bool fresh,const SupplementalData &original,const SupplementalData &data,
                        SupplementalSecretMode n,SupplementalSecretMode c) {
    if(!data.typedValid(fresh,n,c)){
      form->warn(data.card()?"Enter a title and check the selected card fields."
                            :"Enter a title and fields within supported UTF-8 limits.");
      return;
    }
    if(!fresh&&data.unchangedTyped(original,n,c)){cancelNative(form);return;}
    auto bytes=data.typedEncoded(n,c);
    if(!fresh)bytes.prepend(reference(form->ref));
    writeNative(form,fresh?MYPASS_INSERT_SUPPLEMENTAL:MYPASS_REPLACE_SUPPLEMENTAL,std::move(bytes));
  }
  void editAuthenticator(bool fresh,Ref expected={},int alg=1,int count=6,int seconds=30) {
    if(!canEditNative(fresh,expected))return;
    auto form=new NativeEditor(fresh?"New authenticator":"Edit authenticator",expected,"totpTitle");
    auto fields=form->group();
    auto issuer=NativeEditor::line("totpIssuer"),account=NativeEditor::line("totpAccount");
    if(!fresh){
      const auto &r=rows.at(index());
      form->title->setText(r.title);issuer->setText(r.origin);account->setText(r.username);
    }
    auto help=new QLabel(fresh?"You can’t reveal this key after saving.":"Leave the setup key blank to keep the current key.");
    help->setTextFormat(Qt::PlainText);help->setWordWrap(true);
    fields->addRow(help);fields->addRow("&Title",form->title);fields->addRow("&Issuer (optional)",issuer);
    fields->addRow("&Account",account);
    auto setup=form->group();
    auto seed=new SeedLineEdit;seed->setObjectName("totpSeed");seed->setAccessibleName("Authenticator secret key");
    seed->setPlaceholderText("Uppercase Base32, without padding");
    auto clearKey=new QPushButton("Clear key");clearKey->setObjectName("clearTotpSeed");clearKey->setAutoDefault(false);
    if(!fresh){
      auto replace=new QCheckBox("Replace setup key");replace->setObjectName("replaceSetupKey");
      setup->addRow(replace);
      seed->setEnabled(false);clearKey->setEnabled(false);
      connect(replace,&QCheckBox::toggled,form,[seed,clearKey](bool enabled){
        if(!enabled)clearKey->click();
        seed->setEnabled(enabled);clearKey->setEnabled(enabled);
        if(enabled)seed->setFocus();
      });
    }
    auto keyRow=new QHBoxLayout;keyRow->addWidget(seed,1);keyRow->addWidget(clearKey);setup->addRow("Setup key",keyRow);
    auto algorithm=new QComboBox;algorithm->setObjectName("totpAlgorithm");
    algorithm->addItem("Choose algorithm",0);algorithm->addItem("SHA-1",1);
    algorithm->addItem("SHA-256",2);algorithm->addItem("SHA-512",3);
    auto digits=new QComboBox;digits->setObjectName("totpDigits");
    digits->addItem("Choose digits",0);digits->addItem("6",6);digits->addItem("8",8);
    auto period=new QSpinBox;period->setObjectName("totpPeriod");period->setRange(0,300);
    period->setSpecialValueText("Choose period");period->setSuffix(" s");
    algorithm->setCurrentIndex(algorithm->findData(alg));
    digits->setCurrentIndex(digits->findData(count));period->setValue(seconds);
    setup->addRow("&Algorithm",algorithm);setup->addRow("&Digits",digits);setup->addRow("&Period",period);
    auto syncSave=[form,seed]{
      const bool blocked=seed->rejectedInput();
      form->buttons->button(QDialogButtonBox::Save)->setEnabled(!blocked);
      form->warn(blocked?"Input rejected. Clear the key and enter at most 205 uppercase Base32 characters.":"");
    };
    connect(seed,&QLineEdit::inputRejected,form,syncSave);
    connect(seed,&QLineEdit::textChanged,form,syncSave);
    connect(clearKey,&QPushButton::clicked,form,[seed,syncSave]{seed->clearInput();syncSave();seed->setFocus();});
    connect(form->buttons,&QDialogButtonBox::accepted,form,[this,form,fresh,issuer,account,seed,algorithm,digits,period,syncSave,alg,count,seconds]{
      if(!ownsNative(form))return;
      if(seed->rejectedInput()){syncSave();return;}
      auto text=seed->text();Buffer key,accepted;key.bytes=text.toUtf8();wipeText(text);
      if(!encodeTotp(accepted,form->title->text(),issuer->text(),account->text(),key.bytes,
                     algorithm->currentData().toInt(),digits->currentData().toInt(),period->value(),
                     fresh?nullptr:&form->ref)){
        form->warn(fresh?"Enter a title, account, canonical Base32 setup key and valid settings.":
                          "Check the title, account and settings. A new key must be uppercase Base32.");return;
      }
      if(!fresh && key.bytes.isEmpty()){
        const auto &original=rows.at(index());
        if(original.title==form->title->text() && original.origin==issuer->text() &&
           original.username==account->text() && algorithm->currentData().toInt()==alg &&
           digits->currentData().toInt()==count && period->value()==seconds)return cancelNative(form);
      }
      if(!fresh && !key.bytes.isEmpty() && !seed->isEnabled())return;
      const int op=fresh?MYPASS_INSERT_TOTP:(key.bytes.isEmpty()?MYPASS_EDIT_TOTP_METADATA:MYPASS_REPLACE_TOTP);
      writeNative(form,op,std::move(accepted.bytes));
    });
    showNative(form);
  }
  bool cleanupRequested=false;
  static bool startupCleanup() {
    static bool pending=QCoreApplication::arguments().mid(1)==QStringList{"clean-duplicates"};
    return std::exchange(pending,false);
  }
  void receive(int op, Answer &a,bool bootResume=false) {
    if (syncOverlay && op==MYPASS_EXCHANGE) syncOverlay->setActive(false);
    // A retry may see a different vault. Consume consent on the first exchange receipt.
    const bool cleanup=op==MYPASS_EXCHANGE && std::exchange(cleanupRequested,false);
    if (cleanup && (a.status<0 || linked.isEmpty())) {
      moveWarning="Cleanup did not run. Check sync and start cleanup again.";
      std::fprintf(stderr,"MYPASS_CLEANUP_WAITING_FOR_LINK\n");
    }
    if (op==MYPASS_CLEAN_DUPLICATES && a.status<0) {
      std::fprintf(stderr,"MYPASS_CLEANUP_FAILED %d\n",a.status);
      cleanupRequested=false;
      if (a.status==MYPASS_TOO_LARGE || a.status==MYPASS_INVALID || a.status==MYPASS_CANCELED ||
          a.status==MYPASS_STALE_ITEM || a.status==MYPASS_UNAVAILABLE || a.status==MYPASS_TOO_LATE) {
        busy=false;
        moveWarning="Cleanup could not finish. Review duplicate logins.";
        return reload();
      }
    }
#ifdef MYPASS_TEST_HARNESS
    if(op==MYPASS_UNLOCK||op==MYPASS_CREATE){
      fixtureLastGateStatus=a.status;
      fixtureLastGateSubmitRejected=a.definitelyNotCommitted;
    }
    if(op==MYPASS_DESKTOP_FILL_DISCOVER||op==MYPASS_DESKTOP_FILL_SELECTED||op==MYPASS_DESKTOP_PASSKEY_DISCOVER||op==MYPASS_DESKTOP_PASSKEY_ASSERT||op==MYPASS_DESKTOP_PASSKEY_CREATE)
      std::fprintf(stderr,"Portable native actor receipt: op=%d status=%d activeWindow=%d active=%d\n",op,a.status,int(isActiveWindow()),int(active));
#endif
    if (op == MYPASS_EXCHANGE && (a.status == MYPASS_UNAVAILABLE ||
        a.status == MYPASS_CANCELED || a.status == MYPASS_TOO_LATE || a.status == MYPASS_BUSY)) {
      syncWarning = "Sync pending.";
      if (active && !linked.isEmpty() && !syncRetry.isActive()) syncRetry.start(15000);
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
      status.setStatusMessage("Code expired. Show or copy a new code.");return;
    }
    if (movingOp==op && dispatchedMoves && a.status<0) {
      dispatchedMoves=0;
      const int committed=movingTotal-moves.size();
      if (committed) scheduleExchange();
      if (a.definitelyNotCommitted && !recovering()) {
        const auto saved=listPosition();
        for (const auto &ref:std::as_const(moves)) hiddenMoves.remove(reference(ref));
        moves.clear();movingOp=0;
        filter();
        restorePosition(saved);
        if (committed) moveWarning=(inTrash ?
            QString("Restored %1 of %2 items. The rest remain in Trash.") :
            QString("Moved %1 of %2 items to Trash. The rest were not changed.")).arg(committed).arg(movingTotal);
        if (a.status==MYPASS_TOO_LARGE || a.status==MYPASS_INVALID || a.status==MYPASS_CANCELED ||
            a.status==MYPASS_UNAVAILABLE || a.status==MYPASS_MISSING || a.status==MYPASS_CLOCK) {
          wipe(a.payload.bytes);
          if (!committed) moveWarning="Could not move the selected items. The list has been refreshed.";
          busy=false;
          return reload();
        }
      } else {
        moves.clear();movingOp=0;
      }
    }
    if(native&&native->pending==op){
      if(a.status==MYPASS_COMMITTED)closeNative();
      else if(a.definitelyNotCommitted&&!recovering()&&
              (a.status==MYPASS_INVALID||a.status==MYPASS_STALE_ITEM||a.status==MYPASS_CANCELED||
               a.status==MYPASS_TOO_LARGE||a.status==MYPASS_CLOCK||a.status==MYPASS_UNAVAILABLE)){
        wipe(a.payload.bytes);busy=false;native->pending=0;
        native->stale=a.status==MYPASS_STALE_ITEM;
        native->warn(native->stale?"This item changed. Cancel to reload the latest version.":
                     a.status==MYPASS_TOO_LARGE?"The entry is too large to save.":
                     a.status==MYPASS_CLOCK?"Check the device clock and retry.":
                     "Could not save. Check the fields and try again.");
        controls();return;
      }
    }
    if(draft&&(op==MYPASS_PORTABLE_EDIT_FORM||op==MYPASS_PORTABLE_EDIT_BATCH)&&!recovering()&&
       (a.status==MYPASS_AUTHENTICATION||a.status==MYPASS_UNAVAILABLE||a.status==MYPASS_INVALID||
        a.status==MYPASS_MISSING||a.status==MYPASS_TOO_LARGE||a.status==MYPASS_CLOCK||
        a.status==MYPASS_STALE_ITEM||a.status==MYPASS_CANCELED||a.status==MYPASS_TOO_LATE)){
      wipe(a.payload.bytes);busy=false;
      portableEditError(a.status==MYPASS_AUTHENTICATION?"Verification failed. Try again.":
                        a.status==MYPASS_STALE_ITEM?"Approval expired or the entry changed. Retry Save to verify.":
                        a.status==MYPASS_TOO_LARGE?"The changes are too large to save.":
                        a.status==MYPASS_INVALID?"Check the field values and authenticator setup key.":
                        "Could not apply this edit. Try again.");
      return;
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
    if (op==MYPASS_DUPLICATES && (a.status==MYPASS_UNAVAILABLE || a.status==MYPASS_TOO_LARGE ||
        a.status==MYPASS_CANCELED || a.status==MYPASS_TOO_LATE)) {
      wipe(a.payload.bytes);busy=false;controls();
      status.setStatusMessage("Could not check for duplicates. Try again.");return;
    }
    if ((op==MYPASS_ATTACHMENTS || op==MYPASS_READ_ATTACHMENT || op==MYPASS_ATTACH || op==MYPASS_ARCHIVE) &&
        (a.status==MYPASS_UNAVAILABLE || a.status==MYPASS_MISSING || a.status==MYPASS_INVALID ||
         a.status==MYPASS_TOO_LARGE || a.status==MYPASS_AUTHENTICATION || a.status==MYPASS_CLOCK ||
         a.status==MYPASS_CANCELED)) {
      wipe(a.payload.bytes);wipeText(savePath);saveSize=-1;busy=false;controls();
      status.setStatusMessage(op==MYPASS_ARCHIVE ? "Could not change the archive status." :
                     a.status==MYPASS_TOO_LARGE ? "The attachment exceeds the file or vault size limit." :
                     "The attachment is unavailable. No files were changed.");
      return;
    }
    if((op==MYPASS_PORTABLE_FIELD||op==MYPASS_PORTABLE_TOTP||op==MYPASS_PORTABLE_PREVIEW)&&
       (a.status==MYPASS_AUTHENTICATION||a.status==MYPASS_UNAVAILABLE||a.status==MYPASS_TOO_LATE||
        a.status==MYPASS_TOO_LARGE||a.status==MYPASS_MISSING)){
      wipe(a.payload.bytes);busy=false;controls();hideReveal();
      status.setStatusMessage(a.status==MYPASS_AUTHENTICATION?"Verification failed":"Field unavailable");
      return;
    }
    if((op==MYPASS_DESKTOP_PASSKEY_DISCOVER||op==MYPASS_DESKTOP_PASSKEY_ASSERT||op==MYPASS_DESKTOP_PASSKEY_CREATE)&&
       (a.status==MYPASS_AUTHENTICATION||a.status==MYPASS_UNAVAILABLE||a.status==MYPASS_MISSING||
        a.status==MYPASS_STALE_ITEM||a.status==MYPASS_CANCELED||a.status==MYPASS_TOO_LATE||a.status==MYPASS_INVALID||
        a.status==MYPASS_IMPORT_CONFLICT||a.status==MYPASS_TOO_LARGE||a.status==MYPASS_BUSY)){
      wipe(a.payload.bytes);busy=false;finishPasskey(nullptr,a.status==MYPASS_UNAVAILABLE&&op!=MYPASS_DESKTOP_PASSKEY_CREATE);controls();return;
    }
    if ((op==MYPASS_SSH_IDENTITIES || op==MYPASS_SSH_SIGN) &&
        (a.status==MYPASS_AUTHENTICATION || a.status==MYPASS_UNAVAILABLE || a.status==MYPASS_MISSING ||
         a.status==MYPASS_STALE_ITEM || a.status==MYPASS_CANCELED || a.status==MYPASS_TOO_LATE ||
         a.status==MYPASS_INVALID || a.status==MYPASS_TOO_LARGE || a.status==MYPASS_BUSY)) {
      wipe(a.payload.bytes);
      busy=false;
      if (sshReply && op==MYPASS_SSH_SIGN) status.setStatusMessage(a.status==MYPASS_AUTHENTICATION ?
          "SSH verification failed." : "SSH signing failed.");
      finishSsh(nullptr);
      controls();
      return;
    }
    if((op==MYPASS_DESKTOP_FILL_DISCOVER||op==MYPASS_DESKTOP_FILL_SELECTED)&&
       (a.status==MYPASS_AUTHENTICATION||a.status==MYPASS_UNAVAILABLE||a.status==MYPASS_MISSING||a.status==MYPASS_STALE_ITEM||a.status==MYPASS_CANCELED||a.status==MYPASS_TOO_LATE||a.status==MYPASS_INVALID)){
      wipe(a.payload.bytes);busy=false;finishNativeFill(nullptr);controls();return;
    }
    if(op==MYPASS_BROWSER_LIST){
      const bool current=a.status==MYPASS_OK&&mypass_local_v2_now_ms()<a.deadline&&active&&!stop;
      if(current){busy=false;controls();finishList(&a.payload.bytes);wipe(a.payload.bytes);return;}
      finishList(nullptr);
      // A failed current-snapshot/actor authority check uses the original
      // retirement path, never returns stale metadata to the browser.
      if(a.status==MYPASS_CANCELED||a.status==MYPASS_TOO_LATE){busy=false;controls();wipe(a.payload.bytes);return;}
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
      // A transient actor/cancel/deadline failure retires live authority,
      // but is not an explicit Lock or evidence that the boot key is wrong.
      const bool invalid=bootResume&&a.status==MYPASS_AUTHENTICATION;
      retire(true,a.status==MYPASS_MISSING,invalid);
      return;
    }
    const bool expiringSuccess = op==MYPASS_TOTP_OPTIONS || op==MYPASS_LOGIN_NOTES || op==MYPASS_DUPLICATES || op==MYPASS_ATTACHMENTS || op==MYPASS_READ_ATTACHMENT ||
                                 op == MYPASS_CREATE || op == MYPASS_UNLOCK ||
                                 op == MYPASS_LIVE || op == MYPASS_TRASH ||
                                 op == MYPASS_PREVIEW_LIVE || op == MYPASS_PREVIEW_TRASH ||
                                 op == MYPASS_READ_LOCAL || op == MYPASS_RECONCILE ||
                                 op == MYPASS_SUPPLEMENTAL_FIELD || op == MYPASS_SUPPLEMENTAL_EDIT_PREVIEW ||
                                 op == MYPASS_PREVIEW_TOTP_LIVE || op == MYPASS_PREVIEW_TOTP_TRASH ||
                                 op==MYPASS_PREVIEW_PORTABLE_LIVE||op==MYPASS_PREVIEW_PORTABLE_TRASH||
                                 op==MYPASS_PORTABLE_PREVIEW||op==MYPASS_PORTABLE_EDIT_FORM||op==MYPASS_PORTABLE_FIELD||op==MYPASS_PORTABLE_TOTP||
                                 op==MYPASS_DESKTOP_PASSKEY_DISCOVER||op==MYPASS_DESKTOP_PASSKEY_ASSERT||op==MYPASS_DESKTOP_PASSKEY_CREATE||op==MYPASS_DESKTOP_FILL_DISCOVER||op==MYPASS_DESKTOP_FILL_SELECTED||op==MYPASS_SSH_IDENTITIES||op==MYPASS_SSH_SIGN;
    if (expiringSuccess && mypass_local_v2_now_ms() >= a.deadline) {
      wipe(a.payload.bytes);
      if (op == MYPASS_CREATE)
        requiresUnlock = true;
      retire(true,false,false);
      return;
    }
    busy = false;
    const auto &b = a.payload.bytes;
    switch (op) {
    case MYPASS_DELETE:
    case MYPASS_TRASH_BATCH:
    case MYPASS_RESTORE:
      if (movingOp==op && dispatchedMoves) {
        moves.remove(0,dispatchedMoves);
        dispatchedMoves=0;
        if (moves.isEmpty()) movingOp=0;
        refreshAfterMove=true;
        scheduleExchange();
        return continueActions();
      }
      break;
    case MYPASS_CLEAN_DUPLICATES: {
      const auto count=[&](int i){return qFromLittleEndian<quint32>(b.constData()+4*i);};
      const auto moved=count(0),restored=count(1),ambiguous=count(2),groups=count(3);
      std::fprintf(stderr,"MYPASS_CLEANUP %u %u %u %u\n",moved,restored,ambiguous,groups);
      moveWarning=QString("Moved %1 to Trash, restored %2. %3 groups need review.").arg(moved).arg(restored).arg(ambiguous);
      if (moved || restored) scheduleExchange();
      return reload();
    }
    case MYPASS_EXCHANGE:
      if (cleanup && !linked.isEmpty()) {
        request(MYPASS_CLEAN_DUPLICATES);
        return;
      }
      if (a.sameSnapshot) {
        controls();
        status.setStatusMessage(currentStatus());
        return;
      }
      break;
    case MYPASS_EXCHANGE_PORTABLE:
      wipe(a.payload.bytes);break;
    case MYPASS_CREATE:
    case MYPASS_UNLOCK:
      requiresUnlock = true;
      {
        QSignalBlocker block(&kinds), sidebar(navigation);
        const auto saved=QSettings("ItsMeSamey","MyPass").value("section/"+stayKey()).toString();
        const int section=op==MYPASS_CREATE ? 0 : qMax(0,kinds.findText(saved,Qt::MatchExactly));
        inTrash=section==trashType;
        kinds.setCurrentIndex(section);
        navigation->setCurrentRow(section);
      }
      if (recovering()) {
        recoveryOnly = true;
        status.setStatusMessage("Check the pending receipt before accessing entries.");
        controls();
        return;
      }
      active = created = true;
      if (authenticatedVault && a.verifiedOrigin != Id{}) authenticatedVault(a.verifiedOrigin);
      beginOpenMemory(a.verifiedOrigin);
      if(initialOpen!=Id{}&&inTrash)selectOpenCategory(0);
      if (op==MYPASS_UNLOCK && startupCleanup()) {
        if (!linked.isEmpty()) cleanupRequested=true;
        else if (configuredLink.state==LinkState::Unlinked) {
          request(MYPASS_CLEAN_DUPLICATES);
          return;
        } else {
          moveWarning="Check the sync link before cleanup.";
          std::fprintf(stderr,"MYPASS_CLEANUP_WAITING_FOR_LINK\n");
        }
      }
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
                        quint32(loadingRows.size()), previewTotal, loadingRows,
                        op == MYPASS_PREVIEW_TOTP_LIVE || op == MYPASS_PREVIEW_TOTP_TRASH,
                        op==MYPASS_PREVIEW_PORTABLE_LIVE||op==MYPASS_PREVIEW_PORTABLE_TRASH)) {
        retire(true);
        return;
      }
      if (loadingRows.size() < previewTotal) {
        request(op, previewOffset(quint32(loadingRows.size())));
        return;
      }
      {
        const auto saved=listPosition();
        refreshingList=false;
        auto previous=restoreSelection;
        // Keep only masked login cards for the exact same immutable revision.
        const bool keepLogin=!inTrash && previous!=Id{} && previous==inlineRef.id &&
            std::any_of(loadingRows.cbegin(),loadingRows.cend(),[this](const Row &r) {
              return r.kind==6 && !r.trashed && !r.conflict && r.ref.id==inlineRef.id &&
                     r.ref.revision==inlineRef.revision;
            });
        clearRows(keepLogin,true);
        rows.swap(loadingRows);
        // A confirmed move can be queued while an earlier page refresh is in flight.
        hiddenMoves.clear();
        for (const auto &ref:std::as_const(moves)) hiddenMoves.insert(reference(ref));
        const auto initial=takeInitialOpen();
        if(initial!=Id{})previous=initial;
        restoreSelection=previous;
        const bool finished=reviewing() && !pruneDuplicates();
        showRows(initial!=Id{});
        if (finished) status.setStatusMessage("No more matches in this review.");
        else if(initial!=Id{}&&tree.currentItem())tree.scrollToItem(tree.currentItem(),QAbstractItemView::PositionAtCenter);
        else restorePosition(saved);
      }
      if (qEnvironmentVariableIntValue("MYPASS_OFFER_RETRY")==1 && hasBitwardenCopy()) {
        qunsetenv("MYPASS_OFFER_RETRY");
        QTimer::singleShot(0,this,[this]{retryBitwarden();});
      }
      if (std::exchange(staleItemRefresh,false))
        status.setStatusMessage(withRetirementWarning("Entry changed. Open it again.",sessionWarning));
      if (!moveWarning.isEmpty()) status.setStatusMessage(withRetirementWarning(std::exchange(moveWarning,QString{}),sessionWarning));
      return;
    case MYPASS_SSH_IDENTITIES:
      controls();approveSsh(b);wipe(a.payload.bytes);return;
    case MYPASS_SSH_SIGN:
      finishSsh(active && !stop && sshAgent->isChecked() ? &b : nullptr);
      wipe(a.payload.bytes);controls();return;
    case MYPASS_DESKTOP_FILL_DISCOVER:{controls();chooseNativeFill(b);wipe(a.payload.bytes);return;}
    case MYPASS_DESKTOP_FILL_SELECTED:{
      controls();const auto value=QJsonDocument::fromJson(b).object();
      if(nativeFillRequest&&nativeFillReply&&isActiveWindow()&&value.size()==2&&value["username"].isString()&&value["password"].isString())finishNativeFill(&b);
      else finishNativeFill(nullptr);wipe(a.payload.bytes);return;
    }
    case MYPASS_DESKTOP_PASSKEY_DISCOVER:{
      controls();choosePasskey(b);wipe(a.payload.bytes);return;
    }
    case MYPASS_DESKTOP_PASSKEY_CREATE:
    case MYPASS_DESKTOP_PASSKEY_ASSERT:{
      controls();
      const auto obj=QJsonDocument::fromJson(b).object();
      if(passkeyRequest&&passkeyReply&&isActiveWindow()&&validPasskeyResult(*passkeyRequest,obj))
        finishPasskey(&b);
      else finishPasskey(nullptr);
      wipe(a.payload.bytes);
      if(op==MYPASS_DESKTOP_PASSKEY_CREATE){scheduleExchange();reload();}
      return;
    }
    case MYPASS_LOGIN_NOTES: {
      const Ref expected{a.readItem,a.readRevision};
      if (selectedRef(expected) && rows.at(index()).kind==1 && rows.at(index()).hasNotes &&
          b.size()<=65536 && b.isValidUtf8()) {
        inlineRef=expected;
        loginNotes.setText(QString::fromUtf8(b));
        loginNotes.setVisible(!b.isEmpty());
      }
      wipe(a.payload.bytes);
      controls();
      return;
    }
    case MYPASS_DUPLICATES:
      controls();
      if (!inTrash && kinds.currentIndex()!=trashType) reviewDuplicates(b);
      wipe(a.payload.bytes);return;
    case MYPASS_ATTACHMENTS:{
      const Ref expected{a.readItem,a.readRevision};
      if (selectedRef(expected) && inlineRef.id==expected.id && inlineRef.revision==expected.revision)
        showAttachments(b,expected);
      wipe(a.payload.bytes);controls();return;
    }
    case MYPASS_READ_ATTACHMENT:
      saveAttachment(a);wipe(a.payload.bytes);controls();return;
    case MYPASS_PORTABLE_PREVIEW:{
      const Ref expected{a.readItem,a.readRevision};controls();
      if(selectedRef(expected))openPortable(b,expected);
      wipe(a.payload.bytes);return;
    }
    case MYPASS_PORTABLE_EDIT_FORM:{
      const Ref expected{a.readItem,a.readRevision};
      receivePortableForm(b,expected);wipe(a.payload.bytes);return;
    }
    case MYPASS_PORTABLE_EDIT_BATCH:
      closePortableEditor();
      if(a.status==MYPASS_COMMITTED) scheduleExchange();
      return reload();
    case MYPASS_PORTABLE_FIELD:
    case MYPASS_PORTABLE_TOTP:{
      const Ref expected{a.readItem,a.readRevision};controls();
      if(!portableValue||!isActiveWindow()||!selectedRef(expected)||!portablePanel->isVisible()||
         inlineRef.id!=expected.id||inlineRef.revision!=expected.revision||portableEpoch!=revealEpoch||
         portableKind!=a.portableKind||(portableKind!=8&&portableIndex!=a.portableIndex)){
        wipe(a.payload.bytes);return;
      }
      if (portableCopy) portableValue.clear();
      if(op==MYPASS_PORTABLE_TOTP){
        TotpCode code;
        if(!code.decode(b)){wipe(a.payload.bytes);return;}
        code.window.wallAtCopy=a.totpWallAtCopy;code.window.bootAtCopy=a.totpBootAtCopy;
        wipe(a.payload.bytes);
        if(!code.window.remaining())return;
        if(portableCopy)ClipboardLease::instance().publishCode(code.digits,code.window);
        else{if(!revealLocked(portableValue,code.digits)){hideReveal();return;}const auto epoch=revealEpoch;
          QTimer::singleShot(qMin(5000,code.window.remaining()),this,[this,epoch]{if(revealEpoch==epoch)hideReveal();});}
      }else{
        QStringDecoder decoder(QStringDecoder::Utf8);QString value=decoder(b);wipe(a.payload.bytes);
        if(!decoder.hasError()){
          if(portableCopy)ClipboardLease::instance().publish(value);
          else{if(!revealLocked(portableValue,value)){wipeText(value);hideReveal();return;}const auto epoch=revealEpoch;
            QTimer::singleShot(5000,this,[this,epoch]{if(revealEpoch==epoch)hideReveal();});}
        }
        wipeText(value);
      }
      return;
    }
    case MYPASS_TOTP_OPTIONS: {
      const Ref expected{a.readItem,a.readRevision};
      controls();
      if(codeIntentEpoch!=revealEpoch || !selectedRef(expected) || !isActiveWindow() ||
         intent!=ReadIntent::Edit || rows.at(index()).kind!=5)return;
      if(b.size()!=6)return retire(true);
      const int alg=quint8(b[0]),digits=quint8(b[1]);
      const auto period=qFromLittleEndian<quint32>(b.constData()+2);
      if(alg<1||alg>3||(digits!=6&&digits!=8)||period<1||period>300)return retire(true);
      return editAuthenticator(false,expected,alg,digits,int(period));
    }
    case MYPASS_TOTP_CODE: {
      const Ref expected{a.readItem,a.readRevision};
      TotpCode code;
      const bool decoded=code.decode(b);
      wipe(a.payload.bytes);
      controls();
      if(!decoded){retire(true);return;}
      if(codeIntentEpoch!=revealEpoch||!selectedRef(expected)||!isActiveWindow()||!nativeCode(rows.at(index()))){
        hideReveal();return;
      }
      code.window.wallAtCopy=a.totpWallAtCopy; code.window.bootAtCopy=a.totpBootAtCopy;
      // A successful authenticated, selected code can become stale in the
      // UI queue. Do not lock a healthy vault just to discard this code.
      if(mypass_local_v2_now_ms()>=a.deadline || !code.window.remaining()){
        status.setStatusMessage("Code expired. Show or copy a new code.");return;
      }
      if(intent==ReadIntent::Copy){
        if(ClipboardLease::instance().publishCode(code.digits,code.window)) copied(copyCode);
        else status.setStatusMessage("Code expired. Show or copy a new code.");
      }else if(intent==ReadIntent::View){
        codeWindow=code.window;
        auto &digits=rows.at(index()).kind==1 ? linkedCode : revealed;
        if(digits.setSecret(code.digits)){digits.show();updateCodeTime();}else hideReveal();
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
        else status.setStatusMessage("Entry unavailable.");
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
          if(value.isEmpty())status.setStatusMessage("Not set.");
          else if(intent==ReadIntent::Copy){ClipboardLease::instance().publish(value);copied(*entry.copy);}
          else if(intent==ReadIntent::Reveal){
            if(!revealLocked(entry.value,value)){wipeText(value);hideReveal();return;}const auto owner=revealEpoch;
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
        status.setStatusMessage("Entry changed. Open it again.");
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
          if (login.decode(value)) {
            isLogin = true;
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
          if(!revealed.setSecret(login.password)){hideReveal();return;}revealed.show();masked.hide();
          QTimer::singleShot(5000, this, [this, tag] { if (revealLease == tag) hideReveal(); });
        } else if (intent == ReadIntent::View) {
          if (isLogin) detailInfo.setText("Login\n\nUsername: " + login.username + "\nWebsite: " + login.origin + "\nPassword: ••••••••");
          else if (isNote && rows.at(index()).kind==2) {
            inlineRef=expected;
            detailInfo.setText(body.isEmpty()?QStringLiteral("Empty note"):body);
            detailInfo.show();
            displayBarcode(body);
            request(MYPASS_ATTACHMENTS,reference(expected));
          }
        }
      } else if (isLogin)
        editLogin(false, login, expected);
      else if (isNote)
        editNote(false, title, body, expected);
      else
        status.setStatusMessage("This entry type is not editable here.");
      wipeText(title);
      wipeText(body);
      return;
    }
    case MYPASS_RECONCILE:
      if (!recoveryOnly ||
          !receiptMatches({uncertainOp, uncertain, target}, a)) {
        controls();
        status.setStatusMessage("No confirmed receipt. Do not retry automatically.");
        return;
      }
      recoveryOnly = false;
      active = created = true;
      uncertain = {};
      target = {};
      uncertainOp = 0;
      if (authenticatedVault && a.verifiedOrigin != Id{}) authenticatedVault(a.verifiedOrigin);
      beginOpenMemory(a.verifiedOrigin);
      if(initialOpen!=Id{}&&inTrash)selectOpenCategory(0);
      break;
    default:
      break;
    }
    if (!linked.isEmpty() && (op==MYPASS_ATTACH || op==MYPASS_ARCHIVE || op == MYPASS_INSERT || op == MYPASS_REPLACE ||
        op == MYPASS_INSERT_TOTP || op == MYPASS_REPLACE_TOTP || op == MYPASS_EDIT_TOTP_METADATA ||
        op == MYPASS_INSERT_SUPPLEMENTAL || op == MYPASS_REPLACE_SUPPLEMENTAL ||
        op == MYPASS_DELETE || op == MYPASS_TRASH_BATCH || op == MYPASS_RESTORE || op == MYPASS_RECONCILE))
      scheduleExchange();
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
                       !linked.isEmpty() && !recovering() && !busy && !editor &&
                       !pendingDetail && !movingOp && !refreshAfterMove;
    if (!ready) {
      if (syncWake.isActive()) syncWake.stop();
      return;
    }
    if (restart || !syncWake.isActive()) syncWake.start(250);
  }
  void setVaultEditor(QWidget *next) {
    editor = next;
    if (!next && (pendingDetail || movingOp || refreshAfterMove))
      QTimer::singleShot(0,this,[this]{continueActions();});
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
    syncRetry.stop();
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

  bool remoteCheck(const QByteArray &account, const LockedSecret &pass) {
    QProcess check;
    check.setStandardErrorFile(QProcess::nullDevice());
    // Inherit the exact locked anonymous memfd as stdin. QProcess never
    // buffers/copies the master password in its ordinary write channel.
    if(pass.fd()<0||pass.bytes().isEmpty())return false;
    check.setStandardInputFile(QString("/proc/self/fd/%1").arg(pass.fd()));
    check.start(ownCommand(), {"sync","--verify", QString::fromLatin1(account)}, QIODevice::WriteOnly);
    if (!check.waitForStarted(3000) || stop) return false;
    QDeadlineTimer limit(20000);
    while (check.state() != QProcess::NotRunning && !stop && !limit.hasExpired())
      check.waitForFinished(50);
    if (check.state() != QProcess::NotRunning) {check.kill();check.waitForFinished();return false;}
    return !stop && check.exitStatus()==QProcess::NormalExit && check.exitCode()==0;
  }
  void discoverVault(bool explicitCheck=false) {
    if (discovery || !incoming.isEmpty() || !directory || !path.endsWith("/personal/vault.mypass") ||
        !isCreating() || busy || failed || stop) return;
    if (!password.secretEmpty() || !confirmation.secretEmpty()) {
      if (explicitCheck) status.setStatusMessage("Clear both fields before checking MySync.");
      return;
    }
    auto probe = new QProcess(this);
    discovery=probe;
    checkMySync.setEnabled(false);
    checkMySync.setText("Checking MySync…");
    const auto epoch=generation;
    auto finish=[this,probe,epoch,explicitCheck](bool success) {
      const auto account=success ? probe->readAllStandardOutput().trimmed() : QByteArray{};
      probe->deleteLater();
      discovery.clear();
      checkMySync.setText("Check MySync");
      checkMySync.setEnabled(!busy && !failed && !stop);
      if (epoch!=generation || busy || failed || stop || !isCreating() ||
          !password.secretEmpty() || !confirmation.secretEmpty()) return;
      if (!success || account.size()!=64 || QByteArray::fromHex(account).toHex()!=account) {
        if (explicitCheck) status.setStatusMessage("Check MySync on both devices and retry.");
        return;
      }
      incoming=account;
      if (explicitCheck) status.setStatusMessage({});
      controls();
      password.setFocus();
    };
    connect(probe,&QProcess::finished,this,[finish](int result,QProcess::ExitStatus state) {
      finish(result==0 && state==QProcess::NormalExit);
    });
    connect(probe,&QProcess::errorOccurred,this,[finish](auto error) {
      if (error==QProcess::FailedToStart) finish(false);
    });
    // The typed client allows 5 s for identity and 60 s for a snapshot.
    QTimer::singleShot(70000,probe,[probe]{probe->kill();});
    probe->start(ownCommand(),{"sync","--discover"}, QIODevice::ReadOnly);
  }
  // The synchronous MySync identity check runs only on the vault worker.
  bool identifyAccount(QString &account) {
    Id origin{};
    PendingWrite pending;
    if (stop || !directory->prepare(false, origin, pending) ||
        expectedOrigin == Id{} || origin != expectedOrigin || pending.id != Id{})
      return false;
#if defined(MYPASS_MYSYNC_API) && !defined(MYPASS_TEST_HARNESS)
    mysync_identity identity{};
    if (mysync_v1_abi_version()!=1 || mysync_v1_vault_identity(&identity)!=MYSYNC_OK || stop)
      return false;
    const QByteArray output(reinterpret_cast<const char *>(identity.account),sizeof identity.account);
    const QByteArray device(reinterpret_cast<const char *>(identity.device),sizeof identity.device);
    if (QByteArray::fromHex(device).toHex()!=device) return false;
#else
    QProcess child;
    child.setStandardErrorFile(QProcess::nullDevice());
    child.start(helperDir + "/mysync", {"kv", "--identity"}, QIODevice::ReadOnly);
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
#endif
    if (QByteArray::fromHex(output).toHex() != output) return false;
    account = QString::fromLatin1(output);
    return true;
  }
  bool hasBitwardenCopy() const {
    if (!directory) return false;
    const QFileInfo file(QFile::decodeName(path+".bitwarden-import"));
    return file.isFile() && !file.isSymLink();
  }
  void retryBitwarden() {
    if (!active || busy || editor || failed || recovering() || stop || !hasBitwardenCopy()) return;
    if (configuredLink.state!=LinkState::Unlinked &&
        (configuredLink.state!=LinkState::Linked || linked.isEmpty() || linked!=configuredLink.account)) {
      status.setStatusMessage("Unlock again to verify the sync link before importing.");
      return;
    }
    hideReveal();
    const auto epoch=generation;
    auto box=new QMessageBox(QMessageBox::Question,"Retry Bitwarden import",
        "Add supported new items from the encrypted Bitwarden copy on this device? "
        "Existing entries will be kept.",QMessageBox::Yes|QMessageBox::Cancel,this);
    box->setDefaultButton(QMessageBox::Cancel);
    box->setAttribute(Qt::WA_DeleteOnClose);
    setVaultEditor(box);
    connect(box,&QDialog::finished,this,[this,epoch](int answer){
      setVaultEditor(nullptr);
      if (answer!=QMessageBox::Yes || epoch!=generation || !active || busy || stop ||
          failed || recovering() || !hasBitwardenCopy()) return;
      busy=true;
      controls();
      status.setStatusMessage("Checking the encrypted Bitwarden copy…");
      QMetaObject::invokeMethod(worker,[this,epoch,account=linked,link=configuredLink] {
        if (stop) return;
        const auto now=directory->observeLink(expectedOrigin);
        const bool valid=directory->check(false) && now.state==link.state && now.account==account &&
                         now.device==link.device && now.inode==link.inode;
        if (stop) return;
        const auto result=valid ? core.retryImport(account,&stop)
                                : QStringLiteral("Vault or sync link changed. Unlock again before importing.");
        QMetaObject::invokeMethod(this,[this,epoch,result] {
          if (epoch!=generation || stop || !active) return;
          busy=false;
          importNotice=result;
          reload();
          scheduleExchange();
          QTimer::singleShot(15000,this,[this,epoch,result] {
            if (epoch!=generation || importNotice!=result) return;
            const bool visible=status.statusMessage()==currentStatus();
            importNotice.clear();
            if (visible) status.setStatusMessage(currentStatus());
          });
        },Qt::QueuedConnection);
      },Qt::QueuedConnection);
    });
    box->open();
  }
  // Worker only. Recheck the exact marker if a registry update briefly owns the root.
  LinkObservation observeAvailableLink(Id origin) {
    auto state=directory->observeLink(origin);
    for (int i=0; i<4 && !stop && state.state==LinkState::Unavailable; ++i) {
      QThread::msleep(10);
      state=directory->observeLink(origin);
    }
    return state;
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
          controls(); status.setStatusMessage(currentStatus());
        });
      });
      return;
    }
    if (configuredLink.state!=LinkState::Unlinked) { controls(); return; }
    busy=true; controls();
    QMetaObject::invokeMethod(worker,[this,origin,ownerEpoch] {
      QString account;
      // Recheck the local marker before contacting MySync.
      const auto observed=observeAvailableLink(origin);
      const bool ok=observed.state==LinkState::Unlinked && identifyAccount(account);
      QMetaObject::invokeMethod(this,[this,origin,ownerEpoch,ok,account,observed] {
        if (ownerEpoch!=generation) return;
        busy=false;
        applyLink(observed,{}); controls();
        if (!ok) {
          status.setStatusMessage(linkWarning.isEmpty()?QStringLiteral("MySync is unavailable. Try again."):currentStatus());
          return;
        }
        auto box=new QMessageBox(QMessageBox::Question,"Sync with MySync",
            "Lock and sync this vault, including Trash, with this MySync account?\n"+account,QMessageBox::Cancel|QMessageBox::Yes,this);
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
              controls(); status.setStatusMessage(currentStatus());
              // Linking never turns a previous local actor into a remote
              // one; the existing explicit lock/unlock path re-admits it.
              if (result==LinkMutation::Applied && observed.state==LinkState::Linked) retire(false,false,false);
            });
          });
        });
        box->open();
      });
    });
  }
  void finishBootResumeMiss(quint64 epoch,quint64 selection){
    if(epoch!=generation)return;
    const bool refocus=bootGatePending&&!bootGateInput&&selection==selectionEpoch;
    bootGatePending=false;bootGateInput=false;
    gateAuthenticationInFlight=false;busy=false;controls();
    // Disabling the initially focused password during boot R may move Qt
    // focus elsewhere. Restore only this current untouched locked gate.
    if(refocus&&!active&&!stop&&!failed&&!unsafe&&!recoveryOnly&&!editor&&!draft&&!native&&
       isActiveWindow()&&!QApplication::activeModalWidget()&&password.isVisible()&&password.isEnabled())
      password.setFocus(Qt::OtherFocusReason);
  }
  bool requestWithProof(int op,const QByteArray& prefix,const std::shared_ptr<LockedSecret>& proof){
    if(!proof)return request(op,prefix);
    if(prefix.size()<0||proof->bytes().isEmpty()||size_t(prefix.size())+size_t(proof->bytes().size())>MYPASS_LOCAL_MAX_REQUEST-59){proof->clear();return false;}
    auto packet=std::make_shared<LockedSecret>();
    if(!packet->allocate(size_t(prefix.size()+proof->bytes().size()))){proof->clear();return false;}
    std::memcpy(packet->writable(),prefix.constData(),size_t(prefix.size()));
    std::memcpy(packet->writable()+prefix.size(),proof->bytes().constData(),size_t(proof->bytes().size()));
    proof->clear();return request(op,{},false,packet);
  }
  bool request(int op, QByteArray data = {}, bool bootResume=false,std::shared_ptr<LockedSecret> gateSecret={}) {
    const bool permitted =
        recoveryOnly
            ? op == MYPASS_RECONCILE && recovering() && data.size() == 16 &&
                  readId(data.constData()) == uncertain
        : !active ? op == ((created || requiresUnlock) ? MYPASS_UNLOCK
                                                       : MYPASS_CREATE)
                  : !recovering() && op != MYPASS_UNLOCK &&
                        op != MYPASS_CREATE && op != MYPASS_RECONCILE;
    const bool manualGate=!bootResume&&(op==MYPASS_CREATE||op==MYPASS_UNLOCK);
    if (!permitted || busy || failed || unsafe || stop ||
        (manualGate&&(!gateSecret||gateSecret->bytes().isEmpty()||!data.isEmpty()))) {
      wipe(data);
      if(gateSecret)gateSecret->clear();
      return false;
    }
    busy = true;
    if(bootResume){bootGatePending=true;bootGateInput=false;}
    gateAuthenticationInFlight=op==MYPASS_UNLOCK||op==MYPASS_CREATE;
    if (syncOverlay) syncOverlay->setActive(active && op==MYPASS_EXCHANGE);
    controls();
    status.setStatusMessage({});
    auto input = std::make_shared<Buffer>();
    input->bytes = std::move(data);
    auto epoch = generation;
    const auto selection=selectionEpoch;
    const PendingWrite prior{uncertainOp, uncertain, target};
    const QByteArray requestedLink=linked, bootstrapAccount=incoming;
    const bool saveBoot=bootResumeEnabled()&&!bootResume&&(op==MYPASS_CREATE||op==MYPASS_UNLOCK);
    // Creation reserves the exact new durable operation token before the
    // worker starts. The same token enters the existing native create
    // transaction; it is not a guess from an uncommitted file or password.
    const Id bootOrigin=saveBoot?(op==MYPASS_CREATE?token():expectedOrigin):Id{};
    auto grant=std::make_shared<Buffer>();
    // Reserve the one-use opaque A before the deliberate UI request is
    // queued. Explicit Lock on this UI or another owner can invalidate it
    // after this point; the delayed worker never obtains a newer A.
    if(bootOrigin!=Id{}){
#ifdef MYPASS_TEST_BOOT_ORDER
      fixtureBootOrigin=bootOrigin;
      if(fixtureBeforeBootAdmission)fixtureBeforeBootAdmission(bootOrigin);
#endif
      cache.bind(bootOrigin);cache.begin(grant->bytes);
#ifdef MYPASS_TEST_BOOT_ORDER
      fixtureBootGrant=grant->bytes.size()==32;
#endif
    }
    const bool admitted=QMetaObject::invokeMethod(
        worker,
        [this, input, op, epoch, prior, requestedLink, bootstrapAccount, selection,bootResume,saveBoot,bootOrigin,gateSecret,grant] {
          const QByteArray& requestData=gateSecret?gateSecret->bytes():input->bytes;
          auto result = std::make_shared<Answer>();
          PendingWrite pending = prior;
          LinkAttempt linkAttempt;
          const bool bootstrap = op == MYPASS_CREATE && !bootstrapAccount.isEmpty();
          if (bootstrap && (!gateSecret||!remoteCheck(bootstrapAccount,*gateSecret))) {
            if(gateSecret)gateSecret->clear();
            wipe(input->bytes);
            QMetaObject::invokeMethod(this,[this,epoch]{
              if (epoch!=generation) return;
              gateAuthenticationInFlight=false;
              busy=false;
              controls();
              status.setStatusMessage("Check the master password and MySync connection.");
              password.setFocus();
            });
            return;
          }
          *result = perform(op,requestData,pending,requestedLink,linkAttempt,bootResume,op==MYPASS_CREATE?bootOrigin:Id{});
          if(bootResume&&result->status==MYPASS_UNAVAILABLE&&result->definitelyNotCommitted){
            QMetaObject::invokeMethod(this,[this,epoch,selection]{finishBootResumeMiss(epoch,selection);},Qt::QueuedConnection);
            return;
          }
          if (bootstrap && result->status==MYPASS_COMMITTED && !stop) {
            const auto mutation=directory->changeAccount(expectedOrigin,bootstrapAccount,std::nullopt,[this]{return !stop.load();});
            linkAttempt.checked=true;
            linkAttempt.mutation=mutation;
            linkAttempt.observed=directory->observeLink(expectedOrigin);
            if (mutation==LinkMutation::Applied && linkAttempt.observed.state==LinkState::Unavailable &&
                linkAttempt.observed.account.isEmpty()) linkAttempt.observed.account=bootstrapAccount;
            if (mutation==LinkMutation::Applied && core.lock()==MYPASS_OK)
              *result=perform(MYPASS_UNLOCK,requestData,pending,bootstrapAccount,linkAttempt);
          }
          // Derive only inside the authenticated existing actor, after the
          // original creation/current receipt. No new password copies.
          if(gateSecret)gateSecret->clear();
          wipe(input->bytes);
          bool savedBoot=false;
          if(saveBoot&&bootOrigin!=Id{}&&result->verifiedOrigin==bootOrigin&&grant->bytes.size()==32&&!stop&&
             (result->status==MYPASS_OK||result->status==MYPASS_COMMITTED))
            savedBoot=core.saveBoot(bootOrigin,grant->bytes);
          wipe(grant->bytes);
          QMetaObject::invokeMethod(
              this,
              [this, result, op, epoch, pending, input, linkAttempt, selection,savedBoot,saveBoot,bootResume,bootOrigin] {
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
                // A failed/canceled gate request is not proof that the
                // native worker has returned terminal. Existing retire()
                // owns the join before the gate is enabled again.
                if(bootResume){bootGatePending=false;bootGateInput=false;}
                if(result->status==MYPASS_OK||result->status==MYPASS_COMMITTED)
                  gateAuthenticationInFlight=false;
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
                if(saveBoot&&result->verifiedOrigin!=Id{}&&mypass_local_v2_now_ms()<result->deadline&&
                    (result->status==MYPASS_OK||result->status==MYPASS_COMMITTED)){
                  cache.bind(result->verifiedOrigin);
                  if(result->verifiedOrigin!=bootOrigin||!savedBoot)
                    setResumeUnavailable(true);
                  else sessionWarning.clear();
                }
                wipe(input->bytes);
                if (selection!=selectionEpoch && itemTargetOperation(op) &&
                    result->durable==Id{} && result->status==MYPASS_OK) {
                  wipe(result->payload.bytes);
                  if (op==MYPASS_READ_LOCAL && intent==ReadIntent::Browser) finishBrowser(nullptr);
                  if(op==MYPASS_PORTABLE_EDIT_FORM)closePortableEditor();
                  busy=false;controls();
                } else receive(op, *result,bootResume);
                continueActions();
              },
              Qt::QueuedConnection);
        },
        Qt::QueuedConnection);
    if(!admitted){
      if(gateSecret)gateSecret->clear();wipe(input->bytes);wipe(grant->bytes);
      gateAuthenticationInFlight=false;bootGatePending=false;bootGateInput=false;busy=false;controls();
    }
    return admitted;
  }

  // Worker thread. The creation receipt is the identity anchor for clients
  // opened after process restart or a revoked lock. A path alone proves
  // nothing.
  Answer perform(int op,const QByteArray &data,PendingWrite &pending,
                 const QByteArray &requestedLink,LinkAttempt &linkAttempt,bool bootResume=false,Id creationOverride={}) {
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
          if (expectedOrigin != Id{} && expectedOrigin != origin) {
            if(bootResume)fail.status=MYPASS_AUTHENTICATION;
            return fail;
          }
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
      linkAttempt.observed=observeAvailableLink(expectedOrigin);
      linkAttempt.effective.clear();
      if(bootResume){
        // Only the authenticated currently registered exact account may
        // receive its extra derived material. A changed/unavailable link
        // never prevents a local vault from unlocking.
        // Only opaque creation/account go over locked IPC. Child obtains
        // derived material from root, unlocks original actor and validates V
        // before promotion; no derived key ever enters the GUI.
        Buffer resume;
        resume.bytes.append(reinterpret_cast<const char*>(expectedOrigin.data()),16);
        if(linkAttempt.observed.state==LinkState::Linked)resume.bytes.append(linkAttempt.observed.account);
        result=core.call(MYPASS_UNLOCK_BOOT,resume.bytes,&stop);
        if(result.bootLinked&&result.status==MYPASS_OK)linkAttempt.effective=linkAttempt.observed.account;
      }else if (linkAttempt.observed.state==LinkState::Linked && !stop) {
        const auto account=linkAttempt.observed.account;
        LockedSecret input;
        if(!input.allocate(80+size_t(data.size()))){core.beforeWrite={};return fail;}
        std::memcpy(input.writable(),account.constData(),64);
        std::memcpy(input.writable()+64,expectedOrigin.data(),16);
        std::memcpy(input.writable()+80,data.constData(),size_t(data.size()));
        result=core.call(MYPASS_UNLOCK_LINKED,input.bytes(),&stop);
        if (result.status==MYPASS_OK) linkAttempt.effective=account;
      } else result=core.call(MYPASS_UNLOCK,data,&stop);
    } else if (op==MYPASS_EXCHANGE||op==MYPASS_EXCHANGE_PORTABLE) {
      result.status=MYPASS_UNAVAILABLE;
      linkAttempt.checked=true;
      linkAttempt.effective.clear();
      linkAttempt.observed=observeAvailableLink(expectedOrigin);
      auto matches=[&] { return linkAttempt.observed.state==LinkState::Linked &&
          !requestedLink.isEmpty() && linkAttempt.observed.account==requestedLink; };
      if (matches() && !stop) {
        QString account;
        const bool identity=identifyAccount(account) && account.toLatin1()==requestedLink;
        // Identity was checked outside the root metadata lock. Recheck
        // the same unique link immediately before the actual exchange.
        linkAttempt.observed=directory->observeLink(expectedOrigin);
        if (matches() && !stop) {
          linkAttempt.effective=requestedLink;
          if (identity) {
            // Publications atomically replace the document. Hold the old inode
            // across exchange to prevent reuse. This is only a repaint hint.
            local::Fd before(::open(path.constData(),O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK));
            result=core.call(op,requestedLink,&stop);
            struct stat prior{},current{};
            result.sameSnapshot=before.get()>=0 && !::fstat(before.get(),&prior) &&
                !::lstat(path.constData(),&current) && S_ISREG(current.st_mode) &&
                prior.st_dev==current.st_dev && prior.st_ino==current.st_ino;
            linkAttempt.observed=directory->observeLink(expectedOrigin);
            if (!matches()) linkAttempt.effective.clear();
          }
        }
      }
    } else result = core.call(op,data,&stop,op==MYPASS_DESKTOP_PASSKEY_CREATE?&cancelRegistration:nullptr,creationOverride);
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
      const bool noChange=op==MYPASS_PORTABLE_EDIT_BATCH&&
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
  explicit Window(QByteArray fixturePath, Id origin={}) : path(std::move(fixturePath)), expectedOrigin(origin) {
    requiresUnlock=origin!=Id{};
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
      if (requiresUnlock && !unsafe && expectedOrigin != Id{} && !busy && !editor && password.secretEmpty()) {
        if(bootResumeEnabled()){
          cache.bind(expectedOrigin);
          request(MYPASS_UNLOCK,{},true);
        }
      } else discoverVault();
    });
  }
  void setConnectorNavigation(bool pending) {
    connectorNavigation=pending;
    if(pending&&initialOpen!=Id{}){initialOpen={};deferredOpen=true;}
  }
  void explicitDesktopNavigation() {
    if(!deferredOpen||connectorNavigation||!rememberingAllowed()||editor||inTrash)return;
    if(busy&&!refreshingList)return;
    initialOpen=rememberedOpen;deferredOpen=false;
    restoreOpenIfReady();
  }
  std::function<void(const QByteArray*)> listReply;
  void finishList(const QByteArray *data){
    auto reply=std::exchange(listReply,{});if(reply)reply(data);
  }
  QString metadataState()const{
    if(unsafe||failed||recoveryOnly||recovering())return "unavailable";
    if(busy||stop)return "busy";
    if(!active)return "locked";
    return canOfferBrowser()?"ready":"busy";
  }
  bool offerList(const QByteArray &data,std::function<void(const QByteArray*)> reply){
    if(!canOfferBrowser()||data.size()!=20||!reply)return false;
    listReply=std::move(reply);if(!request(MYPASS_BROWSER_LIST,data)){listReply={};return false;}return true;
  }
  bool canOfferBrowser() const {
    return active && !busy && !stop && !failed && !recovering() && !editor &&
           !browserReply && !passkeyReply && !nativeFillReply && !sshReply && !listReply && !QApplication::activeModalWidget();
  }
  std::function<void()> revokeSsh;
  bool canOfferSsh() const { return sshAgent && sshAgent->isChecked() && canOfferBrowser() && !unsafe; }
  void finishSsh(const QByteArray *result) {
    auto reply=std::exchange(sshReply,{});
    wipe(sshData.bytes);
    sshPublic.clear();
    if (sshPrompt) sshPrompt->reject();
    if (reply) reply(result);
  }
  bool offerSsh(const QByteArray &key,const QByteArray &data,quint32 flags,qint64 pid,
                std::function<void(const QByteArray*)> reply) {
    if (!canOfferSsh() || !reply || pid<=0 || key.size()>8192 || data.size()>262144) return false;
    sshPublic=key;
    sshData.bytes=data;
    sshPid=pid;
    sshFlags=flags;
    sshReply=std::move(reply);
    if (!key.isEmpty()) hideReveal();
    request(MYPASS_SSH_IDENTITIES);
    return true;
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
    if(passkeyRequest&&passkeyRequest->create)cancelRegistration=true;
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
    if(!canOfferBrowser())return false;
    nativeFillRequest=data;nativeFillReply=std::move(reply);hideReveal();
    request(MYPASS_DESKTOP_FILL_DISCOVER,data.coreJson());return true;
  }
  bool offerPasskey(const BrowserPasskeyRequest &requestData,std::function<void(const QByteArray*,bool)> reply) {
    if(!canOfferBrowser())return false;
    passkeyRequest=requestData;passkeyReply=std::move(reply);hideReveal();
    if(requestData.create){
      QTimer::singleShot(0,this,[this,id=requestData.id]{
        if(!passkeyRequest||!passkeyRequest->create||passkeyRequest->id!=id)return;
        if(!active||busy||stop||editor||recovering()){finishPasskey(nullptr);return;}
        choosePasskey("[]");
      });
    }else request(MYPASS_DESKTOP_PASSKEY_DISCOVER,requestData.coreJson());
    return true;
  }
  bool offerBrowser(const QString &origin, std::function<void(const LoginData *)> reply) {
    if (!canOfferBrowser() || !browserOrigin(origin) || inTrash) return false;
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
    for (QTreeWidgetItemIterator iter(&tree,QTreeWidgetItemIterator::NoChildren); *iter; ++iter) {
      auto item=*iter;
      const auto &r=rows.at(item->data(0,Qt::UserRole).toInt());
      if (item->isHidden() || !browserEligible(r,origin)) continue;
      if (only) { only=nullptr; break; }
      only=item;
    }
    if (only) {
      if (only->parent()) only->parent()->setExpanded(true);
      tree.setCurrentItem(only);
    }
    controls();
    return true;
  }
  void addVaultActions(QWidget *actions) { gateForm->addWidget(actions); }
  void setVaultName(const QString &name) { vaultName.setText(name); controls(); }
  bool isCreating() const { return !requiresUnlock && !created && !unsafe && !recovering(); }
  bool canShowVaultActions() const {
    return !active && !editor && !failed && !recoveryOnly;
  }
  bool canSwitch() const {
    return canShowVaultActions() && !busy;
  }
  bool hibernateRetire(){
    // Never discard an unsaved edit, ambiguous receipt, or owned external
    // request to make hibernation appear successful; the root gate blocks.
    if(busy||stop||failed||recoveryOnly||recovering()||editor||draft||native||
       browserReply||passkeyReply||nativeFillReply||sshReply||listReply||
       QApplication::activeModalWidget())return false;
    password.clearSecret();confirmation.clearSecret();hideReveal();
    ClipboardLease::instance().expireForHibernate();
    setEnabled(false);seal();return true;
  }
  void deactivate() {
    password.clearSecret();
    confirmation.clearSecret();
    // Session-manager exit retires in-process keys, not the authenticated
    // boot capability. The ordinary destructor also never revokes it.
    if(active||recoveryOnly||busy)retire(false,false,false);
  }

private:
  void setup() {
    setWindowTitle("MyPass");
    syncRetry.setSingleShot(true);
    connect(&syncRetry, &QTimer::timeout, this, [this] { scheduleExchange(); });
    syncWake.setSingleShot(true);
    connect(&syncWake, &QTimer::timeout, this, [this] { if (pendingSync) exchange(); });
    connect(&changes, &QFileSystemWatcher::directoryChanged, this, [this] { watchProvider(); });
    connect(&changes, &QFileSystemWatcher::fileChanged, this, [this] {
      watchProvider();
      scheduleExchange();
    });
    watchProvider();
    qApp->installEventFilter(this);
    resize(1060, 680);
    worker->moveToThread(&thread);
    connect(&thread, &QThread::finished, worker, &QObject::deleteLater);
    thread.start();
    auto root = new QVBoxLayout(this);
    root->setSpacing(0);
    root->setContentsMargins(0,0,0,0);

    heading = new smallthingz::Panel(smallthingz::Surface::Side,nullptr,QBoxLayout::LeftToRight);
    heading->box()->setContentsMargins(0,0,0,0);
    heading->box()->setSpacing(0);
    auto launcher=QApplication::windowIcon();
    if (launcher.isNull()) launcher=QIcon::fromTheme("org.smallthingz.MyPass",
        QIcon(QCoreApplication::applicationDirPath()+"/../share/icons/hicolor/scalable/apps/org.smallthingz.MyPass.svg"));
    if (launcher.isNull()) launcher=glyph("vault");
    brandHeader=new smallthingz::Panel(smallthingz::Surface::Side,nullptr,QBoxLayout::LeftToRight);
    brandHeader->setObjectName("brandHeader");
    brandHeader->box()->setContentsMargins(8,8,8,8);
    brandHeader->box()->setSpacing(8);
    auto brand=new QLabel;
    brand->setPixmap(launcher.pixmap(28));
    brand->setAccessibleName("MyPass");
    brandHeader->box()->addWidget(brand);
    brandTitle=new QLabel("MyPass");
    const auto nameFont=headingFont(font(),1.25);
    brandTitle->setFont(nameFont);
    brandHeader->box()->addWidget(brandTitle,1);
    heading->box()->addWidget(brandHeader);
    auto listing=new smallthingz::Panel(smallthingz::Surface::Content,nullptr,QBoxLayout::LeftToRight);
    listing->setObjectName("listHeader");
    auto bar=listing->box();
    bar->setContentsMargins(12,8,6,8);
    bar->setSpacing(4);
    backToList=new smallthingz::IconButton("Back to list","go-previous",QStyle::SP_ArrowBack);
    backToList->setObjectName("backToList");
    bar->addWidget(backToList);
    connect(backToList,&QToolButton::clicked,this,[this]{
      hideReveal();
      initialOpen={};deferredOpen=false;
      userClosedOpenItem();
      compactDetail=false;
      adapt();
      tree.setFocus();
    });
    listTitle=new QLabel;
    listTitle->setFont(nameFont);
    listTitle->setSizePolicy(QSizePolicy::Ignored,QSizePolicy::Preferred);
    bar->addWidget(listTitle,1);
    kinds.setSizePolicy(QSizePolicy::Ignored,QSizePolicy::Preferred);
    kinds.setMinimumWidth(96);
    bar->addWidget(&kinds,1);
    search.setSizePolicy(QSizePolicy::Ignored,QSizePolicy::Preferred);
    search.setMinimumWidth(86);
    bar->addWidget(&search,1);
    heading->box()->addWidget(listing,1);
    detailHeader=new DetailHeader;
    detailHeader->setObjectName("detailHeader");
    detailHeader->box()->setContentsMargins(14,8,10,8);
    detailHeader->box()->setSpacing(6);
    vaultName.setText("Personal vault");
    vaultName.setFont(nameFont);
    vaultName.setSizePolicy(QSizePolicy::Preferred,QSizePolicy::Preferred);
    detailHeader->box()->addWidget(&vaultName);
    detailHeader->box()->addStretch();
    heading->box()->addWidget(detailHeader);
    findButton=new smallthingz::IconButton("Search vault","edit-find",QStyle::SP_FileDialogContentsView);
    findButton->setObjectName("toggleSearch");
    findButton->setCheckable(true);
    findButton->setToolTip("Search vault (Ctrl+F)");
    bar->addWidget(findButton);
    groupButton=new smallthingz::IconButton("Group by","view-group",QStyle::SP_FileDialogListView);
    groupButton->setObjectName("groupVault");
    auto groups=new QMenu(groupButton);
    auto modes=new QActionGroup(groups);
    for (const auto mode:{Group::None,Group::Site,Group::Domain,Group::Username}) {
      const QString label=mode==Group::None ? "No grouping" : mode==Group::Site ? "Site" :
                          mode==Group::Domain ? "Domain" : "Username";
      auto action=groups->addAction(label);
      action->setCheckable(true);
      action->setChecked(mode==grouping);
      modes->addAction(action);
      connect(action,&QAction::triggered,this,[this,mode,label]{
        if (!active || busy || stop || recovering() || failed || grouping==mode) return;
        const auto i=index();
        if (i>=0 && !rows.at(i).conflict) restoreSelection=rows.at(i).ref.id;
        grouping=mode;
        groupButton->setToolTip(mode==Group::None ? QStringLiteral("Group by") : "Group by "+label);
        showRows();
      });
    }
    reviewAction=new QAction("Review duplicate logins",this);
    reviewAction->setObjectName("reviewDuplicates");
    reviewAction->setToolTip("Find logins with the same host, username and password, ignoring URL paths.");
    connect(reviewAction,&QAction::triggered,this,[this]{
      if (!active || busy || inTrash || reviewing() || editor || stop || failed || browserReply || recovering()) return;
      userClosedOpenItem();
      hideReveal();
      request(MYPASS_DUPLICATES);
    });
    smallthingz::compact(*groups);
    groupButton->setMenu(groups);
    groupButton->setPopupMode(QToolButton::InstantPopup);
    bar->addWidget(groupButton);
    newButton=new smallthingz::IconButton("New item","list-add",QStyle::SP_FileDialogNewFolder);
    newButton->setObjectName("newItem");
    auto create=new QMenu(newButton);
    create->addAction("New login",&addLogin,&QPushButton::click);
    create->addAction("New secure note",&add,&QPushButton::click);
    create->addAction("New barcode",this,&Window::newBarcode);
    for (auto *button:{&addCard,&addIdentity,&addTotp})
      create->addAction(button->text(),button,&QPushButton::click);
    smallthingz::compact(*create);
    newButton->setMenu(create);
    newButton->setPopupMode(QToolButton::InstantPopup);
    bar->addWidget(newButton);
    symbol(lock,"system-lock-screen","Lock vault");
    lock.setFixedWidth(32);
    lock.setToolTip("Lock vault (Ctrl+L)");
    settings = new smallthingz::IconButton("Settings","preferences-system",QStyle::SP_FileDialogDetailedView);
    settings->setObjectName("vaultSettings");
    auto vaultMenu = new QMenu(settings);
    sync = vaultMenu->addAction("Sync with MySync");
    sync->setCheckable(true);
    sync->setObjectName("syncPasswords");
    syncNow=vaultMenu->addAction("Sync now");
    syncNow->setObjectName("syncNow");
    connect(syncNow,&QAction::triggered,this,[this]{
      // Debounce background hints only. Keep the same admission checks.
      scheduleExchange();
      if (syncWake.isActive()) exchange();
    });
    fetchIcons=vaultMenu->addAction("Fetch site icons");
    fetchIcons->setObjectName("fetchSiteIcons");
    fetchIcons->setCheckable(true);
    fetchIcons->setToolTip("Contacts visible login sites directly over HTTPS. Icons are cached for seven days.");
    vaultMenu->setToolTipsVisible(true);
    const auto iconKey="icons/"+stayKey();
    fetchIcons->setChecked(QSettings("ItsMeSamey","MyPass").value(iconKey,true).toBool());
    connect(fetchIcons,&QAction::triggered,this,[this,iconKey](bool on){
      QSettings("ItsMeSamey","MyPass").setValue(iconKey,on);
      if (on) return scheduleIconRefresh();
      iconRefresh.stop();
      mp::clearFavicons(&tree);
      for (QTreeWidgetItemIterator it(&tree,QTreeWidgetItemIterator::NoChildren); *it; ++it) {
        const int i=(*it)->data(0,Qt::UserRole).toInt();
        if (i>=0 && i<rows.size() && categoryIndex(rows.at(i).kind)==1)
          (*it)->setIcon(0,loginIcon(loginHosts(rows.at(i).origin).value(0)));
      }
    });
    connect(&tree,&QTreeWidget::itemChanged,this,[this](QTreeWidgetItem *item,int column){
      if (column==0 && item==tree.currentItem() && active && detailMark)
        detailMark->setPixmap(item->icon(0).pixmap(26));
    });
    iconRefresh.setSingleShot(true);
    iconRefresh.setInterval(70);
    connect(&iconRefresh,&QTimer::timeout,this,&Window::updateLoginIcons);
    connect(tree.verticalScrollBar(),&QScrollBar::valueChanged,this,[this]{scheduleIconRefresh();});
    connect(&tree,&QTreeWidget::itemExpanded,this,[this]{scheduleIconRefresh();});
    connect(&tree,&QTreeWidget::itemCollapsed,this,[this]{scheduleIconRefresh();});
    sshAgent=vaultMenu->addAction("SSH agent");
    sshAgent->setObjectName("sshAgent");
    sshAgent->setCheckable(true);
    sshAgent->setToolTip("Use $XDG_RUNTIME_DIR/mypass-ssh-agent.socket while unlocked. Approve each signature.");
    const auto sshKey="sshAgent/"+stayKey();
    sshAgent->setChecked(QSettings("ItsMeSamey","MyPass").value(sshKey,false).toBool());
    connect(sshAgent,&QAction::triggered,this,[this,sshKey](bool on){
      QSettings("ItsMeSamey","MyPass").setValue(sshKey,on);
      if (revokeSsh) revokeSsh();
      finishSsh(nullptr);
    });
    fuzzySearch=vaultMenu->addAction("Fuzzy search");
    fuzzySearch->setObjectName("fuzzySearch");
    fuzzySearch->setCheckable(true);
    const auto fuzzyKey="fuzzySearch/"+stayKey();
    fuzzySearch->setChecked(QSettings("ItsMeSamey","MyPass").value(fuzzyKey,true).toBool());
    connect(fuzzySearch,&QAction::triggered,this,[this,fuzzyKey](bool on){
      QSettings("ItsMeSamey","MyPass").setValue(fuzzyKey,on);
      filter();
    });
    recentTrash=vaultMenu->addAction("Hide Trash items older than 30 days");
    recentTrash->setCheckable(true);
    recentTrash->setToolTip("Only affects this device. Turn off to see all deleted items.");
    const auto recentKey="recentTrash/"+stayKey();
    recentTrash->setChecked(QSettings("ItsMeSamey","MyPass").value(recentKey,false).toBool());
    connect(recentTrash,&QAction::triggered,this,[this,recentKey](bool on){
      QSettings("ItsMeSamey","MyPass").setValue(recentKey,on);
      if (inTrash) filter();
    });
    vaultMenu->addAction(reviewAction);
    auto clean=vaultMenu->addAction("Clean up duplicate logins");
    connect(clean,&QAction::triggered,this,[this]{
      if (!active || busy || stop || editor || recovering() || movingOp || browserReply) return;
      const auto owner=generation;
      QMessageBox box(QMessageBox::Question,"Clean up duplicate logins",
          "Check this whole vault, including Trash? Filters do not limit cleanup. For the same site, username and password, move redundant logins to Trash and restore copies with extra details. Keep conflicting copies.",
          QMessageBox::Yes|QMessageBox::Cancel,this);
      box.setDefaultButton(QMessageBox::Cancel);
      setVaultEditor(&box);
      const int answer=box.exec();
      setVaultEditor(nullptr);
      if (answer!=QMessageBox::Yes || owner!=generation || busy || stop || !active) return;
      if (!linked.isEmpty()) {cleanupRequested=true;exchange();}
      else if (configuredLink.state==LinkState::Unlinked) request(MYPASS_CLEAN_DUPLICATES);
      else status.setStatusMessage("Check the sync link before cleanup.");
    });
    auto retry=vaultMenu->addAction("Retry Bitwarden import");
    retry->setObjectName("retryBitwardenImport");
    retry->setVisible(hasBitwardenCopy());
    connect(vaultMenu,&QMenu::aboutToShow,this,[this,retry]{ retry->setVisible(hasBitwardenCopy()); });
    connect(retry,&QAction::triggered,this,[this]{ retryBitwarden(); });
    vaultMenu->addSeparator();
    auto createVault = vaultMenu->addAction("Create another vault");
    createVault->setObjectName("anotherVault");
    connect(createVault,&QAction::triggered,this,[this]{
      if (active && !busy && anotherVault) { createAfterLock = true; retire(false,false,false); }
    });
    connect(sync,&QAction::triggered,this,[this](bool on){ changeSync(on); });
    smallthingz::compact(*vaultMenu);
    settings->setMenu(vaultMenu);
    settings->setPopupMode(QToolButton::InstantPopup);
    detailHeader->box()->addWidget(settings);
    detailHeader->box()->addWidget(&lock);
    heading->setObjectName("vaultHeader");
    root->addWidget(heading);
    syncProgress.setObjectName("syncProgress");
    syncProgress.setAccessibleName("Syncing vault");
    syncProgress.setRange(0,0);
    syncProgress.setTextVisible(false);
    syncProgress.setFixedHeight(3);
    syncOverlay=smallthingz::PassiveTopEdgeProgress::attach(syncProgress,*this,heading,3);
    Q_ASSERT(syncOverlay);
    kinds.addItems({"All types", "Logins", "Secure notes", "Cards", "Identities", "Authenticator", "Files", "Barcodes", "Archive", "Trash"});
    kinds.setObjectName("types");
    tree.setHeaderLabels({"Item", "Type", "Username"});
    tree.setRootIsDecorated(false);
    tree.setItemDelegate(new smallthingz::SummaryDelegate(&tree));
    tree.setMouseTracking(true);
    tree.setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    tree.setSelectionBehavior(QAbstractItemView::SelectRows);
    tree.setSelectionMode(QAbstractItemView::ExtendedSelection);
    tree.setVerticalScrollMode(QAbstractItemView::ScrollPerPixel);
    tree.setDragEnabled(false);
    tree.setContextMenuPolicy(Qt::CustomContextMenu);
    connect(&tree,&QWidget::customContextMenuRequested,this,&Window::rowActions);
    tree.setUniformRowHeights(true);
    tree.setAccessibleName("Vault entries");
    search.setObjectName("searchVault");
    search.setClearButtonEnabled(true);
    search.addAction(glyph("edit-find"),QLineEdit::LeadingPosition);
    search.setToolTip("Search vault (Ctrl+F)");
    search.setPlaceholderText("Search vault");
    search.setAccessibleName("Search vault");
    password.setEchoMode(QLineEdit::Password);
    password.setPlaceholderText("Master password");
    password.setAccessibleName("Master password");
    confirmation.setEchoMode(QLineEdit::Password);
    confirmation.setPlaceholderText("Confirm password");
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
    archiveItem.setObjectName("archive");
    edit.setObjectName("edit");
    resolve.setObjectName("resolve");
    smallthingz::useSlimBars(tree, "vault");
    gateScroll = new QScrollArea;
    gateScroll->setObjectName("vaultGateScroll");
    gateScroll->setFrameShape(QFrame::NoFrame);
    gateScroll->setWidgetResizable(true);
    gateScroll->setFocusPolicy(Qt::NoFocus);
    auto gatePanel = new smallthingz::Panel(smallthingz::Surface::Content);
    auto gate = gatePanel->box();
    gate->setSizeConstraint(QLayout::SetMinimumSize);
    gate->setContentsMargins(16,12,16,12);
    gate->setSpacing(0);
    auto form = new smallthingz::Panel(smallthingz::Surface::Side);
    const int unit = fontMetrics().height();
    // Prefer the normal desktop width, but let the form shrink to its controls.
    form->box()->addSpacerItem(new QSpacerItem(qBound(320,unit*26,400),0,
        QSizePolicy::Preferred,QSizePolicy::Fixed));
    auto formLayout = gateForm = new QVBoxLayout;
    form->box()->setContentsMargins(0,0,0,0);
    form->box()->addLayout(formLayout);
    // Use the platform layout metrics inside the shared panel.
    const int gap = qBound(4, style()->pixelMetric(QStyle::PM_LayoutVerticalSpacing, nullptr, this), 8);
    formLayout->setContentsMargins(2*gap,2*gap,2*gap,2*gap);
    formLayout->setSpacing(gap);
    for (QWidget *control : QList<QWidget *>{&enter,&password,&confirmation,&lock,&search,&kinds})
      control->setMinimumHeight(unit+16);
    auto mark=new QLabel;
    mark->setPixmap(launcher.pixmap(56));
    auto appName=new QLabel("MyPass");
    appName->setFont(headingFont(font(),1.85));
    gate->addStretch();
    gate->addWidget(mark,0,Qt::AlignCenter);
    gate->addSpacing(6);
    gate->addWidget(appName,0,Qt::AlignCenter);
    gate->addSpacing(2*gap);
    password.setTextMargins(6,0,6,0);
    confirmation.setTextMargins(6,0,6,0);
    enter.setDefault(true);
    enter.setProperty("smallthingzPrimary",true);
    enter.setMinimumHeight(fontMetrics().height()+18);


    gateTitle.setAlignment(Qt::AlignCenter);
    gateTitle.setWordWrap(true);
    const auto titleFont = headingFont(gateTitle.font(),1.22);
    gateTitle.setFont(titleFont);
    formLayout->addWidget(&gateTitle);
    progress.setRange(0,0);
    progress.setFixedHeight(3);
    progress.setTextVisible(false);
    progress.setAccessibleName("Opening vault");
    progress.setObjectName("gateProgress");
    gateOverlay=smallthingz::PassiveTopEdgeProgress::attach(progress,*form,&gateTitle,3);
    Q_ASSERT(gateOverlay);
    formLayout->addWidget(&password);
    formLayout->addWidget(&confirmation);
    formLayout->addWidget(&enter);
    checkMySync.setObjectName("checkMySync");
    checkMySync.setFlat(true);
    checkMySync.setIcon(glyph("view-refresh"));
    formLayout->addWidget(&checkMySync);
    connect(&checkMySync,&QPushButton::clicked,this,[this]{discoverVault(true);});
    depositLogin.setObjectName("depositLogin");
    depositLogin.setFlat(true);
    depositLogin.setIcon(glyph("list-add"));
    formLayout->addWidget(&depositLogin);
    connect(&depositLogin, &QPushButton::clicked, this, [this] {
      password.clearSecret();
      LoginData login;
      editLogin(true, login, {}, true);
    });
    gate->addWidget(form, 0, Qt::AlignHCenter);
    gate->addStretch();
    gateScroll->setWidget(gatePanel);
    root->addWidget(gateScroll, 1);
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
    connect(navigation,&QListWidget::itemClicked,this,[this]{if(connectorNavigation||browserReply){initialOpen={};deferredOpen=false;}});
    connect(&kinds,&QComboBox::currentIndexChanged,navigation,[this](int i){navigation->setCurrentRow(i);});
    auto sidebar=new smallthingz::Panel(smallthingz::Surface::Side);
    sidebar->box()->setContentsMargins(8,12,8,12);
    navigation->viewport()->setAutoFillBackground(false);
    sidebar->box()->addWidget(navigation);
    layout->addWidget(sidebar);
    layout->addWidget(page,1);
    rail=sidebar;
    auto pageLayout = page->box();
    pageLayout->setContentsMargins(16,12,16,12);
    listPane=new QWidget;
    listPane->setObjectName("listPane");
    auto listLayout=new QVBoxLayout(listPane);
    listLayout->setContentsMargins(0,0,0,0);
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
    pageLayout->addWidget(offer);
    connect(cancel,&QPushButton::clicked,this,[this]{ finishBrowser(nullptr); });
    connect(&fillLogin,&QPushButton::clicked,this,[this]{
      if (isActiveWindow() && !QApplication::activeModalWidget() && fillable())
        readSelected(ReadIntent::Browser);
    });
    kinds.setAccessibleName("Filter by item type");
    auto actions = new QHBoxLayout;
    reviewLabel.setText("Matching host, username and password. URL paths may differ.");
    reviewLabel.setWordWrap(true);
    actions->addWidget(&reviewLabel,1);
    doneReview.setObjectName("finishDuplicateReview");
    actions->addWidget(&doneReview);
    connect(&doneReview,&QPushButton::clicked,this,[this]{
      if (!active || busy || !reviewing()) return;
      duplicateGroups.clear();
      showRows();
    });
    for (auto *button:{&addLogin,&add,&addCard,&addIdentity,&addTotp}) {
      button->setParent(&vaultPanel);
      button->hide();
    }
    connect(new QShortcut(QKeySequence::New,this),&QShortcut::activated,&addLogin,&QPushButton::click);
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
    head->addWidget(&edit);head->addWidget(&replaceSeed);head->addWidget(&archiveItem);head->addWidget(&move);
    detailLayout->addLayout(head);
    for (auto *label : {&detailTitle,&detailInfo,static_cast<QLabel*>(&revealed),&codeTime,&loginUser,&loginSite,static_cast<QLabel*>(&linkedCode),&loginNotes}) {
      label->setTextFormat(Qt::PlainText); label->setWordWrap(true);
      label->setTextInteractionFlags(Qt::NoTextInteraction);
      label->setMinimumWidth(0);
    }
    detailTitle.setFont(titleFont);
    detailInfo.setObjectName("detailInformation");
    revealed.setObjectName("detailRevealedPassword");
    reveal.setObjectName("revealPassword");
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
    symbol(replaceSeed,"document-edit","Edit authenticator");
    for(auto *b:{&edit,&archiveItem,&move,&copy,&reveal,&copyCode,&showCode,&replaceSeed})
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
    portablePanel=new QWidget;
    portablePanel->setObjectName("portableDetails");
    auto importedFields=new QVBoxLayout(portablePanel);
    importedFields->setContentsMargins(0,4,0,4);importedFields->setSpacing(6);
    portablePanel->hide();detailLayout->addWidget(portablePanel);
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
      auto value=new LockedDisplay("••••••••");value->setTextFormat(Qt::PlainText);value->setWordWrap(true);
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
    barcode.setObjectName("noteBarcode");
    barcode.setAlignment(Qt::AlignCenter);
    barcode.setSizePolicy(QSizePolicy::Ignored,QSizePolicy::Preferred);
    barcode.hide();
    detailLayout->addWidget(&barcode);
    attachments=new QWidget;
    auto files=new QVBoxLayout(attachments);
    files->setContentsMargins(0,6,0,0);
    auto attach=new QPushButton(glyph("mail-attachment"),"Attach file…");
    attach->setObjectName("attachFile");
    attach->setToolTip("Add a file or photo up to 1 MiB");
    files->addWidget(attach,0,Qt::AlignLeft);
    attachmentRows=new QVBoxLayout;
    files->addLayout(attachmentRows);
    attachments->hide();detailLayout->addWidget(attachments);
    connect(attach,&QPushButton::clicked,this,[this]{
      if (index()>=0) chooseAttachment(rows.at(index()).ref);
    });
    codeSlot = detailLayout;
    detailLayout->addWidget(&revealed);
    revealed.setFont(titleFont);
    linkedCode.setObjectName("linkedTotpCode");
    linkedCode.setAccessibleName("One-time code");
    linkedCode.setFont(titleFont);
    linkedCode.hide();
    detailLayout->addWidget(&linkedCode);
    detailLayout->addWidget(&codeTime);
    auto tools=new QHBoxLayout;
    tools->addWidget(&codeCaption);
    for(auto *b:{&showCode,&copyCode}) tools->addWidget(b);
    tools->addStretch();
    detailLayout->addLayout(tools);
    loginNotes.setObjectName("loginNotesDetail");
    loginNotes.setAccessibleName("Notes");
    loginNotes.hide();
    detailLayout->addWidget(&loginNotes);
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
    detailStack=new QStackedWidget;
    detailStack->setObjectName("detailColumn");
    auto placeholder=new smallthingz::Panel(smallthingz::Surface::Side);
    auto hint=new QLabel("Select an item to view its details");
    hint->setAlignment(Qt::AlignCenter);
    hint->setWordWrap(true);
    placeholder->box()->addWidget(hint,1);
    detailStack->addWidget(placeholder);
    detailStack->addWidget(detailPane);
    entries->addWidget(listPane);
    entries->addWidget(detailStack);
    entries->setSizes({360,350});
    entries->setStretchFactor(0,1);
    entries->setStretchFactor(1,2);
    pageLayout->addWidget(entries,1);
    listLayout->addWidget(&tree,1);
    emptyGlyph=new QLabel(tree.viewport());
    emptyGlyph->setObjectName("emptyVaultGlyph");
    emptyGlyph->setAttribute(Qt::WA_TransparentForMouseEvents);
    emptyGlyph->hide();
    emptyTitle=new QLabel(tree.viewport());
    emptyTitle->setObjectName("emptyVaultList");
    emptyTitle->setAttribute(Qt::WA_TransparentForMouseEvents);
    emptyTitle->setWordWrap(true);
    emptyTitle->setAlignment(Qt::AlignCenter);
    // Keep the toolbar, navigation and details on the same column grid.
    // The splitter must allow resizing below the breakpoint that hides it.
    vaultPanel.setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Expanding);
    heading->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    vaultPanel.setObjectName("vaultBody");
    root->addWidget(&vaultPanel,1);
    root->addWidget(&resolve);
    status.setStatusMessage(
        unsafe ? "Unsafe or incomplete vault storage. Access disabled."
        : requiresUnlock ? ""
                         : "");
    root->addWidget(&status);

    connect(&enter, &QPushButton::clicked, this, [this] {
      const bool unlock = created || requiresUnlock;
      const bool match=!incoming.isEmpty()||unlock||!directory||confirmation.sameSecret(password);
      if(!match){password.clearSecret();confirmation.clearSecret();status.setStatusMessage("Passwords do not match.");return;}
      const bool valid=password.secretValid();
      auto secret=password.takeSecret();confirmation.clearSecret();
      if(!secret){status.setStatusMessage(valid?"Enter a password of 1 to 1024 UTF-8 bytes, or retry secure input.":"Secure password input rejected. Re-enter the password.");return;}
      request(unlock?MYPASS_UNLOCK:MYPASS_CREATE,{},false,std::move(secret));
    });
    connect(&password, &QLineEdit::returnPressed, this, [this] {
      if (confirmation.isVisible() && confirmation.secretEmpty()) {
        confirmation.setFocus(Qt::OtherFocusReason);
      } else {
        enter.click();
      }
    });
    connect(&confirmation, &QLineEdit::returnPressed, &enter, &QPushButton::click);
    connect(qApp, &QGuiApplication::applicationStateChanged, this, [this](Qt::ApplicationState state) { if (state != Qt::ApplicationActive) {
      hideReveal();
      if(passkeyRequest&&passkeyRequest->create)finishPasskey(nullptr);
    } });
    connect(&lock, &QPushButton::clicked, this, [this] { seal(); });
    connect(&kinds,&QComboBox::currentIndexChanged,this,[this](int category){
      userClosedOpenItem();
      if (active && !recovering() && !browserReply && category>=0)
        QSettings("ItsMeSamey","MyPass").setValue("section/"+stayKey(),kinds.itemText(category));
      compactDetail=false;
      const bool trash=category==trashType;
      if (reviewing() && category!=1) {
        duplicateGroups.clear();
        showRows();
        if (trash) continueActions();
        return;
      }
      if (trash==inTrash) return filter();
      if (!active || recovering()) return;
      filter();
      continueActions();
    });
    connect(&tree,&QTreeWidget::currentItemChanged,this,[this]{
      ++selectionEpoch;
      pendingDetail=false;
      if (refreshingList) {
        const int i=index();
        restoreSelection=i>=0 && !rows.at(i).conflict ? rows.at(i).ref.id : Id{};
      }
      showDetail();
      controls();
      rememberCurrentOpen();
    });
    auto openCompact=[this](QTreeWidgetItem *item,int){
      if(connectorNavigation||browserReply||rememberingAllowed()){initialOpen={};deferredOpen=false;}
      if (item!=tree.currentItem() || item->childCount() ||
          tree.selectedItems().size()!=1 || QApplication::keyboardModifiers()!=Qt::NoModifier) return;
      if(!threeColumns()){compactDetail=true;adapt();}
      rememberCurrentOpen();
    };
    connect(&tree,&QTreeWidget::itemClicked,this,openCompact);
    connect(&tree,&QTreeWidget::itemActivated,this,openCompact);
    connect(&tree,&QTreeWidget::itemSelectionChanged,this,[this]{
      if (rowMenu) rowMenu->close();
      if(initialOpen!=Id{}&&rememberingAllowed()&&!threeColumns()&&!compactDetail&&tree.currentItem()&&tree.currentItem()->isSelected())userClosedOpenItem();
      rememberCurrentOpen();
    });
    connect(&search, &QLineEdit::textChanged, this, [this] { userClosedOpenItem();filter(); });
    connect(&search,&QLineEdit::textEdited,this,[this]{if(connectorNavigation||browserReply){initialOpen={};deferredOpen=false;}});
    connect(&kinds,&QComboBox::activated,this,[this](int){if(connectorNavigation||browserReply){initialOpen={};deferredOpen=false;}});
    connect(&add, &QPushButton::clicked, this, [this] { userClosedOpenItem();editNote(true); });
    connect(&addLogin, &QPushButton::clicked, this, [this] {
      userClosedOpenItem();
      LoginData login;
      editLogin(true, login);
    });
    connect(&addCard, &QPushButton::clicked, this, [this] {
      userClosedOpenItem();
      SupplementalData card(SupplementalKind::Card);
      editSupplemental(true, card);
    });
    connect(&addIdentity, &QPushButton::clicked, this, [this] {
      userClosedOpenItem();
      SupplementalData identity(SupplementalKind::Identity);
      editSupplemental(true, identity);
    });
    connect(&addTotp,&QPushButton::clicked,this,[this]{userClosedOpenItem();editAuthenticator(true);});
    connect(&showCode,&QPushButton::clicked,this,[this]{requestCode(false);});
    connect(&copyCode,&QPushButton::clicked,this,[this]{requestCode(true);});
    connect(&replaceSeed,&QPushButton::clicked,this,[this]{
      const int i=index();if(i>=0&&i<rows.size()&&rows.at(i).kind==5)
        readSelected(ReadIntent::Edit);
    });
    connect(&edit, &QPushButton::clicked, this, [this] { readSelected(ReadIntent::Edit); });
    connect(&reveal, &QPushButton::clicked, this, [this] { readSelected(ReadIntent::Reveal); });
    connect(&copy, &QPushButton::clicked, this, [this] { readSelected(ReadIntent::Copy); });
    connect(&tree,&QTreeWidget::itemDoubleClicked,this,[this](QTreeWidgetItem *item,int){
      const int i=index();
      if (item==tree.currentItem() && i>=0 && rows.at(i).kind>=3 && rows.at(i).kind<=5)
        readSelected(ReadIntent::View);
    });
    connect(&tree,&QTreeWidget::itemCollapsed,this,[this](QTreeWidgetItem *item){
      if (tree.currentItem() && tree.currentItem()->parent()==item) tree.setCurrentItem(nullptr);
    });
    connect(&archiveItem,&QPushButton::clicked,this,[this]{
      const int i=index();
      if (i<0 || !selectedRef(rows.at(i).ref)) return;
      hideReveal();
      auto body=reference(rows.at(i).ref);
      body.append(char(!rows.at(i).archived));
      request(MYPASS_ARCHIVE,std::move(body));
    });
    connect(&move,&QPushButton::clicked,this,&Window::moveSelection);
    auto remove=new QShortcut(QKeySequence(Qt::Key_Delete),&tree);
    remove->setContext(Qt::WidgetShortcut);
    remove->setAutoRepeat(false);
    connect(remove,&QShortcut::activated,this,[this]{
      if (tree.hasFocus() && !inTrash && !QApplication::activeModalWidget() &&
          !QApplication::activePopupWidget()) moveSelection();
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
    connect(findButton,&QToolButton::toggled,this,[this](bool on){
      if(on)userClosedOpenItem();
      compactDetail=false;
      adapt();
      if (on) search.setFocus();
      else {
        search.setText({});
        if (active && tree.isEnabled()) tree.setFocus();
      }
    });
    auto closeSearch=new QShortcut(QKeySequence(Qt::Key_Escape),&search);
    closeSearch->setContext(Qt::WidgetShortcut);
    connect(closeSearch,&QShortcut::activated,this,[this]{ findButton->setChecked(false); });
    auto find = new QShortcut(QKeySequence::Find, this);
    connect(find, &QShortcut::activated, this, [this] {
      if (!active || !findButton->isEnabled() || editor || rows.isEmpty() || recovering() || failed || stop) return;
      compactDetail=false;
      findButton->setChecked(true);
      adapt();
      search.setFocus();
      search.selectAll();
    });
    controls();
    password.setFocus();
  }

public:
#ifdef MYPASS_TEST_HARNESS
  void fixtureExpireNextGateWait() {
    fixtureLastGateStatus=MYPASS_PENDING;fixtureLastGateSubmitRejected=false;
    // Same original worker queue, before the next explicitly accepted gate.
    QMetaObject::invokeMethod(worker,[this]{core.fixtureExpireNextPendingGate();},Qt::QueuedConnection);
  }
  bool fixtureGateCanceledAfterAdmission() const {
    return fixtureLastGateStatus==MYPASS_CANCELED&&!fixtureLastGateSubmitRejected;
  }
  bool fixtureFailedCleanup() {
    cleanupRequested=true;
    Answer failedSync;
    failedSync.status=MYPASS_UNAVAILABLE;
    receive(MYPASS_EXCHANGE,failedSync);
    return !cleanupRequested;
  }
  bool fixtureBootMissFocus(){
    if(active||busy||failed||unsafe||!requiresUnlock||!password.isVisible()||!password.isEnabled())return false;
    password.setFocus(Qt::OtherFocusReason);
    bootGatePending=true;bootGateInput=false;busy=true;gateAuthenticationInFlight=true;controls();
    if(password.isEnabled())return false;
    finishBootResumeMiss(generation,selectionEpoch);
    return password.isVisible()&&password.isEnabled()&&password.hasFocus();
  }
  bool fixtureBootUntilExplicitLock() {
    QEvent foreground(QEvent::WindowActivate);
    const auto consumed=eventFilter(window(),&foreground);
    const bool remained=active&&!consumed;
    seal();
    return remained&&!active;
  }
#ifdef MYPASS_TEST_BOOT_ORDER
  void fixtureBootObserver(std::function<void(Id)> before){fixtureBeforeBootAdmission=std::move(before);}
  Id fixtureAdmissionOrigin()const{return fixtureBootOrigin;}
  bool fixtureAdmissionGrant()const{return fixtureBootGrant;}
  bool fixtureHoldBootWorker(QSemaphore*entered,QSemaphore*release){
    return entered&&release&&QMetaObject::invokeMethod(worker,[entered,release]{entered->release();release->acquire();},Qt::QueuedConnection);
  }
  bool fixtureDiscoveryIdle()const{return !discovery;}
#endif
  bool fixtureBusyProofDenial(){
    if(!active||busy||stop||failed)return false;
    busy=true;
    auto secret=std::make_shared<LockedSecret>();
    const QByteArray test="synthetic-only";
    if(!secret->allocate(size_t(test.size()))){busy=false;return false;}
    memcpy(secret->writable(),test.constData(),size_t(test.size()));
    const bool denied=!requestWithProof(MYPASS_PORTABLE_FIELD,QByteArray(35,'a'),secret)&&secret->bytes().isEmpty()&&
      !requestWithProof(MYPASS_PORTABLE_FIELD,QByteArray(35,'a'),{});
    busy=false;return denied;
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
    if (!selectedRef(selected) || !nativeCode(rows.at(index()))) return;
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
  QString message() const { return status.statusMessage(); }
  ~Window() override {
    if (discovery) {
      // A child process can finish while QObject is destroying the remaining children.
      disconnect(discovery.data(),nullptr,this,nullptr);
      discovery->kill();
    }
    clearSearchKeys();
    mp::pauseFavicons(&tree);
    qApp->removeEventFilter(this);
    if(native)native->clear();
    if(draft)draft->clear();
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
