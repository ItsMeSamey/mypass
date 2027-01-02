// Independent synthetic ABI responses only. Never link this TU into the app.
#include "../window.hpp"
#include <cstdlib>
#include <cstdio>
using namespace mp;
#define REQUIRE(e)                                                             \
  do {                                                                         \
    if (!(e)) {                                                                \
      std::fprintf(stderr,"Synthetic check failed at %d: %s\n",__LINE__,#e);                               \
      std::abort();                                                            \
    }                                                                          \
  } while (false)
namespace {
struct Scenario {
  int fault;
  bool creation = false, ordinary = false, missing = false, wrongOrigin = false,
       lateReceipt = false, badAdmission = false;
  Id origin{}, expected{}, firstClient{};
  bool blockCopy = false;
  bool copyError = false;
  bool closeError = false;
  bool revoked = false, owned = false;
  int opens = 0, closes = 0, creates = 0, unlocks = 0, lists = 0, writes = 0,
      checks = 0, leases = 0, frees = 0;
  Id session{}, client{}, pending{}, item{4}, revision{5}, lease{};
  QByteArray reply;
  int op = 0;
  quint64 now = 500, submittedDeadline = 0;
  int expireOp = 0, cancellations = 0;
  bool expireBeforePoll = false, expireAfterCopy = false;
  explicit Scenario(int error) : fault(error) {}
};
Scenario *run;
QSemaphore copying, resume;
void put(uint8_t *dest, const Id &id) { std::memcpy(dest, id.data(), 16); }
Id get(const uint8_t *src) {
  Id value{};
  std::memcpy(value.data(), src, 16);
  return value;
}
QByteArray asBytes(const Id &id) {
  return QByteArray(reinterpret_cast<const char *>(id.data()), 16);
}
} // namespace
extern "C" {
// This isolated UI fixture has no import service. Fail on any unexpected call.
int32_t mypass_local_v2_import_replay(const uint8_t*,const uint8_t*,uint8_t*) { std::abort(); }
int32_t mypass_local_v2_import_review(const uint8_t*,const uint8_t*,const uint8_t*,uint64_t*) { std::abort(); }
int32_t mypass_local_v2_import_default(const uint8_t*,const uint8_t*,const uint8_t*,uint8_t) { std::abort(); }
int32_t mypass_local_v2_import_cancel(const uint8_t*,const uint8_t*,const uint8_t*) { std::abort(); }
int32_t mypass_local_v2_import_commit(const uint8_t*,const uint8_t*,const uint8_t*,const uint8_t*,uint64_t) { std::abort(); }
uint64_t mypass_local_v2_now_ms() { return run ? run->now : 500; }
int32_t mypass_local_v2_open(const uint8_t *p, size_t n, uint8_t *c,
                             uint8_t *s) {
  auto &f = *run;
  REQUIRE(QByteArrayView(reinterpret_cast<const char *>(p), qsizetype(n)) ==
          "/synthetic/test-only");
  REQUIRE(f.opens == f.closes);
  ++f.opens;
  f.revoked = false;
  f.client = token();
  if (f.opens == 1)
    f.firstClient = f.client;
  f.session = token();
  put(c, f.client);
  put(s, f.session);
  return MYPASS_OK;
}
int32_t mypass_local_v2_submit(const uint8_t *c, const uint8_t *b, size_t n) {
  auto &f = *run;
  REQUIRE(get(c) == f.client && n >= 59 && !f.revoked && !f.owned &&
          get(b + 18) == f.session);
  f.expected = get(b + 18);
  f.op = b[42];
  f.submittedDeadline = qFromLittleEndian<quint64>(b + 34);
  Id durable = get(b + 43), promotion{};
  QByteArray data;
  int32_t code = MYPASS_OK;
  switch (f.op) {
  case MYPASS_CREATE:
    REQUIRE(++f.creates == 1);
    f.origin = durable;
    if (f.creation) {
      f.pending = durable;
      code = f.fault;
    } else {
      code = MYPASS_COMMITTED;
      promotion = token();
    }
    break;
  case MYPASS_UNLOCK:
    if (f.ordinary)
      REQUIRE(f.opens == 1 && f.client == f.firstClient);
    else
      REQUIRE(f.opens >= 2);
    ++f.unlocks;
    if (!f.ordinary && f.unlocks == 1)
      code = MYPASS_AUTHENTICATION;
    else
      promotion = token();
    break;
  case MYPASS_PREVIEW_LIVE:
  case MYPASS_PREVIEW_TOTP_LIVE:
  case MYPASS_PREVIEW_PORTABLE_LIVE:
    REQUIRE(n == 63 && qFromLittleEndian<quint32>(b + 59) == 0);
    ++f.lists;
    data = previewOffset(1) + previewOffset(0) + asBytes(f.item) + asBytes(f.revision) + QByteArray(9, 0);
    // Login data is read on explicit edit. Notes now load immediately on selection.
    data.append(char(1));
    data.append(QByteArray("\x04\x00Note\x00\x00\x00\x00", 10));
    break;
  case MYPASS_LIVE:
    ++f.lists;
    data = asBytes(f.item) + asBytes(f.revision) + QByteArray(9, 0);
    break;
  case MYPASS_DELETE:
    REQUIRE(++f.writes == 1 && n == 91 && get(b + 59) == f.item);
    f.pending = durable;
    code = f.fault;
    if (code == MYPASS_COMMITTED)
      data = asBytes(durable) + asBytes(f.item) + asBytes(f.revision) + QByteArray(1, 0);
    break;
  case MYPASS_READ_LOCAL:
    data = note("NOT FOR DISPLAY", "SYNTHETIC ONLY");
    if (!f.blockCopy && !f.copyError)
      code = f.fault;
    break;
  case MYPASS_RECONCILE:
    REQUIRE(n == 75 && durable == Id{});
    if (!f.creation && get(b + 59) == f.origin) {
      if (f.wrongOrigin)
        code = MYPASS_MISSING;
      break;
    }
    REQUIRE(get(b + 59) == f.pending && f.pending != Id{} && f.unlocks >= 2);
    ++f.checks;
    if (f.missing && f.checks == 1) {
      code = MYPASS_MISSING;
      break;
    }
    if (f.creation && (f.checks == 3 || f.lateReceipt || f.badAdmission))
      break;
    // Malformed item receipt. Real missing operations return MYPASS_MISSING.
    if (!f.creation && f.checks == 1)
      break;
    data = asBytes(f.checks == 2 ? token() : f.pending) +
           asBytes(f.checks == 3 && !f.creation ? token() : f.item) +
           asBytes(f.revision) + QByteArray(1, 0);
    break;
  default:
    REQUIRE(false);
  }
  f.reply = asBytes(get(b + 2)) + QByteArray(4, 0) + asBytes(promotion) + data;
  qToLittleEndian<qint32>(code, f.reply.data() + 16);
  if (code < 0)
    f.revoked = true;
  if (promotion != Id{})
    f.session = promotion;
  if (f.expireOp == f.op && f.expireBeforePoll)
    f.now = f.submittedDeadline;
  return MYPASS_OK;
}
int32_t mypass_local_v2_poll(const uint8_t *c, const uint8_t *expected,
                             const uint8_t *id, uint8_t *l, size_t *n) {
  auto &f = *run;
  REQUIRE(get(expected) == f.expected && get(c) == f.client &&
          get(id) == readId(f.reply.constData()) && !f.owned);
  f.owned = true;
  ++f.leases;
  f.lease = token();
  put(l, f.lease);
  *n = size_t(f.reply.size());
  return MYPASS_OK;
}
int32_t mypass_local_v2_reply_copy(const uint8_t *l, uint8_t *b, size_t n) {
  auto &f = *run;
  REQUIRE(f.owned && get(l) == f.lease && n == size_t(f.reply.size()));
  std::memcpy(b, f.reply.constData(), n);
  if (f.op == MYPASS_RECONCILE && f.creation) {
    if (f.badAdmission)
      b[0] ^= 1;
    if (f.lateReceipt) {
      copying.release();
      REQUIRE(resume.tryAcquire(1, 3000));
    }
  }
  if (f.op == MYPASS_READ_LOCAL) {
    if (f.blockCopy) {
      copying.release();
      REQUIRE(resume.tryAcquire(1, 3000));
    }
    if (f.copyError) {
      f.revoked = true;
      return MYPASS_LOCKED;
    }
  }
  if (f.expireOp == f.op && f.expireAfterCopy)
    f.now = f.submittedDeadline;
  return MYPASS_OK;
}
int32_t mypass_local_v2_reply_free(const uint8_t *l) {
  auto &f = *run;
  REQUIRE(f.owned && get(l) == f.lease);
  ++f.frees;
  f.owned = false;
  wipe(f.reply);
  return MYPASS_OK;
}
int32_t mypass_local_v2_cancel(const uint8_t *, const uint8_t *,
                               const uint8_t *) {
  ++run->cancellations;
  return MYPASS_CANCELED;
}
int32_t mypass_local_v2_lock_exact(const uint8_t *c, const uint8_t *,
                                   uint8_t *s) {
  auto &f = *run;
  REQUIRE(get(c) == f.client && !f.owned);
  if (f.revoked)
    return MYPASS_LOCKED;
  f.session = token();
  put(s, f.session);
  return MYPASS_OK;
}
int32_t mypass_local_v2_close_join(const uint8_t *c) {
  auto &f = *run;
  REQUIRE(get(c) == f.client && !f.owned && f.leases == f.frees);
  ++f.closes;
  return f.closeError ? MYPASS_IO : MYPASS_OK;
}
}
static void exercise(Scenario &f, bool reading) {
  run = &f;
  {
    Window w("/synthetic/test-only");
    w.show();
    auto button = [&](const char *name) {
      auto b = w.findChild<QPushButton *>(name);
      REQUIRE(b);
      return b;
    };
    auto tree = w.findChild<QTreeWidget *>();
    auto pw = w.findChild<QLineEdit *>("password");
    auto wait = [&] {
      QDeadlineTimer timeout(3000);
      do {
        QCoreApplication::processEvents();
        QThread::msleep(1);
      } while (!w.settled() && !timeout.hasExpired());
      REQUIRE(w.settled() && !QApplication::activeModalWidget());
      REQUIRE(!w.message().contains("SYNTHETIC ONLY") &&
              !w.message().contains("NOT FOR DISPLAY"));
    };
    auto auth = [&] {
      REQUIRE(fixtureSetMaster(pw,"invented-test-only"));
      button("enter")->click();
      wait();
    };
    auto locked = [&] {
      REQUIRE(pw->isVisible() && pw->text().isEmpty() && !tree->isEnabled() &&
              tree->topLevelItemCount() == 0);
      REQUIRE(!button("new")->isEnabled() && !button("move")->isEnabled() &&
              !button("edit")->isEnabled() && !button("resolve")->isEnabled());
      REQUIRE(button("enter")->text().contains("Unlock"));
    };
    auth();
    if (f.ordinary) {
      REQUIRE(tree->isEnabled() && f.opens == 1);
      button("lock")->click();
      wait();
      locked();
      REQUIRE(f.opens == 1 && f.closes == 0);
      auth();
      REQUIRE(f.opens == 1 && f.closes == int(f.wrongOrigin) && f.unlocks == 1 &&
              f.creates == 1);
      if (f.wrongOrigin) {
        locked();
        REQUIRE(f.lists == 1);
      } else
        REQUIRE(tree->isEnabled() && f.lists == 2);
    } else {
      if (!f.creation) {
        REQUIRE(tree->topLevelItemCount() == 1);
        tree->setCurrentItem(tree->topLevelItem(0));
        button(reading ? "edit" : "move")->click();
        if (f.blockCopy) {
          REQUIRE(copying.tryAcquire(1, 3000));
          button("lock")->click();
          locked();
          resume.release();
        }
        wait();
      }
      locked();
      if (f.closeError)
        REQUIRE(!button("enter")->isEnabled());
      else if (!reading) {
        const int previous = f.lists;
        auth();
        locked();
        auth();
        REQUIRE(f.creates == 1 && f.unlocks == 2 && f.checks == 0 &&
                f.lists == previous);
        if (f.lateReceipt || f.badAdmission || f.missing) {
          button("resolve")->click();
          if (f.lateReceipt) {
            REQUIRE(copying.tryAcquire(1, 3000));
            button("lock")->click();
            resume.release();
          }
          wait();
          locked();
          REQUIRE(f.lists == previous && f.creates == 1 && f.checks == 1);
        } else {
          const int attempts = f.creation ? 3 : 4;
          for (int i = 0; i < attempts; ++i) {
            REQUIRE(!button("new")->isEnabled() && !tree->isEnabled() &&
                    button("resolve")->isEnabled());
            button("resolve")->click();
            wait();
          }
          REQUIRE(f.checks == attempts && f.lists == previous + 1 &&
                  tree->isEnabled() && button("new")->isEnabled());
          REQUIRE(f.creates == 1 && f.writes == (f.creation ? 0 : 1));
          REQUIRE(button("new")->isEnabled() &&
                  !button("resolve")->isVisible());
        }
      }
    }
  }
  REQUIRE(f.opens == f.closes && f.leases == f.frees && !f.owned);
}
// Deterministic synthetic lease timing only. Actual linked core checks
// its own generation/deadline; this verifies the Qt admission interpretation.
static void deadlineReceipts() {
  auto exerciseTerminal = [](int op, int code, bool beforePoll) {
    Scenario f(code);
    run = &f;
    Session s;
    REQUIRE(s.open("/synthetic/test-only") == MYPASS_OK);
    if (op != MYPASS_CREATE)
      REQUIRE(s.call(MYPASS_CREATE, "synthetic-only").status == MYPASS_COMMITTED);
    const auto old = s.current();
    f.expireOp = op;
    f.expireBeforePoll = beforePoll;
    f.expireAfterCopy = !beforePoll;
    QByteArray input;
    if (op == MYPASS_CREATE)
      input = "synthetic-only";
    else if (op == MYPASS_RECONCILE)
      input = asBytes(f.origin);
    else
      input = asBytes(f.item) + asBytes(f.revision);
    auto result = s.call(op, input);
    if (op == MYPASS_DELETE && code == MYPASS_COMMITTED) {
      REQUIRE(result.status == MYPASS_COMMITTED && result.payload.bytes.size() == 49 &&
              readId(result.payload.bytes.constData()) == result.durable);
    } else if (op == MYPASS_DELETE && code < 0) {
      REQUIRE(result.status == code && result.definitelyNotCommitted &&
              result.payload.bytes.isEmpty());
    } else {
      REQUIRE(result.status < 0 && result.payload.bytes.isEmpty() && s.current() == old);
    }
    REQUIRE(f.now == f.submittedDeadline && f.cancellations == 0 &&
            f.leases == f.frees && !f.owned);
    REQUIRE(s.close() == MYPASS_OK);
  };
  exerciseTerminal(MYPASS_DELETE, MYPASS_COMMITTED, true);
  exerciseTerminal(MYPASS_DELETE, MYPASS_COMMITTED, false);
  exerciseTerminal(MYPASS_DELETE, MYPASS_TOO_LARGE, false);
  exerciseTerminal(MYPASS_READ_LOCAL, MYPASS_OK, false);
  exerciseTerminal(MYPASS_RECONCILE, MYPASS_OK, false);
  exerciseTerminal(MYPASS_CREATE, MYPASS_COMMITTED, false);
  qInfo("PASS synthetic exact late terminal receipts and expired disclosures");
}
// The exact new superset keeps old note previews and adds a metadata-only
// imported row. Old decoders must refuse it rather than exposing new fields.
static void portablePreviewAdapter(){
  Id item{4},revision{5};QByteArray frame=previewOffset(1)+previewOffset(0)+asBytes(item)+asBytes(revision)+QByteArray(9,0);
  frame.append(char(6));frame.append(QByteArray("\x08\x00Imported\x00\x00\x00\x00",14));
  quint32 total=0;QList<Row> rows;
  REQUIRE(parsePreview(frame,false,0,total,rows,true,true)&&total==1&&rows.size()==1&&rows[0].kind==6&&rows[0].title=="Imported"&&rows[0].username.isEmpty()&&rows[0].origin.isEmpty());
  rows.clear();total=0;REQUIRE(!parsePreview(frame,false,0,total,rows,true,false)&&rows.isEmpty());
  for(int kind=6;kind<=13;++kind){
    rows.clear();total=0;frame[49]=char(kind);
    // 8-byte page header + 41-byte exact summary precedes category.
    REQUIRE(parsePreview(frame,false,0,total,rows,true,true)&&rows[0].kind==kind);
  }
  rows.clear();total=0;frame[49]=char(14);
  REQUIRE(!parsePreview(frame,false,0,total,rows,true,true));
}
static void loginExtrasTest() {
  LoginData login;
  QJsonObject raw{{"title","Fixture"},{"origin","example.test"},{"username","name"},
                  {"password","fixture-password"},{"notes","line one\r\nline two"},{"has_totp",true}};
  REQUIRE(login.decode(raw) && login.hasTotp && login.notes=="line one\r\nline two");
  auto payload=[&]{return QJsonDocument::fromJson(login.encoded()).object().value("login").toObject();};
  REQUIRE(payload().size()==4);
  login.writeNotes=login.writeSetup=true;
  login.notes.clear();
  REQUIRE(payload().value("notes").isString() && payload().value("notes").toString().isEmpty());
  REQUIRE(payload().value("totp").isString() && payload().value("totp").toString().isEmpty());
  raw.insert("totp","unexpected");
  REQUIRE(!login.decode(raw));
  raw.remove("totp");raw.remove("notes");raw.remove("has_totp");
  LoginData legacy;
  REQUIRE(legacy.decode(raw) && !legacy.hasTotp && legacy.notes.isEmpty());
  Id item{4},revision{5};
  QByteArray frame=previewOffset(1)+previewOffset(0)+asBytes(item)+asBytes(revision)+QByteArray(9,0);
  frame[40]=char(128|16);
  frame.append(char(1));frame.append(QByteArray("\x08\x00Imported\x00\x00\x00\x00",14));
  quint32 total=0;QList<Row> rows;
  REQUIRE(parsePreview(frame,false,0,total,rows,true,true) && rows.first().hasNotes && rows.first().hasTotp);
  rows.clear();frame[49]=char(2);
  REQUIRE(!parsePreview(frame,false,0,total,rows,true,true));
}
static void barcodeFormatsTest() {
  REQUIRE(inferBarcode("4006381333931")=="EAN_13");
  REQUIRE(inferBarcode("4006381333932")=="CODE_128");
  REQUIRE(inferBarcode("00123 A-9")=="CODE_128");
  REQUIRE(inferBarcode(QString(80,'~'))=="CODE_128");
  REQUIRE(inferBarcode(QString(81,'~'))=="QR_CODE");
  REQUIRE(inferBarcode("https://example.test/path")=="QR_CODE");
  REQUIRE(inferBarcode("a\nb")=="QR_CODE");
  REQUIRE(inferBarcode(QString::fromUtf8("café"))=="QR_CODE");
  REQUIRE(!validBarcode("EAN_13","4006381333932"));
  REQUIRE(!validBarcode("QR_CODE",QString(1001,QChar(0xE9))));
  REQUIRE(barcodeKind("ordinary\nsecure note").isEmpty());
  QDialogButtonBox buttons;
  auto formats=barcodeFormats(buttons,barcodeKind("QR_CODE\n00123"));
  REQUIRE(buttons.findChild<QToolButton*>("barcodeFormat"));
  REQUIRE(selectedBarcode(*formats,"00123")=="QR_CODE");
  formats->actions().first()->trigger();
  REQUIRE(selectedBarcode(*formats,"00123")=="CODE_128");
  REQUIRE(selectedBarcode(*formats,"4006381333931")=="EAN_13");
}

int main(int argc, char **argv) {
  QApplication app(argc, argv);
  smallthingz::DesktopUi uiTheme(app, mp::desktopThemeOptions());
  REQUIRE(app.platformName() == "offscreen");
  loginExtrasTest();
  barcodeFormatsTest();
  portablePreviewAdapter();
  for (int code : {MYPASS_CONFLICT, MYPASS_IO, MYPASS_UNCERTAIN}) {
    Scenario f(code);
    exercise(f, false);
  }
  Scenario creation(MYPASS_UNCERTAIN);
  creation.creation = true;
  exercise(creation, false);
  Scenario late(0);
  late.blockCopy = true;
  exercise(late, true);
  Scenario denied(MYPASS_LOCKED);
  exercise(denied, true);
  Scenario copyFail(0);
  copyFail.copyError = true;
  exercise(copyFail, true);
  Scenario closeFail(MYPASS_IO);
  closeFail.closeError = true;
  exercise(closeFail, true);
  Scenario ordinary(0);
  ordinary.ordinary = true;
  exercise(ordinary, false);
  Scenario changed(0);
  changed.ordinary = changed.wrongOrigin = true;
  exercise(changed, false);
  Scenario absent(MYPASS_UNCERTAIN);
  absent.creation = absent.missing = true;
  exercise(absent, false);
  Scenario missingEdit(MYPASS_IO);
  missingEdit.missing = true;
  exercise(missingEdit, false);
  Scenario wrong(MYPASS_UNCERTAIN);
  wrong.creation = wrong.badAdmission = true;
  exercise(wrong, false);
  Scenario stale(MYPASS_UNCERTAIN);
  stale.creation = stale.lateReceipt = true;
  exercise(stale, false);
  deadlineReceipts();
  qInfo("PASS synthetic revocation, identity and receipt scenarios");
}
