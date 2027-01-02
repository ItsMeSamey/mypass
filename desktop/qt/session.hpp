#pragma once
#include <QByteArray>
#include <QDateTime>
#include <QList>
#include <QStringDecoder>
#include <QThread>
#include <QUuid>
#include <QtEndian>
#include <array>
#include <atomic>
#include <cstring>
#include <cstdio>
#include <functional>
#include <limits>
#include <mypass_local_v2.h>
#include <utility>
#include <time.h>
#ifndef MYPASS_TEST_DIRECT_ABI
#include "actor_client.hpp"
#endif
namespace mp {
static_assert(MYPASS_LOCAL_ABI_MAJOR == 2 && MYPASS_LOCAL_HEADER_BYTES == 59);
using Id = std::array<uint8_t, 16>;
inline qint64 bootMs() {
  timespec t{};
  if (clock_gettime(CLOCK_BOOTTIME, &t)) return -1;
  return qint64(t.tv_sec) * 1000 + t.tv_nsec / 1000000;
}
inline bool validTotpWindow(quint64 start,quint64 end) {
  return end>start && end-start<=300 && start%(end-start)==0 &&
         end<=quint64(std::numeric_limits<qint64>::max()/1000);
}
inline bool validTotpPayload(QByteArrayView b) {
  if (b.size()!=23 && b.size()!=25) return false;
  const auto start=qFromLittleEndian<quint64>(b.data());
  const auto end=qFromLittleEndian<quint64>(b.data()+8);
  const int n=quint8(b[16]);
  if ((n!=6 && n!=8) || b.size()!=17+n || !validTotpWindow(start,end)) return false;
  for (int j=0;j<n;++j) if (b[17+j]<'0'||b[17+j]>'9') return false;
  return true;
}
inline Id token() {
  const auto raw = QUuid::createUuid().toRfc4122();
  Id result{};
  std::memcpy(result.data(), raw.constData(), 16);
  return result;
}
inline void wipe(QByteArray &value) {
  if (!value.isEmpty() && value.isDetached()) {
    volatile char *p = value.data();
    for (qsizetype i = 0; i < value.size(); ++i)
      p[i] = 0;
  }
  value.clear();
}
struct Buffer {
  QByteArray bytes;
  Buffer() = default;
  Buffer(const Buffer &) = delete;
  Buffer &operator=(const Buffer &) = delete;
  Buffer(Buffer &&o) noexcept : bytes(std::move(o.bytes)) {}
  Buffer &operator=(Buffer &&o) noexcept {
    if (this != &o) {
      wipe(bytes);
      bytes = std::move(o.bytes);
    }
    return *this;
  }
  ~Buffer() { wipe(bytes); }
};
// CoreBridge is included inside mp after Buffer/Id definitions.
#include "core_bridge.hpp"
inline bool itemTargetOperation(int op) {
  return op==MYPASS_ARCHIVE || op==MYPASS_ATTACHMENTS || op==MYPASS_ATTACH || op==MYPASS_READ_ATTACHMENT ||
         op == MYPASS_LOGIN_NOTES || op == MYPASS_READ_LOCAL || op == MYPASS_TOTP_CODE || op == MYPASS_TOTP_OPTIONS || op==MYPASS_PORTABLE_PREVIEW ||
         op==MYPASS_PORTABLE_FIELD || op==MYPASS_PORTABLE_TOTP || op==MYPASS_PORTABLE_EDIT_FORM || op==MYPASS_PORTABLE_EDIT_PREPARE ||
         op==MYPASS_PORTABLE_EDIT_BATCH || op==MYPASS_PORTABLE_EDIT_COMMIT || op==MYPASS_PORTABLE_UNDO ||
         op == MYPASS_REPLACE || op == MYPASS_TRASH_BATCH || op == MYPASS_DELETE ||
         op == MYPASS_RESTORE || op == MYPASS_REPLACE_TOTP || op == MYPASS_EDIT_TOTP_METADATA ||
         op == MYPASS_SUPPLEMENTAL_FIELD || op == MYPASS_SUPPLEMENTAL_EDIT_PREVIEW ||
         op == MYPASS_REPLACE_SUPPLEMENTAL;
}
struct Answer {
  int status = MYPASS_INVALID;
  // Only an unadmitted request or an exact completed prepublication denial.
  bool definitelyNotCommitted = false;
  bool sameSnapshot = false;
  bool bootLinked = false;
  Id durable{}, target{}, queried{}, readItem{}, readRevision{}, verifiedOrigin{};
  quint64 deadline = 0;
  quint8 supplementalKind=0, supplementalField=0,portableKind=0;
  quint16 portableIndex=0;
  // TOTP only: anchor at successful native disclosure, not queued UI receipt.
  qint64 totpWallAtCopy = -1, totpBootAtCopy = -1;
  Buffer payload;
};
struct Ref {
  Id id{}, revision{};
};
struct Row {
  Ref ref;
  bool trashed, conflict;
  quint64 deleted;
  quint8 kind = 0;
  QString title, username, origin;
  bool hasFiles=false, archived=false, hasTotp=false, hasPassword=false, hasPasskey=false, hasNotes=false;
};
inline Id readId(const char *p) {
  Id id;
  std::memcpy(id.data(), p, id.size());
  return id;
}
inline bool parseList(const QByteArray &bytes, bool trash, QList<Row> &rows) {
  rows.clear();
  if (bytes.size() % 41 || bytes.size() > MYPASS_LOCAL_MAX_REQUEST)
    return false;
  QList<Row> next;
  next.reserve(bytes.size() / 41);
  for (qsizetype i = 0; i < bytes.size(); i += 41) {
    const char *p = bytes.constData() + i;
    const auto flags = quint8(p[32]);
    Row row{{readId(p), readId(p + 16)},
            bool(flags & 1),
            bool(flags & 2),
            qFromLittleEndian<quint64>(p + 33)};
    if (flags > 3 || row.trashed != trash || row.ref.id == Id{} ||
        row.ref.revision == Id{})
      return false;
    next.append(row);
  }
  rows.swap(next);
  return true;
}
inline QByteArray reference(Ref r) {
  QByteArray b(reinterpret_cast<const char *>(r.id.data()), 16);
  b.append(reinterpret_cast<const char *>(r.revision.data()), 16);
  return b;
}
inline QByteArray previewOffset(quint32 offset) {
  QByteArray result(4, Qt::Uninitialized);
  qToLittleEndian<quint32>(offset, result.data());
  return result;
}
inline bool parsePreview(const QByteArray &b, bool trash, quint32 offset,
                         quint32 &total, QList<Row> &rows, bool totp=false,bool portable=false) {
  if (b.size() < 8 || b.size() > MYPASS_LOCAL_MAX_REQUEST) return false;
  const auto n = qFromLittleEndian<quint32>(b.constData());
  if (n > 12288 || offset > n || qFromLittleEndian<quint32>(b.constData()+4) != offset ||
      rows.size() != offset || (offset && n != total)) return false;
  qsizetype pos = 8;
  QList<Row> next;
  for (quint32 i = offset; i < n && i - offset < 128; ++i) {
    if (b.size() - pos < 42) return false;
    QList<Row> one;
    auto header=b.mid(pos,41);
    const quint8 bits=quint8(header[32]);
    if (!portable && bits>3) return false;
    header[32]=char(bits&3);
    if (!parseList(header, trash, one) || one.size() != 1) return false;
    auto row = one.takeFirst();
    row.hasFiles=bits&4; row.archived=bits&8; row.hasTotp=bits&16; row.hasPassword=bits&32; row.hasPasskey=bits&64; row.hasNotes=bits&128;
    row.kind = quint8(b[pos+41]); pos += 42;
    if (row.hasNotes && row.kind!=1) return false;
    if (row.hasPasskey && (row.kind!=6 || row.conflict || trash)) return false;
    const Row *previous = !next.isEmpty() ? &next.last() :
                          !rows.isEmpty() ? &rows.last() : nullptr;
    if (row.kind > (portable ? 13 : totp ? 5 : 4) || (previous &&
        (previous->ref.id > row.ref.id ||
         (previous->ref.id == row.ref.id && previous->ref.revision >= row.ref.revision)))) return false;
    const int limits[]{512,1024,2048};
    QString *fields[]{&row.title,&row.username,&row.origin};
    for (int f=0; f<3; ++f) {
      if (b.size()-pos < 2) return false;
      const auto len = qFromLittleEndian<quint16>(b.constData()+pos); pos += 2;
      if (len > limits[f] || b.size()-pos < len) return false;
      QStringDecoder decoder(QStringDecoder::Utf8);
      *fields[f] = decoder(QByteArrayView(b.constData()+pos,len));
      if (decoder.hasError()) return false;
      pos += len;
    }
    if ((row.kind == 0 && !row.title.isEmpty()) ||
        (row.kind != 0 && row.title.trimmed().isEmpty()) ||
        (row.kind != 1 && row.kind != 5 && row.kind != 6 && (!row.username.isEmpty() || !row.origin.isEmpty())) ||
        (row.kind == 5 && (row.username.trimmed().isEmpty() || row.username.toUtf8().size() > 512 || row.origin.toUtf8().size() > 512))) return false;
    next.append(std::move(row));
  }
  if (pos != b.size()) return false;
  total = n;
  rows.append(next);
  return true;
}
struct Lease {
  Id id{};
  size_t length = 0;
  bool owned = false;
  CoreBridge* bridge=nullptr;
  Id owner{};
  Lease() = default;
  Lease(const Lease &) = delete;
  Lease &operator=(const Lease &) = delete;
  int release() {
    if (!owned)
      return MYPASS_INVALID;
    owned = false;
    return bridge?bridge->release(owner,id):MYPASS_INVALID;
  }
  ~Lease() {
    if (owned)
      release();
  }
};
// One controller thread owns this object. The only actor is the Rust core.
class Session {
  Id client{}, session{};
  CoreBridge bridge;
  bool opened = false, poisoned = false;
#ifdef MYPASS_TEST_HARNESS
  bool fixtureLateCompletedTotp = false;
  bool fixtureLatePendingGate = false;
#endif

public:
#ifdef MYPASS_TEST_HARNESS
  // Simulate an admission deadline crossing only after a real successful
  // native response is copied and released, never alter native clocks.
  void fixtureExpireNextCompletedTotp() { fixtureLateCompletedTotp=true; }
  bool fixtureLateTotpPending() const { return fixtureLateCompletedTotp; }
  // Cross the local wait deadline only after a real pending gate admission.
  // The original native deadline/clock, cancel and reply are not substituted.
  void fixtureExpireNextPendingGate() { fixtureLatePendingGate=true; }
#endif
  std::function<bool(int, Id, Id)> beforeWrite;
  struct Pending {
    Id expected{}, admission{}, durable{};
    quint64 deadline = 0;
    int op = 0;
  };
  Session() = default;
  Session(const Session &) = delete;
  Session &operator=(const Session &) = delete;
  ~Session() {
    if (opened)
      close();
  }
  Id current() const { return session; }
  bool saveBoot(const Id&creation,const QByteArray&grant){return opened&&!poisoned&&bridge.bootSave(client,session,creation,grant);}
  int open(const QByteArray &path) {
    if (opened || poisoned || path.isEmpty())
      return MYPASS_INVALID;
    Id c{}, s{};
    auto rc = bridge.open(path,c,s);
    if (rc == MYPASS_OK) {
      client = c;
      session = s;
      opened = true;
    }
    return rc;
  }
  int lock() {
    if (!opened)
      return MYPASS_CLOSED;
    Id next{};
    int rc = bridge.lock(client,session,next);
    if (rc == MYPASS_OK)
      session = next;
    else
      poisoned = true;
    return rc;
  }
  int close() {
    if (!opened)
      return MYPASS_CLOSED;
    auto rc = bridge.close(client);
    opened = false;
    client = {};
    session = {};
    // A confirmed close retires even a server-revoked generation.
    poisoned = rc != MYPASS_OK;
    return rc;
  }
  int begin(int op, const QByteArray &payload, Pending &p,Id creationOverride={}) {
    if(creationOverride!=Id{}&&op!=MYPASS_CREATE)return MYPASS_INVALID;
    if (!opened || poisoned)
      return MYPASS_CLOSED;
    if (payload.size() > (op==MYPASS_ATTACH ? MYPASS_LOCAL_FILE_FRAME : MYPASS_LOCAL_MAX_REQUEST) - 59)
      return MYPASS_TOO_LARGE;
    bool persistent = false;
    switch (op) {
    case MYPASS_CREATE:
    case MYPASS_INSERT:
    case MYPASS_ATTACH:
    case MYPASS_ARCHIVE:
    case MYPASS_REPLACE:
    case MYPASS_INSERT_TOTP:
    case MYPASS_EDIT_TOTP_METADATA:
    case MYPASS_REPLACE_TOTP:
    case MYPASS_INSERT_SUPPLEMENTAL:
    case MYPASS_REPLACE_SUPPLEMENTAL:
    case MYPASS_TRASH_BATCH:
    case MYPASS_DELETE:
    case MYPASS_RESTORE:
    case MYPASS_PORTABLE_EDIT_BATCH:
    case MYPASS_PORTABLE_EDIT_COMMIT:
    case MYPASS_PORTABLE_UNDO:
      persistent = true;
      break;
    case MYPASS_UNLOCK_BOOT:
    case MYPASS_BROWSER_LIST:
    case MYPASS_BOOT_MATERIAL:
    case MYPASS_UNLOCK_LINKED:
    case MYPASS_EXCHANGE:
    case MYPASS_UNLOCK:
    case MYPASS_LIVE:
    case MYPASS_TRASH:
    case MYPASS_PREVIEW_LIVE:
    case MYPASS_PREVIEW_TRASH:
    case MYPASS_PREVIEW_TOTP_LIVE:
    case MYPASS_PREVIEW_TOTP_TRASH:
    case MYPASS_TOTP_OPTIONS:
    case MYPASS_TOTP_CODE:
    case MYPASS_LOGIN_NOTES:
    case MYPASS_READ_LOCAL:
    case MYPASS_DUPLICATES:
    case MYPASS_CLEAN_DUPLICATES:
    case MYPASS_ATTACHMENTS:
    case MYPASS_READ_ATTACHMENT:
    case MYPASS_SUPPLEMENTAL_FIELD:
    case MYPASS_SUPPLEMENTAL_EDIT_PREVIEW:
    case MYPASS_PORTABLE_PREVIEW:
    case MYPASS_PORTABLE_EDIT_FORM:
    case MYPASS_PORTABLE_EDIT_PREPARE:
    case MYPASS_PORTABLE_FIELD:
    case MYPASS_PORTABLE_TOTP:
    case MYPASS_PREVIEW_PORTABLE_LIVE:
    case MYPASS_PREVIEW_PORTABLE_TRASH:
    case MYPASS_EXCHANGE_PORTABLE:
    case MYPASS_DESKTOP_PASSKEY_DISCOVER:
    case MYPASS_DESKTOP_PASSKEY_CREATE:
    case MYPASS_DESKTOP_PASSKEY_ASSERT:
    case MYPASS_DESKTOP_FILL_DISCOVER:
    case MYPASS_SSH_IDENTITIES:
    case MYPASS_SSH_SIGN:
    case MYPASS_DESKTOP_FILL_SELECTED:
    case MYPASS_RECONCILE:
      break;
    default:
      return MYPASS_UNAVAILABLE;
    }
    p = {session, token(), persistent ? (creationOverride==Id{}?token():creationOverride) : Id{},
         mypass_local_v2_now_ms() + 60000, op};
    if (p.admission == Id{} ||
        (persistent && (p.durable == Id{} || p.admission == p.durable)))
      return MYPASS_RANDOM;
    const size_t packetLength=59+size_t(payload.size());
    auto *b=bridge.packet(client,packetLength);
    if(!b)return MYPASS_RESOURCE;
    qToLittleEndian<quint16>(2, b);
    std::memcpy(b + 2, p.admission.data(), 16);
    std::memcpy(b + 18, p.expected.data(), 16);
    qToLittleEndian<quint64>(p.deadline, b + 34);
    b[42] = uint8_t(op);
    std::memcpy(b + 43, p.durable.data(), 16);
    if (!payload.isEmpty())
      std::memcpy(b + 59, payload.constData(), size_t(payload.size()));
    if (persistent && beforeWrite) {
      const auto target = (op == MYPASS_REPLACE || op == MYPASS_REPLACE_TOTP || op == MYPASS_EDIT_TOTP_METADATA || op == MYPASS_REPLACE_SUPPLEMENTAL || op == MYPASS_TRASH_BATCH || op == MYPASS_DELETE ||
                           op == MYPASS_RESTORE || op==MYPASS_PORTABLE_EDIT_BATCH || op==MYPASS_PORTABLE_EDIT_COMMIT || op==MYPASS_PORTABLE_UNDO) &&
                                  payload.size() >= 32
                              ? readId(payload.constData())
                              : Id{};
      if (!beforeWrite(op, p.durable, target)) {
        bridge.clear();
        return MYPASS_IO;
      }
    }
    return bridge.submit(client,packetLength);
  }
  // Native foreground-only import, source passwords/session/records remain
  // in the Rust worker and official CLI. Only sanitized counts cross the ABI.
  int beginImport(const QByteArray &cli,const QByteArray &digest,const QByteArray &runtime,
                  int input,int output,Id &job) {
    if (!opened||poisoned||digest.size()!=32||cli.isEmpty()||runtime.isEmpty()) return MYPASS_INVALID;
    return bridge.importBegin(client,session,cli,digest,runtime,input,output,job);
  }
  int reviewImport(Id job,std::array<uint64_t,15> &counts) {
    if(!opened||poisoned||job==Id{})return MYPASS_INVALID;
    return bridge.importReview(client,session,job,counts);
  }
  int setImportDefault(Id job,quint8 mode) {
    if(!opened||poisoned||job==Id{}||mode>5)return MYPASS_INVALID;
    return bridge.importDefault(client,session,job,mode);
  }
  int cancelImport(Id job) {
    if(!opened||poisoned||job==Id{})return MYPASS_INVALID;
    return bridge.importCancel(client,session,job);
  }
  int commitImport(Id job,quint64 &count) {
    if (!opened||poisoned||job==Id{}) return MYPASS_INVALID;
    Pending p{session,token(),{},mypass_local_v2_now_ms()+60000,0};
    if(p.admission==Id{})return MYPASS_RANDOM;
    const auto rc=bridge.importCommit(client,session,job,p.admission,p.deadline);
    if(rc!=MYPASS_OK)return rc;
    Lease l;
    const int polled=wait(p,l);
    if(polled!=MYPASS_OK)return MYPASS_UNCERTAIN;
    if(l.length!=36&&l.length!=44)return MYPASS_UNCERTAIN;
    const auto copy=bridge.copy(client,l.id,l.length);
    struct ClearReply{CoreBridge& value;~ClearReply(){value.clear();}} clear{bridge};
    const auto released=l.release();
    const char* reply=bridge.reply();
    if(copy!=MYPASS_OK||released!=MYPASS_OK||!reply||readId(reply)!=p.admission||
       readId(reply+20)!=Id{})return MYPASS_UNCERTAIN;
    const auto status=qFromLittleEndian<qint32>(reply+16);
    if(status<0)return l.length==36?status:MYPASS_UNCERTAIN;
    if((status!=MYPASS_OK&&status!=MYPASS_COMMITTED)||l.length!=44)return MYPASS_UNCERTAIN;
    count=qFromLittleEndian<quint64>(reply+36);
    return status;
  }

  QString retryImport(const QByteArray &account,const std::atomic_bool *stop) {
    Id job{};
    std::array<uint64_t,15> counts{};
    quint64 inserted=0;
    auto finish=[&](int status,const QString &text){
      if(qEnvironmentVariableIntValue("MYPASS_IMPORT_REPORT")==1){
        QByteArray line="MYPASS_IMPORT "+QByteArray::number(status);
        for(auto n:counts)line+=" "+QByteArray::number(qulonglong(n));
        line+=" "+QByteArray::number(inserted)+"\n";
        std::fwrite(line.constData(),1,size_t(line.size()),stderr);
      }
      return text;
    };
    if(!opened||poisoned||stop->load())return finish(MYPASS_LOCKED,"Vault locked.");
    int rc=bridge.importReplay(client,session,job);
    if(rc!=MYPASS_OK)return finish(rc,"Could not start the import.");
    auto cancelJob=[&](int code,const QString &text){cancelImport(job);return finish(code,text);};
    const auto deadline=mypass_local_v2_now_ms()+60000;
    while((rc=reviewImport(job,counts))==1){
      if(stop->load()||mypass_local_v2_now_ms()>deadline)return cancelJob(MYPASS_CANCELED,"Import canceled.");
      QThread::msleep(30);
    }
    if(rc!=MYPASS_OK)return cancelJob(rc,"Could not read the encrypted copy.");
    if(!counts[1])return cancelJob(MYPASS_INVALID,"No supported items in the copy.");
    if(counts[4]&&(rc=setImportDefault(job,0))!=MYPASS_OK)return cancelJob(rc,"Website rules could not be applied.");
    if(!account.isEmpty()){
      const auto proof=call(MYPASS_EXCHANGE_PORTABLE,account,stop);
      if((proof.status!=MYPASS_OK&&proof.status!=MYPASS_COMMITTED)||proof.payload.bytes!=QByteArray(1,char(1)))
        return cancelJob(MYPASS_UNAVAILABLE,"Could not verify linked devices. Retry after sync.");
    }
    if(stop->load())return cancelJob(MYPASS_CANCELED,"Import canceled.");
    rc=commitImport(job,inserted);
    if(rc!=MYPASS_OK&&rc!=MYPASS_COMMITTED)return cancelJob(rc,"Could not confirm import. The encrypted copy is safe.");
    return finish(rc,QString("%1 added. %2 of %3 supported, including %4 passkeys.").arg(inserted)
       .arg(qulonglong(counts[1])).arg(qulonglong(counts[0])).arg(qulonglong(counts[2])));
  }
  int cancel(const Pending &p) {
    return bridge.cancel(client,p.expected,p.admission);
  }
  int poll(const Pending &p, Lease &l) {
    if (l.owned)
      return MYPASS_BUSY;
    const int rc=bridge.poll(client,p.expected,p.admission,l.id,l.length);
    l.owned=rc==MYPASS_OK;
    if(l.owned){l.bridge=&bridge;l.owner=client;}
    return rc;
  }
  int wait(const Pending &p, Lease &l, const std::atomic_bool *stop = nullptr, const std::atomic_bool *abandon = nullptr) {
    unsigned pause = 1;
#ifdef MYPASS_TEST_HARNESS
    const bool fixtureExpire=std::exchange(fixtureLatePendingGate,false)&&(p.op==MYPASS_UNLOCK||p.op==MYPASS_CREATE);
#endif
    for (;;) {
      if (stop && stop->load()) {
        cancel(p);
        return MYPASS_CANCELED;
      }
      // A browser can leave while the vault stays open. Drain the terminal
      // reply even if cancellation loses the race with publication.
      if (abandon && abandon->load()) {
        cancel(p);
        abandon = nullptr;
      }
      // A ready terminal receipt can remain valid after the admission deadline.
      // Poll once before deciding to cancel a still-pending request. Do not
      // extend its wait or retry/publish anything after the deadline.
      const auto rc = poll(p, l);
      if (rc != MYPASS_PENDING)
        return rc;
      if (mypass_local_v2_now_ms() >= p.deadline
#ifdef MYPASS_TEST_HARNESS
          || fixtureExpire
#endif
      ) {
        cancel(p);
        return MYPASS_CANCELED;
      }
      QThread::msleep(pause);
      pause = qMin(16u, pause * 2);
    }
  }
  Answer call(int op, const QByteArray &payload = {},
              const std::atomic_bool *stop = nullptr, const std::atomic_bool *abandon = nullptr,Id creationOverride={}) {
    Answer a;
    Pending p;
    if ((stop && stop->load()) || (abandon && abandon->load())) {
      a.status = MYPASS_CANCELED;
      return a;
    }
    a.status = begin(op, payload, p,creationOverride);
    a.durable = p.durable;
    if ((op == MYPASS_TRASH_BATCH || op == MYPASS_DELETE || op == MYPASS_RESTORE || op == MYPASS_REPLACE || op == MYPASS_REPLACE_TOTP || op == MYPASS_EDIT_TOTP_METADATA || op==MYPASS_REPLACE_SUPPLEMENTAL ||op==MYPASS_PORTABLE_EDIT_BATCH || op==MYPASS_PORTABLE_EDIT_COMMIT||op==MYPASS_PORTABLE_UNDO) &&
        payload.size() >= 32)
      a.target=readId(payload.constData());
    if (a.status != MYPASS_OK) {
      // Actual explicit ABI rejection changes no operation state. A broken
      // control transport AFTER transmission may have accepted the exact
      // reserved durable operation; keep its receipt for real reconciliation.
      a.definitelyNotCommitted=a.status!=MYPASS_UNCERTAIN;
      if(a.status==MYPASS_UNCERTAIN)poisoned=true;
      return a;
    }
    if (op == MYPASS_RECONCILE && payload.size() == 16)
      a.queried = readId(payload.constData());
    if (((op==MYPASS_LOGIN_NOTES || op==MYPASS_READ_LOCAL || op==MYPASS_TOTP_CODE || op==MYPASS_TOTP_OPTIONS || op==MYPASS_ATTACHMENTS) && payload.size()==32) ||
        (op==MYPASS_READ_ATTACHMENT && payload.size()==64)) {
      a.readItem = readId(payload.constData());
      a.readRevision = readId(payload.constData() + 16);
    }
    if ((op==MYPASS_PORTABLE_PREVIEW&&payload.size()==33)||
        (op==MYPASS_PORTABLE_FIELD&&payload.size()>=35)||
        (op==MYPASS_PORTABLE_TOTP&&payload.size()>=32)||
        (op==MYPASS_PORTABLE_EDIT_FORM&&payload.size()>=32)||
        (op==MYPASS_PORTABLE_EDIT_PREPARE&&payload.size()>=35)) {
      a.readItem=readId(payload.constData());a.readRevision=readId(payload.constData()+16);
      if(op==MYPASS_PORTABLE_FIELD){a.portableKind=quint8(payload[32]);a.portableIndex=qFromLittleEndian<quint16>(payload.constData()+33);}
      if(op==MYPASS_PORTABLE_TOTP)a.portableKind=8;
    }
    if ((op == MYPASS_SUPPLEMENTAL_FIELD && payload.size()==34) ||
        (op == MYPASS_SUPPLEMENTAL_EDIT_PREVIEW && payload.size()==33)) {
      a.readItem = readId(payload.constData());
      a.readRevision = readId(payload.constData()+16);
      a.supplementalKind=quint8(payload[32]);
      if(op==MYPASS_SUPPLEMENTAL_FIELD) a.supplementalField=quint8(payload[33]);
    }
    if ((op == MYPASS_TRASH_BATCH || op == MYPASS_DELETE || op == MYPASS_RESTORE || op == MYPASS_REPLACE || op == MYPASS_REPLACE_TOTP || op == MYPASS_EDIT_TOTP_METADATA || op==MYPASS_REPLACE_SUPPLEMENTAL ||op==MYPASS_PORTABLE_EDIT_BATCH || op==MYPASS_PORTABLE_EDIT_COMMIT||op==MYPASS_PORTABLE_UNDO) &&
        payload.size() >= 32)
      a.target = readId(payload.constData());
    a.deadline = p.deadline;
    // No automatic retries. Retain the operation ID for uncertain writes.
    a.status = p.durable == Id{} ? MYPASS_UNAVAILABLE : MYPASS_UNCERTAIN;
    Lease l;
    const int polled = wait(p, l, stop, abandon);
    if (polled != MYPASS_OK) {
      if (p.durable == Id{})
        a.status = polled;
      return a;
    }
    auto stale = [&] {
      return p.expected != session || (stop && stop->load());
    };
    if (stale() || l.length < 36 || l.length > (op==MYPASS_READ_ATTACHMENT ? MYPASS_LOCAL_FILE_FRAME : MYPASS_LOCAL_MAX_REQUEST + 64))
      return a;
    const int copied=bridge.copy(client,l.id,l.length);
    if(op==MYPASS_UNLOCK_BOOT&&copied==MYPASS_OK)a.bootLinked=bridge.bootLinked();
    struct ClearReply{CoreBridge& value;~ClearReply(){value.clear();}} clear{bridge};
    if ((op == MYPASS_TOTP_CODE||op==MYPASS_PORTABLE_TOTP) && copied == MYPASS_OK) {
      a.totpBootAtCopy = bootMs();
      a.totpWallAtCopy = QDateTime::currentMSecsSinceEpoch();
    }
    const int freed = l.release();
    if (freed != MYPASS_OK) {
      poisoned = true;
      return a;
    }
    if (copied != MYPASS_OK || stale()) {
      if ((op == MYPASS_TOTP_CODE||op==MYPASS_PORTABLE_TOTP) && copied == MYPASS_TOO_LATE && !stale())
        a.status = MYPASS_TOO_LATE;
      if(op==MYPASS_UNLOCK_BOOT&&copied==MYPASS_CANCELED&&!stale())a.status=MYPASS_CANCELED;
      return a;
    }
    const char *b=bridge.reply();
    if(!b||readId(b)!=p.admission)
      return a;
    auto code = qFromLittleEndian<qint32>(b + 16);
    const auto next = readId(b + 20);
    if (code < 0) {
      if (l.length != 36 || next != Id{} ||
          (code == MYPASS_STALE_ITEM && !itemTargetOperation(op)))
        return a;
      a.status = code;
      // Current core reports TooLarge only before publication; a completed
      // Canceled is emitted only before publication or at the precommit fence.
      // Only an exact copied terminal error reaches this branch, even if late.
      a.definitelyNotCommitted =
          code == MYPASS_TOO_LARGE || code == MYPASS_CANCELED || code == MYPASS_STALE_ITEM ||
          ((op==MYPASS_TRASH_BATCH||op==MYPASS_ATTACH||op==MYPASS_ARCHIVE||op==MYPASS_PORTABLE_EDIT_BATCH || op==MYPASS_PORTABLE_EDIT_COMMIT||op==MYPASS_PORTABLE_UNDO)&&
           (code==MYPASS_INVALID||code==MYPASS_AUTHENTICATION||code==MYPASS_UNAVAILABLE||code==MYPASS_MISSING||code==MYPASS_CLOCK));
      return a;
    }
    if (op == MYPASS_EXCHANGE && l.length != 36) return a;
    // Cleanup uses a core-owned revision token and returns four u32 counts.
    if (op == MYPASS_CLEAN_DUPLICATES && l.length != 36 + 16) return a;
    if (op==MYPASS_EXCHANGE_PORTABLE && (l.length!=37 || quint8(b[36])>1)) return a;
    const bool portableMutation=op==MYPASS_PORTABLE_EDIT_BATCH || op==MYPASS_PORTABLE_EDIT_COMMIT||op==MYPASS_PORTABLE_UNDO;
    const bool noChange=portableMutation&&code==MYPASS_OK&&l.length==36;
    if (!noChange&&!((op == MYPASS_EXCHANGE || op==MYPASS_EXCHANGE_PORTABLE || op==MYPASS_CLEAN_DUPLICATES) && code == MYPASS_COMMITTED) &&
        code != (p.durable == Id{} && op != MYPASS_DESKTOP_PASSKEY_CREATE ? MYPASS_OK : MYPASS_COMMITTED))
      return a;
    const bool promote = op == MYPASS_CREATE || op == MYPASS_UNLOCK || op == MYPASS_UNLOCK_LINKED || op == MYPASS_UNLOCK_BOOT;
    const bool disclosure = op==MYPASS_BROWSER_LIST || op==MYPASS_DUPLICATES || op==MYPASS_ATTACHMENTS || op==MYPASS_READ_ATTACHMENT || op == MYPASS_LIVE || op == MYPASS_TRASH ||
                            op == MYPASS_PREVIEW_LIVE || op == MYPASS_PREVIEW_TRASH ||
                            op == MYPASS_PREVIEW_TOTP_LIVE || op == MYPASS_PREVIEW_TOTP_TRASH ||
                            op == MYPASS_TOTP_CODE || op == MYPASS_TOTP_OPTIONS || op == MYPASS_LOGIN_NOTES || op == MYPASS_READ_LOCAL || op == MYPASS_RECONCILE ||
                            op == MYPASS_SUPPLEMENTAL_FIELD || op == MYPASS_SUPPLEMENTAL_EDIT_PREVIEW ||
                            op==MYPASS_PORTABLE_PREVIEW||op==MYPASS_PORTABLE_EDIT_FORM||op==MYPASS_PORTABLE_EDIT_PREPARE||op==MYPASS_PORTABLE_FIELD||op==MYPASS_PORTABLE_TOTP||
                            op==MYPASS_PREVIEW_PORTABLE_LIVE||op==MYPASS_PREVIEW_PORTABLE_TRASH||
                            op==MYPASS_DESKTOP_PASSKEY_DISCOVER||op==MYPASS_DESKTOP_PASSKEY_ASSERT||op==MYPASS_DESKTOP_PASSKEY_CREATE||op==MYPASS_DESKTOP_FILL_DISCOVER||op==MYPASS_DESKTOP_FILL_SELECTED||op==MYPASS_SSH_IDENTITIES||op==MYPASS_SSH_SIGN;
    // Rust Reply.deadline is nonzero only for promotion or successful
    // disclosure. Keep exact nonpromotion COMMITTED receipts after a clock
    // boundary; do not use a late promotion or display a late disclosure.
    if (promote != (next != Id{}))
      return a;
    if (promote || disclosure) {
      bool late = mypass_local_v2_now_ms() >= p.deadline;
#ifdef MYPASS_TEST_HARNESS
      if (op==MYPASS_TOTP_CODE && fixtureLateCompletedTotp) {
        fixtureLateCompletedTotp=false;
        late=true;
      }
#endif
      if (late) {
        // Only an exact completed, copied and released code reply is known
        // not to have a pending native lease or storage/owner error. Its
        // expiration is recoverable without locking the authenticated vault.
        if ((op==MYPASS_TOTP_CODE||op==MYPASS_PORTABLE_TOTP) && validTotpPayload(QByteArrayView(b+36,qsizetype(l.length-36))))
          a.status=MYPASS_TOO_LATE;
        return a;
      }
    }
    if (promote) {
      if (l.length != 36 || next == session)
        return a;
      session = next;
    }
    if (op == MYPASS_ARCHIVE || op == MYPASS_ATTACH || op == MYPASS_INSERT || op == MYPASS_REPLACE || op == MYPASS_INSERT_TOTP ||
        op == MYPASS_INSERT_SUPPLEMENTAL || op == MYPASS_REPLACE_SUPPLEMENTAL ||
        op == MYPASS_REPLACE_TOTP || op == MYPASS_EDIT_TOTP_METADATA || op == MYPASS_TRASH_BATCH || op == MYPASS_DELETE ||
        op == MYPASS_RESTORE || portableMutation) {
      if (!noChange&&(l.length != 85 || readId(b + 36) != p.durable ||
          readId(b + 52) == Id{} || readId(b + 68) == Id{} ||
          quint8(b[84]) > 1 || (a.target != Id{} && readId(b + 52) != a.target)))
        return a;
    }
    a.status = code;
    if (l.length > 36)
      a.payload.bytes = QByteArray(b + 36, qsizetype(l.length - 36));
    return a;
  }
};
} // namespace mp
