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
#include <functional>
#include <limits>
#include <mypass_local_v2.h>
#include <utility>
#include <time.h>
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
inline bool itemTargetOperation(int op) {
  return op == MYPASS_READ_LOCAL || op == MYPASS_TOTP_CODE ||
         op == MYPASS_REPLACE || op == MYPASS_DELETE ||
         op == MYPASS_RESTORE || op == MYPASS_REPLACE_TOTP ||
         op == MYPASS_SUPPLEMENTAL_FIELD || op == MYPASS_SUPPLEMENTAL_EDIT_PREVIEW ||
         op == MYPASS_REPLACE_SUPPLEMENTAL;
}
struct Answer {
  int status = MYPASS_INVALID;
  // Only an unadmitted request or an exact completed prepublication denial.
  bool definitelyNotCommitted = false;
  Id durable{}, target{}, queried{}, readItem{}, readRevision{}, verifiedOrigin{};
  quint64 deadline = 0;
  quint8 supplementalKind=0, supplementalField=0;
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
                         quint32 &total, QList<Row> &rows, bool totp=false) {
  if (b.size() < 8 || b.size() > MYPASS_LOCAL_MAX_REQUEST) return false;
  const auto n = qFromLittleEndian<quint32>(b.constData());
  if (n > 12288 || offset > n || qFromLittleEndian<quint32>(b.constData()+4) != offset ||
      rows.size() != offset || (offset && n != total)) return false;
  qsizetype pos = 8;
  QList<Row> next;
  for (quint32 i = offset; i < n && i - offset < 128; ++i) {
    if (b.size() - pos < 42) return false;
    QList<Row> one;
    if (!parseList(b.mid(pos, 41), trash, one) || one.size() != 1) return false;
    auto row = one.takeFirst();
    row.kind = quint8(b[pos+41]); pos += 42;
    const Row *previous = !next.isEmpty() ? &next.last() :
                          !rows.isEmpty() ? &rows.last() : nullptr;
    if (row.kind > (totp ? 5 : 4) || (previous &&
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
        (row.kind != 1 && row.kind != 5 && (!row.username.isEmpty() || !row.origin.isEmpty())) ||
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
  Lease() = default;
  Lease(const Lease &) = delete;
  Lease &operator=(const Lease &) = delete;
  int release() {
    if (!owned)
      return MYPASS_INVALID;
    owned = false;
    return mypass_local_v2_reply_free(id.data());
  }
  ~Lease() {
    if (owned)
      release();
  }
};
// One controller thread owns this object. The only actor is the Rust core.
class Session {
  Id client{}, session{};
  bool opened = false, poisoned = false;
#ifdef MYPASS_TEST_HARNESS
  bool fixtureLateCompletedTotp = false;
#endif

public:
#ifdef MYPASS_TEST_HARNESS
  // Simulate an admission deadline crossing only after a real successful
  // native response is copied and released, never alter native clocks.
  void fixtureExpireNextCompletedTotp() { fixtureLateCompletedTotp=true; }
  bool fixtureLateTotpPending() const { return fixtureLateCompletedTotp; }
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
  int open(const QByteArray &path) {
    if (opened || poisoned || path.isEmpty())
      return MYPASS_INVALID;
    Id c{}, s{};
    auto rc = mypass_local_v2_open(
        reinterpret_cast<const uint8_t *>(path.constData()),
        size_t(path.size()), c.data(), s.data());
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
    int rc =
        mypass_local_v2_lock_exact(client.data(), session.data(), next.data());
    if (rc == MYPASS_OK)
      session = next;
    else
      poisoned = true;
    return rc;
  }
  int close() {
    if (!opened)
      return MYPASS_CLOSED;
    auto rc = mypass_local_v2_close_join(client.data());
    opened = false;
    client = {};
    session = {};
    // A confirmed close retires even a server-revoked generation.
    poisoned = rc != MYPASS_OK;
    return rc;
  }
  int begin(int op, const QByteArray &payload, Pending &p) {
    if (!opened || poisoned)
      return MYPASS_CLOSED;
    if (payload.size() > MYPASS_LOCAL_MAX_REQUEST - 59)
      return MYPASS_TOO_LARGE;
    bool persistent = false;
    switch (op) {
    case MYPASS_CREATE:
    case MYPASS_INSERT:
    case MYPASS_REPLACE:
    case MYPASS_INSERT_TOTP:
    case MYPASS_REPLACE_TOTP:
    case MYPASS_INSERT_SUPPLEMENTAL:
    case MYPASS_REPLACE_SUPPLEMENTAL:
    case MYPASS_DELETE:
    case MYPASS_RESTORE:
      persistent = true;
      break;
    case MYPASS_UNLOCK_LINKED:
    case MYPASS_EXCHANGE:
    case MYPASS_UNLOCK:
    case MYPASS_LIVE:
    case MYPASS_TRASH:
    case MYPASS_PREVIEW_LIVE:
    case MYPASS_PREVIEW_TRASH:
    case MYPASS_PREVIEW_TOTP_LIVE:
    case MYPASS_PREVIEW_TOTP_TRASH:
    case MYPASS_TOTP_CODE:
    case MYPASS_READ_LOCAL:
    case MYPASS_SUPPLEMENTAL_FIELD:
    case MYPASS_SUPPLEMENTAL_EDIT_PREVIEW:
    case MYPASS_RECONCILE:
      break;
    default:
      return MYPASS_UNAVAILABLE;
    }
    p = {session, token(), persistent ? token() : Id{},
         mypass_local_v2_now_ms() + 60000, op};
    if (p.admission == Id{} ||
        (persistent && (p.durable == Id{} || p.admission == p.durable)))
      return MYPASS_RANDOM;
    Buffer packet;
    packet.bytes.resize(59 + payload.size());
    auto *b = reinterpret_cast<uint8_t *>(packet.bytes.data());
    qToLittleEndian<quint16>(2, b);
    std::memcpy(b + 2, p.admission.data(), 16);
    std::memcpy(b + 18, p.expected.data(), 16);
    qToLittleEndian<quint64>(p.deadline, b + 34);
    b[42] = uint8_t(op);
    std::memcpy(b + 43, p.durable.data(), 16);
    if (!payload.isEmpty())
      std::memcpy(b + 59, payload.constData(), size_t(payload.size()));
    if (persistent && beforeWrite) {
      const auto target = (op == MYPASS_REPLACE || op == MYPASS_REPLACE_TOTP || op == MYPASS_REPLACE_SUPPLEMENTAL || op == MYPASS_DELETE ||
                           op == MYPASS_RESTORE) &&
                                  payload.size() >= 32
                              ? readId(payload.constData())
                              : Id{};
      if (!beforeWrite(op, p.durable, target))
        return MYPASS_IO;
    }
    return mypass_local_v2_submit(client.data(), b,
                                  size_t(packet.bytes.size()));
  }
  int cancel(const Pending &p) {
    return mypass_local_v2_cancel(client.data(), p.expected.data(),
                                  p.admission.data());
  }
  int poll(const Pending &p, Lease &l) {
    if (l.owned)
      return MYPASS_BUSY;
    const int rc =
        mypass_local_v2_poll(client.data(), p.expected.data(),
                             p.admission.data(), l.id.data(), &l.length);
    l.owned = rc == MYPASS_OK;
    return rc;
  }
  int wait(const Pending &p, Lease &l, const std::atomic_bool *stop = nullptr) {
    unsigned pause = 1;
    for (;;) {
      if (stop && stop->load()) {
        cancel(p);
        return MYPASS_CANCELED;
      }
      // A ready terminal receipt can remain valid after the admission deadline.
      // Poll once before deciding to cancel a still-pending request. Do not
      // extend its wait or retry/publish anything after the deadline.
      const auto rc = poll(p, l);
      if (rc != MYPASS_PENDING)
        return rc;
      if (mypass_local_v2_now_ms() >= p.deadline) {
        cancel(p);
        return MYPASS_CANCELED;
      }
      QThread::msleep(pause);
      pause = qMin(16u, pause * 2);
    }
  }
  Answer call(int op, const QByteArray &payload = {},
              const std::atomic_bool *stop = nullptr) {
    Answer a;
    Pending p;
    if (stop && stop->load()) {
      a.status = MYPASS_CANCELED;
      return a;
    }
    a.status = begin(op, payload, p);
    if (a.status != MYPASS_OK) {
      // ABI: rejected submit is not an operation reply and changes no state.
      a.definitelyNotCommitted = true;
      a.durable = p.durable;
      return a;
    }
    a.durable = p.durable;
    if (op == MYPASS_RECONCILE && payload.size() == 16)
      a.queried = readId(payload.constData());
    if ((op == MYPASS_READ_LOCAL || op == MYPASS_TOTP_CODE) && payload.size() == 32) {
      a.readItem = readId(payload.constData());
      a.readRevision = readId(payload.constData() + 16);
    }
    if ((op == MYPASS_SUPPLEMENTAL_FIELD && payload.size()==34) ||
        (op == MYPASS_SUPPLEMENTAL_EDIT_PREVIEW && payload.size()==33)) {
      a.readItem = readId(payload.constData());
      a.readRevision = readId(payload.constData()+16);
      a.supplementalKind=quint8(payload[32]);
      if(op==MYPASS_SUPPLEMENTAL_FIELD) a.supplementalField=quint8(payload[33]);
    }
    if ((op == MYPASS_DELETE || op == MYPASS_RESTORE || op == MYPASS_REPLACE || op == MYPASS_REPLACE_TOTP || op==MYPASS_REPLACE_SUPPLEMENTAL) &&
        payload.size() >= 32)
      a.target = readId(payload.constData());
    a.deadline = p.deadline;
    // No automatic retries. Retain the operation ID for uncertain writes.
    a.status = p.durable == Id{} ? MYPASS_UNAVAILABLE : MYPASS_UNCERTAIN;
    Lease l;
    const int polled = wait(p, l, stop);
    if (polled != MYPASS_OK) {
      if (p.durable == Id{})
        a.status = polled;
      return a;
    }
    auto stale = [&] {
      return p.expected != session || (stop && stop->load());
    };
    if (stale() || l.length < 36 || l.length > MYPASS_LOCAL_MAX_REQUEST + 64)
      return a;
    Buffer reply;
    reply.bytes.resize(qsizetype(l.length));
    const int copied = mypass_local_v2_reply_copy(
        l.id.data(), reinterpret_cast<uint8_t *>(reply.bytes.data()), l.length);
    if (op == MYPASS_TOTP_CODE && copied == MYPASS_OK) {
      a.totpBootAtCopy = bootMs();
      a.totpWallAtCopy = QDateTime::currentMSecsSinceEpoch();
    }
    const int freed = l.release();
    if (freed != MYPASS_OK) {
      poisoned = true;
      return a;
    }
    if (copied != MYPASS_OK || stale()) {
      if (op == MYPASS_TOTP_CODE && copied == MYPASS_TOO_LATE && !stale())
        a.status = MYPASS_TOO_LATE;
      return a;
    }
    const char *b = reply.bytes.constData();
    if (readId(b) != p.admission)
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
          code == MYPASS_TOO_LARGE || code == MYPASS_CANCELED || code == MYPASS_STALE_ITEM;
      return a;
    }
    if (op == MYPASS_EXCHANGE && l.length != 36) return a;
    if (!(op == MYPASS_EXCHANGE && code == MYPASS_COMMITTED) &&
        code != (p.durable == Id{} ? MYPASS_OK : MYPASS_COMMITTED))
      return a;
    const bool promote = op == MYPASS_CREATE || op == MYPASS_UNLOCK || op == MYPASS_UNLOCK_LINKED;
    const bool disclosure = op == MYPASS_LIVE || op == MYPASS_TRASH ||
                            op == MYPASS_PREVIEW_LIVE || op == MYPASS_PREVIEW_TRASH ||
                            op == MYPASS_PREVIEW_TOTP_LIVE || op == MYPASS_PREVIEW_TOTP_TRASH ||
                            op == MYPASS_TOTP_CODE || op == MYPASS_READ_LOCAL || op == MYPASS_RECONCILE ||
                            op == MYPASS_SUPPLEMENTAL_FIELD || op == MYPASS_SUPPLEMENTAL_EDIT_PREVIEW;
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
        if (op==MYPASS_TOTP_CODE && validTotpPayload(QByteArrayView(b+36,qsizetype(l.length-36))))
          a.status=MYPASS_TOO_LATE;
        return a;
      }
    }
    if (promote) {
      if (l.length != 36 || next == session)
        return a;
      session = next;
    }
    if (op == MYPASS_INSERT || op == MYPASS_REPLACE || op == MYPASS_INSERT_TOTP ||
        op == MYPASS_INSERT_SUPPLEMENTAL || op == MYPASS_REPLACE_SUPPLEMENTAL ||
        op == MYPASS_REPLACE_TOTP || op == MYPASS_DELETE ||
        op == MYPASS_RESTORE) {
      if (l.length != 85 || readId(b + 36) != p.durable ||
          readId(b + 52) == Id{} || readId(b + 68) == Id{} ||
          quint8(b[84]) > 1 || (a.target != Id{} && readId(b + 52) != a.target))
        return a;
    }
    a.status = code;
    if (l.length > 36)
      a.payload.bytes = QByteArray(b + 36, qsizetype(l.length - 36));
    return a;
  }
};
} // namespace mp
