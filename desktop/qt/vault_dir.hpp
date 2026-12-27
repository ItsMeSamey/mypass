#pragma once
#include "session.hpp"
#include <cerrno>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

namespace mp {
enum class Presence { Absent, Existing, Unsafe };
struct PendingWrite {
  int op = 0;
  Id id{}, target{};
};
namespace local {
class Fd {
  int n;

public:
  explicit Fd(int fd = -1) : n(fd) {}
  Fd(const Fd &) = delete;
  Fd &operator=(const Fd &) = delete;
  Fd(Fd &&other) noexcept : n(std::exchange(other.n, -1)) {}
  Fd &operator=(Fd &&other) noexcept {
    std::swap(n, other.n);
    return *this;
  }
  ~Fd() {
    if (n >= 0)
      ::close(n);
  }
  int get() const { return n; }
};
inline bool trusted(const struct stat &s, bool strict) {
  if (!S_ISDIR(s.st_mode))
    return false;
  if (strict)
    return s.st_uid == geteuid() && (s.st_mode & 07777) == 0700;
  return (s.st_uid == geteuid() || s.st_uid == 0) && !(s.st_mode & 0022);
}
inline bool regular(const struct stat &s) {
  return S_ISREG(s.st_mode) && s.st_uid == geteuid() && s.st_nlink == 1 &&
         (s.st_mode & 07777) == 0600;
}
inline Presence checkFile(int fd, const char *name) {
  struct stat s{};
  if (fstatat(fd, name, &s, AT_SYMLINK_NOFOLLOW) < 0)
    return errno == ENOENT ? Presence::Absent : Presence::Unsafe;
  return regular(s) ? Presence::Existing : Presence::Unsafe;
}
inline Presence descend(Fd &fd, const QByteArray &name, bool create,
                        bool strict) {
  if (name.isEmpty() || name == "." || name == ".." || name.contains('/') ||
      name.contains('\0'))
    return Presence::Unsafe;
  const int flags = O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC | O_RDONLY;
  int next = openat(fd.get(), name.constData(), flags);
  if (next < 0 && errno == ENOENT) {
    if (!create)
      return Presence::Absent;
    if (mkdirat(fd.get(), name.constData(), 0700) != 0)
      return Presence::Unsafe;
    if (fsync(fd.get()) != 0)
      return Presence::Unsafe;
    next = openat(fd.get(), name.constData(), flags);
  }
  if (next < 0)
    return Presence::Unsafe;
  Fd child(next);
  struct stat s{};
  if (fstat(next, &s) != 0 || !trusted(s, strict))
    return Presence::Unsafe;
  fd = std::move(child);
  return Presence::Existing;
}
} // namespace local
// One fixed slot per controller. Only the core creates or modifies the vault.
// A companion creation operation ID is a lookup key, never proof by itself.
inline bool validSlot(const QByteArray &slot) {
  if (slot == "personal" || slot == "work") return true;
  if (!slot.startsWith("vault-") || slot.size() != 38) return false;
  if (slot.mid(6) == QByteArray(32, '0')) return false;
  for (char c : slot.mid(6))
    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
  return true;
}
class VaultDir {
  QByteArray base, slot;
  local::Fd pinned, coordinator;
  static constexpr auto guardName = "desktop-owner.lock";
  static constexpr auto file = "vault.mypass";
  Presence walk(local::Fd &fd, bool create) const {
    if (base.isEmpty() || !base.startsWith('/') || base.contains('\0') ||
        base.size() > 4000 || !base.isValidUtf8() ||
        !validSlot(slot) || getuid() != geteuid() ||
        geteuid() == 0)
      return Presence::Unsafe;
    const auto parts = base.mid(1).split('/');
    for (const auto &part : parts)
      if (part.isEmpty() || part == "." || part == "..")
        return Presence::Unsafe;
    fd = local::Fd(::open("/", O_DIRECTORY | O_RDONLY | O_CLOEXEC));
    if (fd.get() < 0)
      return Presence::Unsafe;
    for (const auto &part : parts) {
      auto state = local::descend(fd, part, create, false);
      if (state != Presence::Existing)
        return state;
    }
    struct stat root{};
    if (fstat(fd.get(), &root) != 0 || root.st_uid != geteuid())
      return Presence::Unsafe;
    auto state = local::descend(fd, "mypass", create, true);
    if (state != Presence::Existing)
      return state;
    return local::descend(fd, slot, create, true);
  }
  bool same(int fd) const {
    struct stat a{}, b{};
    return fstat(fd, &a) == 0 && fstat(pinned.get(), &b) == 0 &&
           a.st_dev == b.st_dev && a.st_ino == b.st_ino;
  }
  bool guardMatches() const {
    struct stat opened{}, named{};
    return coordinator.get() >= 0 &&
           fstat(coordinator.get(), &opened) == 0 && local::regular(opened) &&
           opened.st_size == 0 &&
           fstatat(pinned.get(), guardName, &named, AT_SYMLINK_NOFOLLOW) == 0 &&
           local::regular(named) && named.st_size == 0 &&
           opened.st_dev == named.st_dev && opened.st_ino == named.st_ino;
  }
  bool readRecord(const char *name, PendingWrite &out) const {
    local::Fd fd(openat(pinned.get(), name,
                        O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK));
    struct stat st{};
    if (fd.get() < 0 || fstat(fd.get(), &st) || !local::regular(st) ||
        st.st_size != 33)
      return false;
    char bytes[33];
    if (::read(fd.get(), bytes, sizeof bytes) != sizeof bytes)
      return false;
    out = {int(bytes[0]), readId(bytes + 1), readId(bytes + 17)};
    if (out.id == Id{})
      return false;
    if (out.op == MYPASS_CREATE || out.op == MYPASS_INSERT || out.op == MYPASS_INSERT_TOTP)
      return out.target == Id{};
    return (out.op == MYPASS_DELETE || out.op == MYPASS_RESTORE ||
            out.op == MYPASS_REPLACE || out.op == MYPASS_REPLACE_TOTP) &&
           out.target != Id{};
  }

public:
  explicit VaultDir(QByteArray name)
      : base(qgetenv("XDG_DATA_HOME")), slot(std::move(name)) {
    if (base.isEmpty()) {
      base = qgetenv("HOME");
      if (!base.isEmpty())
        base += "/.local/share";
    }
    while (base.size() > 1 && base.endsWith('/'))
      base.chop(1);
  }
  QByteArray path() const { return base + "/mypass/" + slot + "/" + file; }
  Presence inspect() const {
    local::Fd fd;
    auto state = walk(fd, false);
    if (state != Presence::Existing)
      return state;
    auto vault = local::checkFile(fd.get(), file),
         origin = local::checkFile(fd.get(), "origin");
    if (vault != origin ||
        local::checkFile(fd.get(), "pending") == Presence::Unsafe)
      return Presence::Unsafe;
    if (vault == Presence::Absent &&
        local::checkFile(fd.get(), "pending") != Presence::Absent)
      return Presence::Unsafe;
    return vault;
  }
  bool check(bool creating) const {
    local::Fd fd;
    return walk(fd, false) == Presence::Existing && same(fd.get()) &&
           guardMatches() && local::checkFile(fd.get(), file) ==
               (creating ? Presence::Absent : Presence::Existing);
  }
  bool prepare(bool creating, Id &origin, PendingWrite &pending) {
    local::Fd fd;
    if (walk(fd, creating) != Presence::Existing)
      return false;
    if (pinned.get() < 0) {
      // Core owns the slot-directory flock for its storage transactions.
      // UI sidecars need their own inode, never a competing directory lock.
      local::Fd lock(openat(fd.get(), guardName,
                           O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW |
                               O_NONBLOCK,
                           0600));
      struct stat opened{}, named{};
      if (lock.get() < 0 || fstat(lock.get(), &opened) != 0 ||
          !local::regular(opened) || opened.st_size != 0 ||
          flock(lock.get(), LOCK_EX | LOCK_NB) != 0 ||
          fstatat(fd.get(), guardName, &named, AT_SYMLINK_NOFOLLOW) != 0 ||
          !local::regular(named) || named.st_size != 0 ||
          opened.st_dev != named.st_dev || opened.st_ino != named.st_ino ||
          fsync(fd.get()) != 0)
        return false;
      pinned = std::move(fd);
      coordinator = std::move(lock);
    } else if (!same(fd.get()))
      return false;
    if (!check(creating))
      return false;
    const auto state = local::checkFile(pinned.get(), "pending");
    if (creating)
      return state == Presence::Absent &&
             local::checkFile(pinned.get(), "origin") == Presence::Absent;
    PendingWrite first;
    if (!readRecord("origin", first) || first.op != MYPASS_CREATE)
      return false;
    origin = first.id;
    pending = {};
    if (state == Presence::Absent)
      return true;
    return state == Presence::Existing && readRecord("pending", pending) &&
           pending.op != MYPASS_CREATE;
  }
  // Only a public account ID, bound to this vault's creation receipt.
  QByteArray linkedAccount(Id origin) const {
    local::Fd parent;
    if (origin == Id{} || walk(parent, false) != Presence::Existing) return {};
    local::Fd fd(openat(parent.get(), "centeral", O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK));
    struct stat st{};
    char data[80];
    if (fd.get() < 0 || fstat(fd.get(), &st) || !local::regular(st) ||
        st.st_size != sizeof data || ::read(fd.get(), data, sizeof data) != sizeof data ||
        readId(data) != origin) return {};
    QByteArray account(data+16, 64);
    return QByteArray::fromHex(account).toHex() == account ? account : QByteArray{};
  }
  bool setAccount(Id origin, const QByteArray &account) {
    Id actual{};
    PendingWrite pending;
    if (!prepare(false, actual, pending) || actual != origin || pending.id != Id{}) return false;
    if (account.isEmpty())
      return !linkedAccount(origin).isEmpty() && !unlinkat(pinned.get(),"centeral",0) &&
             !fsync(pinned.get());
    if (account.size() != 64 || QByteArray::fromHex(account).toHex() != account) return false;
    local::Fd fd(openat(pinned.get(), "centeral", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600));
    if (fd.get() < 0) return false;
    QByteArray data(reinterpret_cast<const char *>(origin.data()),16);
    data.append(account);
    if (::write(fd.get(), data.constData(), data.size()) == data.size() &&
        !fsync(fd.get()) && !fsync(pinned.get()) && linkedAccount(origin) == account) return true;
    unlinkat(pinned.get(),"centeral",0);
    return false;
  }
  bool reserve(const PendingWrite &w) {
    const bool creating = w.op == MYPASS_CREATE;
    if (!check(creating) || w.id == Id{})
      return false;
    const char *name = creating ? "origin" : "pending";
    local::Fd fd(openat(pinned.get(), name,
                        O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
                        0600));
    if (fd.get() < 0)
      return false;
    char data[33];
    data[0] = char(w.op);
    std::memcpy(data + 1, w.id.data(), 16);
    std::memcpy(data + 17, w.target.data(), 16);
    struct stat st{};
    return !fstat(fd.get(), &st) && local::regular(st) &&
           ::write(fd.get(), data, sizeof data) == sizeof data &&
           fsync(fd.get()) == 0 && fsync(pinned.get()) == 0 && check(creating);
  }
  bool clearRecord(const PendingWrite &w, bool creating) {
    const char *name = creating ? "origin" : "pending";
    PendingWrite current;
    if (!check(creating) || !readRecord(name, current) ||
        current.id != w.id || current.op != w.op || current.target != w.target)
      return false;
    // This deletes only an exact UI operation sidecar, never a vault/history.
    return unlinkat(pinned.get(), name, 0) == 0 &&
           fsync(pinned.get()) == 0 && check(creating);
  }
  bool confirmed(const PendingWrite &w) {
    return w.op != MYPASS_CREATE && clearRecord(w, false);
  }
  bool rejected(const PendingWrite &w, const Answer &a) {
    // A negative exact admission/completion is not a missing durable receipt.
    // CREATE removes its origin only when the vault is still physically absent.
    return a.status < 0 && a.definitelyNotCommitted && a.durable == w.id &&
           clearRecord(w, w.op == MYPASS_CREATE);
  }
};
} // namespace mp
