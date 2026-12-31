#pragma once
#include "session.hpp"
#include <cerrno>
#include <dirent.h>
#include <memory>
#include <functional>
#include <optional>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <linux/fs.h>
#include <unistd.h>

namespace mp {
enum class Presence { Absent, Existing, Unsafe };
// This is local marker/ownership evidence only; never proof of a Central
// account, provider grant, device roster or network authorization.
enum class LinkState { Unlinked, Linked, Ambiguous, Unsafe, Unavailable };
enum class LinkMutation { Applied, Duplicate, Unsafe, Unavailable, Uncertain, Canceled };
struct LinkObservation {
  LinkState state = LinkState::Unsafe; QByteArray account;
  dev_t device{}; ino_t inode{}; // exact local marker identity, never an authority token
};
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
  Presence walkRoot(local::Fd &fd, bool create) const {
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
    return local::descend(fd, "mypass", create, true);
  }
  Presence walk(local::Fd &fd, bool create) const {
    const auto state=walkRoot(fd,create);
    if (state != Presence::Existing) return state;
    return local::descend(fd,slot,create,true);
  }
  static bool sameFd(int a,int b) {
    struct stat x{},y{};
    return fstat(a,&x)==0 && fstat(b,&y)==0 && x.st_dev==y.st_dev && x.st_ino==y.st_ino;
  }
  bool currentRoot(const local::Fd &root) const {
    local::Fd current;
    return walkRoot(current,false)==Presence::Existing && sameFd(root.get(),current.get());
  }
  static local::Fd slotAt(const local::Fd &root,const QByteArray &name) {
    local::Fd fd(openat(root.get(),name.constData(),O_DIRECTORY|O_RDONLY|O_CLOEXEC|O_NOFOLLOW));
    struct stat st{};
    if (fd.get()<0 || fstat(fd.get(),&st) || !local::trusted(st,true)) return local::Fd();
    return fd;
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
  static bool readRecordAt(int parent,const char *name, PendingWrite &out) {
    local::Fd fd(openat(parent, name,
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
    if (out.op == MYPASS_CREATE || out.op == MYPASS_ARCHIVE || out.op == MYPASS_ATTACH || out.op == MYPASS_INSERT || out.op == MYPASS_INSERT_TOTP || out.op == MYPASS_INSERT_SUPPLEMENTAL)
      return out.target == Id{};
    return (out.op == MYPASS_TRASH_BATCH || out.op == MYPASS_DELETE || out.op == MYPASS_RESTORE ||
            out.op == MYPASS_REPLACE || out.op == MYPASS_REPLACE_TOTP || out.op == MYPASS_EDIT_TOTP_METADATA || out.op == MYPASS_REPLACE_SUPPLEMENTAL || out.op==MYPASS_PORTABLE_EDIT_BATCH || out.op==MYPASS_PORTABLE_EDIT_COMMIT || out.op==MYPASS_PORTABLE_UNDO) &&
           out.target != Id{};
  }

  bool readRecord(const char *name,PendingWrite &out) const { return readRecordAt(pinned.get(),name,out); }
  static LinkObservation markerAt(int parent,Id expected = {}) {
    struct stat named{},opened{};
    if (fstatat(parent,"centeral",&named,AT_SYMLINK_NOFOLLOW)<0)
      return {errno==ENOENT ? LinkState::Unlinked : LinkState::Unsafe,{}};
    if (!local::regular(named) || named.st_size!=80) return {LinkState::Unsafe,{}};
    local::Fd fd(openat(parent,"centeral",O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK));
    char data[80];
    if (fd.get()<0 || fstat(fd.get(),&opened) || !local::regular(opened) || opened.st_size!=sizeof data ||
        opened.st_dev!=named.st_dev || opened.st_ino!=named.st_ino ||
        ::read(fd.get(),data,sizeof data)!=sizeof data) return {LinkState::Unsafe,{}};
    PendingWrite origin{};
    if (!readRecordAt(parent,"origin",origin) || origin.op!=MYPASS_CREATE || origin.id!=readId(data) ||
        (expected!=Id{} && expected!=origin.id) || local::checkFile(parent,"vault.mypass")!=Presence::Existing)
      return {LinkState::Unsafe,{}};
    QByteArray account(data+16,64);
    struct stat after{},stillNamed{};
    if (QByteArray::fromHex(account).toHex()!=account || fstat(fd.get(),&after) ||
        fstatat(parent,"centeral",&stillNamed,AT_SYMLINK_NOFOLLOW) ||
        !local::regular(after) || !local::regular(stillNamed) || after.st_size!=sizeof data ||
        after.st_dev!=opened.st_dev || after.st_ino!=opened.st_ino ||
        stillNamed.st_dev!=opened.st_dev || stillNamed.st_ino!=opened.st_ino ||
        after.st_mtim.tv_sec!=opened.st_mtim.tv_sec || after.st_mtim.tv_nsec!=opened.st_mtim.tv_nsec ||
        after.st_ctim.tv_sec!=opened.st_ctim.tv_sec || after.st_ctim.tv_nsec!=opened.st_ctim.tv_nsec)
      return {LinkState::Unsafe,{}};
    return {LinkState::Linked,account,opened.st_dev,opened.st_ino};
  }
  static bool sameMarker(int parent,const char *name,const LinkObservation &marker) {
    struct stat st{};
    return fstatat(parent,name,&st,AT_SYMLINK_NOFOLLOW)==0 && local::regular(st) &&
        st.st_dev==marker.device && st.st_ino==marker.inode;
  }
  // No named file other than this exact newly staged inode can be cleaned.
  static bool cleanupCandidate(int parent,const char *name,const struct stat &own) {
    struct stat named{};
    return fstatat(parent,name,&named,AT_SYMLINK_NOFOLLOW)==0 && local::regular(named) &&
        named.st_dev==own.st_dev && named.st_ino==own.st_ino && unlinkat(parent,name,0)==0 && fsync(parent)==0;
  }
  // Caller holds a short shared/exclusive flock on the trusted root. The
  // existing registry uses this same root lock, and never acquires a slot
  // coordinator while holding it. Enumerate bounded exact slot metadata;
  // do not read the encrypted vault or infer a missing marker on error.
  LinkState compareAccount(const local::Fd &root,const QByteArray &account) const {
    const int fd=openat(root.get(),".",O_DIRECTORY|O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    if (fd<0) return LinkState::Unsafe;
    DIR *raw=fdopendir(fd);
    if (!raw) { ::close(fd); return LinkState::Unsafe; }
    struct DirectoryCloser { void operator()(DIR *value) const noexcept { closedir(value); } };
    std::unique_ptr<DIR,DirectoryCloser> dir(raw);
    size_t entries=0;
    bool duplicate=false;
    for (;;) {
      errno=0;
      const auto *entry=readdir(dir.get());
      if (!entry) return errno ? LinkState::Unsafe : (duplicate ? LinkState::Ambiguous : LinkState::Linked);
      if (++entries>512) return LinkState::Unsafe;
      const QByteArray name(entry->d_name);
      if (name==slot || !validSlot(name)) continue;
      const auto other=slotAt(root,name);
      if (other.get()<0) return LinkState::Unsafe;
      const auto marker=markerAt(other.get());
      if (marker.state==LinkState::Unsafe) return LinkState::Unsafe;
      if (marker.state==LinkState::Linked && marker.account==account) duplicate=true;
    }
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
        (local::checkFile(fd.get(), "pending") != Presence::Absent ||
         local::checkFile(fd.get(), "centeral") != Presence::Absent))
      return Presence::Unsafe;
    return vault;
  }
  bool hasDepositKey() const {
    local::Fd fd;
    return walk(fd, false) == Presence::Existing &&
           local::checkFile(fd.get(), file) == Presence::Existing &&
           local::checkFile(fd.get(), "origin") == Presence::Existing &&
           local::checkFile(fd.get(), "pending") == Presence::Absent &&
           local::checkFile(fd.get(), "vault.mypass.deposit-key") == Presence::Existing;
  }
  bool check(bool creating) const {
    local::Fd fd;
    return walk(fd, false) == Presence::Existing && same(fd.get()) &&
           guardMatches() && local::checkFile(fd.get(), file) ==
               (creating ? Presence::Absent : Presence::Existing) &&
           (!creating || local::checkFile(fd.get(), "centeral") == Presence::Absent);
  }
  bool prepare(bool creating, Id &origin, PendingWrite &pending) {
    local::Fd fd;
    if (walk(fd, creating) != Presence::Existing)
      return false;
    // A prior local sync marker is recovery evidence even if its vault and
    // origin are missing. Never open/read/remove it or create an empty vault
    // at this slot; fail before creating a coordinator or origin sidecar.
    if (creating && local::checkFile(fd.get(), "centeral") != Presence::Absent)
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
  // Non-mutating typed local state. New UI integration must distinguish
  // configured but blocked/unsafe from truly unlinked; no auto-disconnect.
  LinkObservation observeLink(Id origin) const {
    if (origin==Id{}) return {LinkState::Unsafe,{}};
    local::Fd root;
    if (walkRoot(root,false)!=Presence::Existing) return {LinkState::Unsafe,{}};
    if (flock(root.get(),LOCK_SH|LOCK_NB)!=0) {
      // A trusted exact own marker may be shown as configured while the
      // global uniqueness lock is busy. It never admits sync or unlink.
      const auto local=slotAt(root,slot);
      auto known=local.get()>=0 && currentRoot(root) ? markerAt(local.get(),origin) : LinkObservation{};
      known.state=LinkState::Unavailable;
      return known;
    }
    auto current=slotAt(root,slot);
    PendingWrite actual{};
    if (current.get()<0 || !currentRoot(root) || !readRecordAt(current.get(),"origin",actual) ||
        actual.op!=MYPASS_CREATE || actual.id!=origin ||
        local::checkFile(current.get(),"vault.mypass")!=Presence::Existing)
      return {LinkState::Unsafe,{}};
    auto marker=markerAt(current.get(),origin);
    const auto original=marker.state;
    if (original==LinkState::Linked) marker.state=compareAccount(root,marker.account);
    const auto checked=slotAt(root,slot);
    if (!currentRoot(root) || !sameFd(current.get(),checked.get()) ||
        (original==LinkState::Linked && !sameMarker(current.get(),"centeral",marker)) ||
        (original==LinkState::Unlinked && local::checkFile(current.get(),"centeral")!=Presence::Absent))
      marker.state=LinkState::Unsafe;
    return marker;
  }
  // Explicit caller-requested mutation, not provider authorization. Removal
  // must carry the exact observed own marker identity from the UI; no stale
  // toggle can unlink a newly replaced marker, even for the same account.
  LinkMutation changeAccount(Id origin,const QByteArray &account,
                             std::optional<LinkObservation> removal = std::nullopt,
                             const std::function<bool()> &live = []{return true;}) {
    if (!live()) return LinkMutation::Canceled;
    Id actual{};
    PendingWrite pending;
    if (!prepare(false,actual,pending) || actual!=origin || pending.id!=Id{}) return LinkMutation::Unsafe;
    local::Fd root;
    if (walkRoot(root,false)!=Presence::Existing) return LinkMutation::Unsafe;
    if (flock(root.get(),LOCK_EX|LOCK_NB)!=0) return LinkMutation::Unavailable;
    if (!currentRoot(root)) return LinkMutation::Unsafe;
    const auto current=slotAt(root,slot);
    if (current.get()<0 || !same(current.get()) || !check(false)) return LinkMutation::Unsafe;
    if (!live()) return LinkMutation::Canceled;
    const auto own=markerAt(pinned.get(),origin);
    if (account.isEmpty()) {
      if (!removal || removal->state==LinkState::Unavailable || own.state!=LinkState::Linked ||
          removal->account!=own.account || removal->device!=own.device || removal->inode!=own.inode ||
          !currentRoot(root) || !check(false) || !sameMarker(pinned.get(),"centeral",own))
        return LinkMutation::Unsafe;
      if (!live()) return LinkMutation::Canceled;
      if (unlinkat(pinned.get(),"centeral",0)!=0) return LinkMutation::Unsafe;
      return fsync(pinned.get())==0 && currentRoot(root) && check(false) &&
             local::checkFile(pinned.get(),"centeral")==Presence::Absent
          ? LinkMutation::Applied : LinkMutation::Uncertain;
    }
    if (removal || account.size()!=64 || QByteArray::fromHex(account).toHex()!=account ||
        own.state!=LinkState::Unlinked) return LinkMutation::Unsafe;
    const auto admission=compareAccount(root,account);
    if (admission==LinkState::Ambiguous) return LinkMutation::Duplicate;
    if (admission!=LinkState::Linked || !currentRoot(root) || !check(false)) return LinkMutation::Unsafe;
    if (!live()) return LinkMutation::Canceled;
    const auto id=token();
    if (id==Id{}) return LinkMutation::Unavailable;
    const auto temp=QByteArray(".centeral-link-")+
        QByteArray(reinterpret_cast<const char*>(id.data()),id.size()).toHex()+".tmp";
    local::Fd fd(openat(pinned.get(),temp.constData(),O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,0600));
    struct stat created{};
    if (fd.get()<0) return LinkMutation::Unavailable;
    if (fstat(fd.get(),&created) || !local::regular(created)) return LinkMutation::Uncertain;
    QByteArray data(reinterpret_cast<const char *>(origin.data()),16);
    data.append(account);
    const LinkObservation candidate{LinkState::Linked,account,created.st_dev,created.st_ino};
    // Publish a complete durable marker without replacing any existing name.
    // Both root and slot anchors are checked at atomic publication; only
    // this exact owned candidate may be retired after a prepublish failure.
    if (::write(fd.get(),data.constData(),data.size())!=data.size() || fsync(fd.get()) ||
        !currentRoot(root) || !check(false) || !sameMarker(pinned.get(),temp.constData(),candidate)) {
      return cleanupCandidate(pinned.get(),temp.constData(),created)
          ? LinkMutation::Unavailable : LinkMutation::Uncertain;
    }
    if (!live()) return cleanupCandidate(pinned.get(),temp.constData(),created)
        ? LinkMutation::Canceled : LinkMutation::Uncertain;
    if (syscall(SYS_renameat2,pinned.get(),temp.constData(),pinned.get(),"centeral",RENAME_NOREPLACE)!=0)
      return cleanupCandidate(pinned.get(),temp.constData(),created)
          ? LinkMutation::Unavailable : LinkMutation::Uncertain;
    // A possibly published result is never rolled back by a blind unlink.
    if (fsync(pinned.get()) || !currentRoot(root) || !check(false)) return LinkMutation::Uncertain;
    const auto observed=markerAt(pinned.get(),origin);
    return observed.state==LinkState::Linked && observed.account==account &&
        observed.device==candidate.device && observed.inode==candidate.inode
        ? LinkMutation::Applied : LinkMutation::Uncertain;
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
