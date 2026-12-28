#include "../vault_dir.hpp"
#include <QTemporaryDir>
#include <QFile>
#include <QDir>
#include <cstdlib>
using namespace mp;
#define CHECK(e)                                                               \
  do {                                                                         \
    if (!(e))                                                                  \
      std::abort();                                                            \
  } while (false)
static void privateWrite(const QString &path,const QByteArray &bytes) {
  QFile f(path); CHECK(f.open(QIODevice::WriteOnly|QIODevice::NewOnly));
  CHECK(f.setPermissions(QFileDevice::ReadOwner|QFileDevice::WriteOwner));
  CHECK(f.write(bytes)==bytes.size());f.close();
}
static Id syntheticSlot(const QString &root,const QString &slot,char fill) {
  const auto dir=root+"/"+slot;CHECK(QDir().mkdir(dir));
  CHECK(chmod(QFile::encodeName(dir).constData(),0700)==0);
  Id origin{};origin.fill(uint8_t(fill));
  QByteArray record(33,'\0');record[0]=char(MYPASS_CREATE);
  std::memcpy(record.data()+1,origin.data(),16);
  privateWrite(dir+"/origin",record);
  // Metadata-only fixture. Deliberately not a readable encrypted vault;
  // neither scanner nor coordinator ever opens its contents.
  privateWrite(dir+"/vault.mypass",QByteArray(80,fill));
  return origin;
}
static QByteArray bytesAt(const QString &path) {
  QFile f(path);CHECK(f.open(QIODevice::ReadOnly));return f.readAll();
}
static void accountLinkTest(const QString &base) {
  const auto data=base+"/owned-link-data";CHECK(QDir().mkdir(data));
  CHECK(chmod(QFile::encodeName(data).constData(),0700)==0);
  CHECK(qputenv("XDG_DATA_HOME",QFile::encodeName(data)));
  const auto root=data+"/mypass";CHECK(QDir().mkdir(root));CHECK(chmod(QFile::encodeName(root).constData(),0700)==0);
  const auto a=syntheticSlot(root,"personal",1),b=syntheticSlot(root,"work",2);
  const auto thirdName=QStringLiteral("vault-0123456789abcdef0123456789abcdef");
  const auto c=syntheticSlot(root,thirdName,3);
  VaultDir first("personal"),second("work"),third(thirdName.toLatin1());
  const QByteArray account(64,'a'),other(64,'b');
  CHECK(first.observeLink(a).state==LinkState::Unlinked);
  CHECK(first.changeAccount(a,account,std::nullopt,[]{return false;})==LinkMutation::Canceled);
  CHECK(first.observeLink(a).state==LinkState::Unlinked);
  // Retire exactly at the last prepublication fence after the owned temp
  // was written: no named marker and no lingering own temp.
  int checks=0;
  CHECK(first.changeAccount(a,account,std::nullopt,[&]{return ++checks<4;})==LinkMutation::Canceled);
  CHECK(checks==4 && first.observeLink(a).state==LinkState::Unlinked);
  const auto temps=QDir(root+"/personal").entryList({".centeral-link-*.tmp"},QDir::Files|QDir::Hidden);
  CHECK(temps.isEmpty());
  CHECK(first.changeAccount(a,account)==LinkMutation::Applied);
  const auto original=bytesAt(root+"/personal/centeral");
  CHECK(first.observeLink(a).state==LinkState::Linked && first.observeLink(a).account==account);
  CHECK(second.changeAccount(b,account)==LinkMutation::Duplicate); // Actual second same-account link must be refused.
  CHECK(second.observeLink(b).state==LinkState::Unlinked && !QFile::exists(root+"/work/centeral"));
  CHECK(second.changeAccount(b,other)==LinkMutation::Applied);
  CHECK(second.observeLink(b).state==LinkState::Linked);
  auto observed=first.observeLink(a);
  int removalChecks=0;
  CHECK(first.changeAccount(a,{},observed,[&]{return ++removalChecks<3;})==LinkMutation::Canceled);
  CHECK(removalChecks==3 && bytesAt(root+"/personal/centeral")==original);
  auto staleRemoval=observed;
  staleRemoval.inode^=1;
  CHECK(first.changeAccount(a,{},staleRemoval)==LinkMutation::Unsafe);
  CHECK(first.observeLink(a).state==LinkState::Linked);
  CHECK(third.changeAccount(c,other)==LinkMutation::Duplicate);
  CHECK(bytesAt(root+"/personal/centeral")==original);
  // Root lock matches registry lock; fail admission promptly rather than
  // bypassing a concurrent decision. No marker is created.
  { local::Fd lock(open(QFile::encodeName(root).constData(),O_DIRECTORY|O_RDONLY|O_CLOEXEC|O_NOFOLLOW));
    CHECK(lock.get()>=0 && flock(lock.get(),LOCK_EX|LOCK_NB)==0);
    CHECK(first.observeLink(a).state==LinkState::Unavailable);
    CHECK(third.changeAccount(c,QByteArray(64,'c'))==LinkMutation::Unavailable);
  }
  CHECK(second.changeAccount(b,{},second.observeLink(b))==LinkMutation::Applied);
  // Recreate an older application's ambiguous metadata exactly, without
  // calling the new admission gate. Preserve each marker on inspection.
  QByteArray legacy(reinterpret_cast<const char*>(b.data()),16);legacy+=account;
  privateWrite(root+"/work/centeral",legacy);
  CHECK(first.observeLink(a).state==LinkState::Ambiguous);
  CHECK(second.observeLink(b).state==LinkState::Ambiguous);
  CHECK(bytesAt(root+"/personal/centeral")==original && bytesAt(root+"/work/centeral")==legacy);
  CHECK(third.changeAccount(c,account)==LinkMutation::Duplicate);
  CHECK(first.changeAccount(a,{},first.observeLink(a))==LinkMutation::Applied); // Explicitly unlink exactly own marker only.
  CHECK(second.observeLink(b).state==LinkState::Linked && bytesAt(root+"/work/centeral")==legacy);
  // Corrupt marker cannot masquerade as absent or permit another link.
  privateWrite(root+"/"+thirdName+"/centeral","invalid-owned-marker");
  CHECK(third.observeLink(c).state==LinkState::Unsafe);
  const auto unverified=second.observeLink(b);
  CHECK(unverified.state==LinkState::Unsafe && unverified.account==account);
  CHECK(first.changeAccount(a,other)==LinkMutation::Unsafe);
  CHECK(third.changeAccount(c,{},third.observeLink(c))==LinkMutation::Unsafe);
  CHECK(bytesAt(root+"/work/centeral")==legacy &&
        bytesAt(root+"/"+thirdName+"/centeral")=="invalid-owned-marker");
}
int main() {
  QTemporaryDir temp;
  CHECK(temp.isValid());
  auto path = temp.path().toUtf8();
  local::Fd root(
      open(path.constData(), O_DIRECTORY | O_NOFOLLOW | O_RDONLY | O_CLOEXEC));
  CHECK(root.get() >= 0);
  CHECK(local::descend(root, "..", true, true) == Presence::Unsafe);
  CHECK(local::descend(root, "absent", false, true) == Presence::Absent);
  CHECK(symlinkat("absent", root.get(), "link") == 0);
  CHECK(local::descend(root, "link", true, true) == Presence::Unsafe);
  CHECK(mkdirat(root.get(), "unsafe", 0700) == 0);
  CHECK(fchmodat(root.get(), "unsafe", 0755, 0) == 0);
  CHECK(local::descend(root, "unsafe", false, true) == Presence::Unsafe);
  CHECK(local::descend(root, "owned", true, true) == Presence::Existing);
  CHECK(local::checkFile(root.get(), "vault") == Presence::Absent);
  local::Fd file(
      openat(root.get(), "vault", O_CREAT | O_EXCL | O_WRONLY, 0600));
  CHECK(file.get() >= 0);
  CHECK(local::checkFile(root.get(), "vault") == Presence::Existing);
  CHECK(linkat(root.get(), "vault", root.get(), "duplicate", 0) == 0);
  CHECK(local::checkFile(root.get(), "vault") == Presence::Unsafe);
  CHECK(symlinkat("vault", root.get(), "alias") == 0);
  CHECK(local::checkFile(root.get(), "alias") == Presence::Unsafe);
  accountLinkTest(temp.path());
}
