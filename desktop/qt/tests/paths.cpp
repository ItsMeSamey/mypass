#include "../vault_dir.hpp"
#include <QTemporaryDir>
#include <cstdlib>
using namespace mp;
#define CHECK(e)                                                               \
  do {                                                                         \
    if (!(e))                                                                  \
      std::abort();                                                            \
  } while (false)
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
}
