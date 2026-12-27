#pragma once
#include <linux/keyctl.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace mp {
class SessionKey {
  QByteArray name;
  long find() const {
    return name.isEmpty() ? -1 : syscall(SYS_keyctl, KEYCTL_SEARCH,
        KEY_SPEC_SESSION_KEYRING, "user", name.constData(), 0);
  }
public:
  void bind(const Id &origin) {
    name = "mypass:" + QByteArray(reinterpret_cast<const char *>(origin.data()),16).toHex();
  }
  void forget() {
    const auto id = find();
    if (id >= 0) syscall(SYS_keyctl, KEYCTL_REVOKE, id);
    name.clear();
  }
  bool save(const QByteArray &password) {
    if (name.isEmpty() || password.isEmpty() || password.size() > 1024) return false;
    const auto id = syscall(SYS_add_key, "user", name.constData(), password.constData(),
                            size_t(password.size()), KEY_SPEC_SESSION_KEYRING);
    if (id < 0) return false;
    // Only processes possessing this session keyring can access the key.
    if (syscall(SYS_keyctl, KEYCTL_SETPERM, id, 0x3f000000U) == 0) return true;
    syscall(SYS_keyctl, KEYCTL_REVOKE, id);
    return false;
  }
  bool restore(QByteArray &out) const {
    const auto id = find();
    if (id < 0) return false;
    out.resize(1024);
    auto n = syscall(SYS_keyctl, KEYCTL_READ, id, out.data(), size_t(out.size()));
    if (n <= 0 || n > out.size()) { out.fill(0); out.clear(); return false; }
    out.resize(n);
    return true;
  }
};
}
