#pragma once
#include "session_policy.hpp"
#include <linux/keyctl.h>
#include <cerrno>
#include <poll.h>
#include <openssl/evp.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>

namespace mp {
class SessionKey {
  QByteArray name;
  long find() const {
    return name.isEmpty() ? -1 : syscall(SYS_keyctl, KEYCTL_SEARCH,
        KEY_SPEC_SESSION_KEYRING, "user", name.constData(), 0);
  }
  static bool retiredError(int error) {
    return error==ENOKEY || error==EKEYREVOKED || error==EKEYEXPIRED;
  }
  // RFC 5649. Each save uses a fresh independent wrapping key.
  static bool wrap(bool encrypt, const QByteArray &key, const QByteArray &input, QByteArray &out) {
    if (key.size()!=32 || input.isEmpty() || input.size()>1032) return false;
    auto ctx=EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    EVP_CIPHER_CTX_set_flags(ctx,EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
    out.resize(input.size()+32);
    auto dest=reinterpret_cast<unsigned char*>(out.data());
    int n=0, tail=0;
    bool ok=EVP_CipherInit_ex(ctx,EVP_aes_256_wrap_pad(),nullptr,
               reinterpret_cast<const unsigned char*>(key.constData()),nullptr,encrypt)==1 &&
            EVP_CipherUpdate(ctx,dest,&n,reinterpret_cast<const unsigned char*>(input.constData()),input.size())==1 &&
            EVP_CipherFinal_ex(ctx,dest+n,&tail)==1;
    EVP_CIPHER_CTX_free(ctx);
    if (!ok) { wipe(out); return false; }
    out.resize(n+tail);
    return true;
  }
  static bool exchange(char op, long id, const QByteArray *key=nullptr, QByteArray *out=nullptr) {
    if (id<0) return false;
    unsigned char packet[65]{};
    packet[0]=op;
    unsigned char ref[1064];
    auto total=syscall(SYS_keyctl,KEYCTL_READ,id,ref,sizeof(ref));
    if (total<48 || total>1064) return false;
    memcpy(packet+1,ref,32);
    sockaddr_un address{AF_UNIX, "/run/mypass-resume.sock"};
    int fd=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
    if (fd<0) return false;
    ucred server{};
    socklen_t size=sizeof(server);
    bool ok=false;
    if (!connect(fd,reinterpret_cast<sockaddr*>(&address),sizeof(address)) &&
        !getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&server,&size) && !server.uid) {
      const auto n=key ? 32 : 0;
      if (n>0) memcpy(packet+33,key->constData(),n);
      pollfd ready{fd,POLLIN,0};
      if (send(fd,packet,33+n,MSG_NOSIGNAL)==33+n && poll(&ready,1,1500)>0) {
        const auto count=recv(fd,packet,sizeof(packet),MSG_TRUNC);
        if (out && count==32) {
          *out=QByteArray(reinterpret_cast<char*>(packet),count);
          ok=true;
        } else ok=!out && count==1 && packet[0]=='+';
      }
    }
    explicit_bzero(packet,sizeof(packet));
    close(fd);
    return ok;
  }
public:
  void bind(const Id &origin) {
    name="mypass-resume:"+QByteArray(reinterpret_cast<const char*>(origin.data()),16).toHex();
  }
  // A revoked/absent local reference is sufficient to prevent restoration.
  // Helper deletion remains best effort; do not claim it was confirmed.
  bool forget() {
    if (name.isEmpty()) return true;
    const auto id=find();
    if (id<0) {
      if (!retiredError(errno)) return false;
    } else {
      exchange('D',id);
      if (syscall(SYS_keyctl,KEYCTL_REVOKE,id) && !retiredError(errno))
        return false;
    }
    name.clear();
    return true;
  }
  bool timeout(unsigned seconds) const {
    const auto id=find();
    if (id<0) return false;
    // Never depend on the helper being available to shorten the local
    // lifetime. Extending it still requires helper approval first.
    return changeLifetime(seconds,
        [id](unsigned value){ return !syscall(SYS_keyctl,KEYCTL_SET_TIMEOUT,id,value); },
        [id](char op){ return exchange(op,id); });
  }
  bool save(const QByteArray &password, unsigned seconds) {
    if (name.isEmpty() || password.isEmpty() || password.size()>1024) return false;
    const auto old=find();
    if (old>=0) {
      exchange('D',old);
      syscall(SYS_keyctl,KEYCTL_UNLINK,old,KEY_SPEC_SESSION_KEYRING);
    }
    Buffer key;
    key.bytes.resize(32);
    QByteArray ref(32,0), wrapped;
    if (getrandom(ref.data(),32,0)!=32 || getrandom(key.bytes.data(),32,0)!=32 ||
        !wrap(true,key.bytes,password,wrapped)) return false;
    ref+=wrapped;
    const auto id=syscall(SYS_add_key,"user",name.constData(),ref.constData(),ref.size(),KEY_SPEC_THREAD_KEYRING);
    if (id<0) return false;
    if (!syscall(SYS_keyctl,KEYCTL_SETPERM,id,0x3f000000U) &&
        !syscall(SYS_keyctl,KEYCTL_SET_TIMEOUT,id,seconds) &&
        !syscall(SYS_keyctl,KEYCTL_LINK,id,KEY_SPEC_SESSION_KEYRING) &&
        exchange(seconds?'S':'K',id,&key.bytes)) {
      syscall(SYS_keyctl,KEYCTL_UNLINK,id,KEY_SPEC_THREAD_KEYRING);
      return true;
    }
    syscall(SYS_keyctl,KEYCTL_REVOKE,id);
    return false;
  }
  bool restore(QByteArray &out) const {
    Buffer key;
    const auto id=find();
    if (id<0) return false;
    QByteArray ref(1064,0);
    auto n=syscall(SYS_keyctl,KEYCTL_READ,id,ref.data(),ref.size());
    return n>=48 && n<=ref.size() && exchange('R',id,nullptr,&key.bytes) &&
           wrap(false,key.bytes,ref.mid(32,n-32),out);
  }
};
}
