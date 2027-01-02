#pragma once
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QLockFile>
#include <QSettings>
#include <array>
#include <cstdint>
#include <cstring>

namespace mp {
using Id=std::array<uint8_t,16>;
struct BootBuffer {
  QByteArray bytes;
  BootBuffer()=default;BootBuffer(const BootBuffer&)=delete;BootBuffer&operator=(const BootBuffer&)=delete;
  ~BootBuffer(){if(!bytes.isEmpty()&&bytes.isDetached())explicit_bzero(bytes.data(),size_t(bytes.size()));bytes.clear();}
};
// The root socket-activated helper owns the boot-only kernel capability.
// No app process or session-keyring reference has to survive. Only the
// authenticated derived vault key can cross this bounded local channel.
class SessionKey {
  Id creation{};
  struct Marker {
    QString directory,path;
    QByteArray boot;
    explicit operator bool()const{return !path.isEmpty()&&boot.size()==36;}
  };
  static bool validBoot(const QByteArray& boot){
    if(boot.size()!=36)return false;
    for(qsizetype i=0;i<boot.size();++i){
      const char c=boot[i];const bool separator=i==8||i==13||i==18||i==23;
      if(separator?c!='-':!((c>='0'&&c<='9')||(c>='a'&&c<='f')))return false;
    }
    return true;
  }
  Marker marker()const{
    if(creation==Id{})return {};
    QFile bootFile("/proc/sys/kernel/random/boot_id");
    if(!bootFile.open(QIODevice::ReadOnly))return {};
    const auto boot=bootFile.read(40).trimmed();
    if(!validBoot(boot))return {};
    QSettings prefs("ItsMeSamey","MyPass");
    const auto parent=QFileInfo(prefs.fileName()).absolutePath();
    if(!QDir().mkpath(parent)||QFileInfo(parent).canonicalFilePath()!=parent)return {};
    const auto directory=parent+"/MyPass-boot-locks";
    const auto encoded=QFile::encodeName(directory);
    if(::mkdir(encoded.constData(),0700)&&errno!=EEXIST)return {};
    struct stat st{};
    if(::lstat(encoded.constData(),&st)||!S_ISDIR(st.st_mode)||st.st_uid!=geteuid()||
       (st.st_mode&0777)!=0700||QFileInfo(directory).canonicalFilePath()!=directory)return {};
    return {directory,directory+"/"+QString::fromLatin1(QByteArray(reinterpret_cast<const char*>(creation.data()),16).toHex()),boot};
  }
  static bool directorySync(const Marker&m){
    const int fd=::open(QFile::encodeName(m.directory).constData(),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(fd<0)return false;const bool ok=!::fsync(fd);::close(fd);return ok;
  }
  // Result: false = malformed/unavailable (fail closed); all-zero nonce =
  // no lock marker for this boot. Only metadata, never any session material.
  static bool observe(const Marker&m,QByteArray &nonce){
    nonce=QByteArray(16,0);if(!m)return false;
    const int fd=::open(QFile::encodeName(m.path).constData(),O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
    if(fd<0)return errno==ENOENT;
    struct stat st{};QByteArray data(53,0);const auto n=::read(fd,data.data(),size_t(data.size()));
    const bool safe=!::fstat(fd,&st)&&S_ISREG(st.st_mode)&&st.st_uid==geteuid()&&(st.st_mode&0777)==0600&&st.st_nlink==1&&n==52&&st.st_size==52;
    ::close(fd);if(!safe||!validBoot(data.left(36)))return false;
    if(data.left(36)==m.boot){nonce=data.mid(36,16);return nonce!=QByteArray(16,0);}
    return true;
  }
  bool unlockedMarker()const{
    const auto m=marker();if(!m)return false;
    QLockFile lock(m.path+".lock");if(!lock.tryLock(100))return false;
    QByteArray nonce;return observe(m,nonce)&&nonce==QByteArray(16,0);
  }
  static bool denyMarker(const Marker&m){
    if(!m)return false;
    QByteArray nonce(16,0);if(getrandom(nonce.data(),16,0)!=16||nonce==QByteArray(16,0))return false;
    // All publication via retained private directory FD. renameat
    // replaces only this exact marker name, never follows a symlink.
    QByteArray prior;if(!observe(m,prior))return false;
    const int parent=::open(QFile::encodeName(m.directory).constData(),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(parent<0)return false;
    const auto name=QFile::encodeName(QFileInfo(m.path).fileName()),tmp=".next-"+nonce.toHex();
    const int fd=::openat(parent,tmp.constData(),O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    const auto data=m.boot+nonce;
    bool ok=fd>=0;
    if(ok){ok=::write(fd,data.constData(),size_t(data.size()))==data.size()&&!::fsync(fd);if(::close(fd))ok=false;}
    if(ok)ok=!::renameat(parent,tmp.constData(),parent,name.constData())&&!::fsync(parent);
    if(!ok&&fd>=0)::unlinkat(parent,tmp.constData(),0);
    ::close(parent);if(!ok)return false;
    QByteArray checked;return observe(m,checked)&&checked==nonce;
  }
  static bool clearExactMarker(const Marker&m,const QByteArray &nonce){
    if(!m||nonce.size()!=16)return false;
    QByteArray current;if(!observe(m,current)||current!=nonce)return false;
    if(current==QByteArray(16,0))return true;
    return !::unlink(QFile::encodeName(m.path).constData())&&directorySync(m);
  }

  bool exchange(char op,const QByteArray *material=nullptr,QByteArray *out=nullptr,const QByteArray *grant=nullptr) const {
    if(creation==Id{})return false;
    constexpr size_t local=48,linked=160,prefix=17,token=16;
    if(material&&material->size()!=qsizetype(local)&&material->size()!=qsizetype(linked))return false;
    if(((op=='S'||op=='V')!=(grant!=nullptr))||(grant&&grant->size()!=qsizetype(token)))return false;
    unsigned char packet[prefix+token+linked]{};
    struct Clear {unsigned char *p;size_t n;~Clear(){explicit_bzero(p,n);}} clear{packet,sizeof(packet)};
    packet[0]=op;memcpy(packet+1,creation.data(),creation.size());
    size_t length=prefix;
    if(grant){memcpy(packet+length,grant->constData(),token);length+=token;}
    if(material){memcpy(packet+length,material->constData(),size_t(material->size()));length+=size_t(material->size());}
    sockaddr_un address{AF_UNIX,"/run/mypass-resume.sock"};
    int fd=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
    if(fd<0)return false;
    ucred server{};socklen_t size=sizeof(server);
    bool ok=false;
    if(!connect(fd,reinterpret_cast<sockaddr*>(&address),sizeof(address))&&
        !getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&server,&size)&&size==sizeof(server)&&server.uid==0&&server.pid>0){
      pollfd ready{fd,POLLIN,0};
      if(send(fd,packet,length,MSG_NOSIGNAL)==ssize_t(length)&&poll(&ready,1,1500)>0){
        explicit_bzero(packet,sizeof(packet));
        const auto count=recv(fd,packet,sizeof(packet),MSG_TRUNC);
        if(out&&((op=='A'&&count==ssize_t(token))||(op=='R'&&(count==ssize_t(token+local)||count==ssize_t(token+linked))))){
          *out=QByteArray(reinterpret_cast<char*>(packet),count);ok=true;
        }else ok=!out&&count==1&&packet[0]=='+';
      }
    }
    close(fd);return ok;
  }
public:
  void bind(const Id &origin){creation=origin;}
  bool forget(){
    if(creation==Id{})return true;
    // Persist the nonsecret boot deny marker first. Even if the transient
    // root helper is unavailable, the next app cannot silently resume.
    const auto m=marker();
    if(m){
      QLockFile lock(m.path+".lock");
      if(lock.tryLock(1500)){
        denyMarker(m);
        const bool ok=exchange('D');if(ok)creation={};
        return ok; // never claim root revocation on marker alone
      }
    }
    // Even unavailable marker metadata must not prevent the root D attempt.
    const bool ok=exchange('D');if(ok)creation={};return ok;
  }
  bool begin(QByteArray &generation) const{
    const auto m=marker();if(!m)return false;
    QByteArray observed;
    QLockFile lock(m.path+".lock");if(!lock.tryLock(100)||!observe(m,observed))return false;
    BootBuffer grant;
    // Lock order is marker then root helper for all A/S/D. A cannot
    // acquire a newer root generation after D changed this observation.
    if(!exchange('A',nullptr,&grant.bytes))return false;
    generation=grant.bytes+observed;return generation.size()==32;
  }
  bool save(const QByteArray &derived,const QByteArray &generation) const{
    if(generation.size()!=32)return false;
    const auto m=marker();if(!m)return false;
    QLockFile lock(m.path+".lock");if(!lock.tryLock(100))return false;
    const auto expected=generation.mid(16);QByteArray observed;
    if(!observe(m,observed)||observed!=expected)return false;
    BootBuffer grant;grant.bytes=generation.left(16);
    // Check the same marker BEFORE root S and retain the local lock
    // through the one-use root commit and exact local clearing.
    if(!exchange('S',&derived,nullptr,&grant.bytes))return false;
    return clearExactMarker(m,expected);
  }
  bool restore(QByteArray &out,QByteArray &generation) const{
    BootBuffer receipt;
    if(!unlockedMarker()||!exchange('R',nullptr,&receipt.bytes))return false;
    generation=receipt.bytes.left(16);
    out=receipt.bytes.mid(16);
    return generation.size()==16&&(out.size()==48||out.size()==160);
  }
  bool current(const QByteArray &generation)const{return unlockedMarker()&&exchange('V',nullptr,nullptr,&generation)&&unlockedMarker();}
};
}
