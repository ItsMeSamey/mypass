#pragma once

#include <QtNetwork>
#include <QIcon>
#include <QPixmap>
#include <cerrno>
#include <QImageReader>
#include <QTreeWidget>
#include <atomic>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>
#include <functional>

namespace mp::site_icons {
constexpr int Limit=128*1024, Count=512, Parallel=24;
constexpr qint64 Week=7LL*24*60*60*1000;

inline QString hostname(const QString &origin) {
  if(origin.size()>2048 || origin.contains('\\'))return {};
  const QUrl url(origin.contains("://")?origin:"https://"+origin,QUrl::StrictMode);
  const auto host=url.host(QUrl::EncodeUnicode).toLower();
  static const QRegularExpression dns(R"(^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$)");
  static const QSet<QString> reserved{"localhost","internal","local","localdomain","lan","home","arpa",
    "test","invalid","example","onion","corp","private","intranet","alt","i2p"};
  if(!url.isValid() || url.scheme()!="https" || url.port(443)!=443 || url.authority().contains('@') ||
     host.size()>253 || !dns.match(host).hasMatch() || reserved.contains(host.section('.',-1)))return {};
  return host;
}

inline bool publicAddress(const QHostAddress &ip) {
  static const auto excluded=[]{
    QList<QPair<QHostAddress,int>> list;
    for(const auto *net:{"0.0.0.0/8","10.0.0.0/8","100.64.0.0/10","127.0.0.0/8","169.254.0.0/16",
        "172.16.0.0/12","192.0.0.0/24","192.0.2.0/24","192.88.99.0/24","192.168.0.0/16",
        "198.18.0.0/15","198.51.100.0/24","203.0.113.0/24","224.0.0.0/3",
        "2001::/23","2001:db8::/32","2002::/16","3fff::/16"})
      list.append(QHostAddress::parseSubnet(QString::fromLatin1(net)));
    return list;
  }();
  if(ip.protocol()!=QAbstractSocket::IPv4Protocol &&
     !(ip.protocol()==QAbstractSocket::IPv6Protocol && ip.isInSubnet(QHostAddress("2000::"),3)))return false;
  for(const auto &net:excluded)if(ip.isInSubnet(net))return false;
  return true;
}

inline QImage decode(const QByteArray &bytes) {
  if(bytes.size()>Limit)return {};
  const bool png=bytes.startsWith(QByteArrayLiteral("\x89PNG\r\n\x1a\n"));
  if(!png && !bytes.startsWith(QByteArray("\0\0\1\0",4)))return {};
  QBuffer buffer;
  buffer.setData(bytes);
  if(!buffer.open(QIODevice::ReadOnly))return {};
  QImageReader reader(&buffer,png?"png":"ico");
  reader.setAutoDetectImageFormat(false);
  const auto size=reader.size();
  if(size.isEmpty() || size.width()>512 || size.height()>512)return {};
  const auto image=reader.read();
  if(image.isNull() || image.size()!=size)return {};
  return image.scaled(48,48,Qt::KeepAspectRatio,Qt::SmoothTransformation);
}

// Only one HTTPS hop, with the original host or its www alias.
inline QUrl redirect(const QUrl &origin,const QByteArray &location) {
  if(location.isEmpty() || location.size()>2048 || location.contains('\\'))return {};
  const auto next=origin.resolved(QUrl::fromEncoded(location,QUrl::StrictMode));
  const auto host=hostname(next.toString(QUrl::FullyEncoded));
  if(host.isEmpty() || next.hasFragment())return {};
  const auto original=origin.host();
  const auto alias=original.startsWith("www.")?original.mid(4):"www."+original;
  return host==original || host==alias ? next : QUrl{};
}

// Pin the transport to an already validated address. TLS SNI, certificate
// validation and HTTP Host still use the original hostname. No proxy/cookies.
inline QImage fetch(QUrl url,bool follow,const std::atomic_uint &epoch,unsigned generation) {
  if(epoch.load()!=generation)return {};
  const auto host=url.host(QUrl::EncodeUnicode);
  const auto ips=QHostInfo::fromName(host).addresses();
  if(ips.isEmpty())return {};
  QHostAddress chosen=ips.first();
  for(const auto &ip:ips){
    if(!publicAddress(ip))return {};
    if(ip.protocol()==QAbstractSocket::IPv4Protocol)chosen=ip;
  }
  QNetworkAccessManager manager;
  manager.setProxy(QNetworkProxy::NoProxy);
  if(epoch.load()!=generation)return {};
  const auto origin=url;
  url.setHost(chosen.toString());
  QNetworkRequest request(url);
  request.setPeerVerifyName(host);
  request.setRawHeader("Host",host.toLatin1());
  request.setRawHeader("Accept-Encoding","identity");
  request.setAttribute(QNetworkRequest::Http2AllowedAttribute,false);
  request.setAttribute(QNetworkRequest::RedirectPolicyAttribute,QNetworkRequest::ManualRedirectPolicy);
  request.setAttribute(QNetworkRequest::CookieLoadControlAttribute,QNetworkRequest::Manual);
  request.setAttribute(QNetworkRequest::CookieSaveControlAttribute,QNetworkRequest::Manual);
  request.setAttribute(QNetworkRequest::AuthenticationReuseAttribute,QNetworkRequest::Manual);
  QEventLoop loop;
  auto reply=manager.get(request);
  reply->setReadBufferSize(Limit+1);
  QObject::connect(reply,&QNetworkReply::readyRead,&loop,[reply]{
    if(reply->bytesAvailable()>Limit || reply->header(QNetworkRequest::ContentLengthHeader).toLongLong()>Limit)
      reply->abort();
  });
  QObject::connect(reply,&QNetworkReply::finished,&loop,&QEventLoop::quit);
  QTimer::singleShot(6000,reply,&QNetworkReply::abort);
  if(!reply->isFinished())loop.exec();
  if(reply->error()!=QNetworkReply::NoError || epoch.load()!=generation)return {};
  const auto status=reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
  if(follow && (status==301 || status==302 || status==303 || status==307 || status==308)){
    const auto next=redirect(origin,reply->rawHeader("Location"));
    if(!next.isEmpty())return fetch(next,false,epoch,generation);
  }
  const auto encoding=reply->rawHeader("Content-Encoding").toLower();
  if(status!=200 || (!encoding.isEmpty() && encoding!="identity") || reply->bytesAvailable()>Limit)return {};
  return decode(reply->read(Limit+1));
}

inline QString cacheRoot() {
  const auto base=QStandardPaths::writableLocation(QStandardPaths::CacheLocation);
  if(base.isEmpty() || !QDir::isAbsolutePath(base) || !QDir().mkpath(base))return {};
  const auto root=base+"/site-icons";
  const auto path=QFile::encodeName(root);
  if(::mkdir(path.constData(),0700)!=0 && errno!=EEXIST)return {};
  struct stat st{};
  if(::lstat(path.constData(),&st) || !S_ISDIR(st.st_mode) || st.st_uid!=geteuid() || (st.st_mode&0077))return {};
  return root;
}

struct Entry { QImage image; qint64 expiry; };
inline Entry cached(const QString &path) {
  if(!path.isEmpty()){
    const QFileInfo info(path);
    const auto now=QDateTime::currentMSecsSinceEpoch();
    const auto expires=info.lastModified().toMSecsSinceEpoch()+Week;
    if(info.isFile() && !info.isSymLink() && expires>now && expires<=now+Week && info.size()<=Limit){
      QFile file(path);
      if(file.open(QIODevice::ReadOnly)){
        const auto image=decode(file.read(Limit+1));
        if(!image.isNull())return {image,expires};
      }
    }
  }
  return {};
}

inline void store(const QString &path,const QImage &image) {
  QSaveFile file(path);
  if(!file.open(QIODevice::WriteOnly) || !file.setPermissions(QFile::ReadOwner|QFile::WriteOwner) ||
      !image.save(&file,"PNG") || !file.commit())return;
  // Reserve space for a batch. Scan once per 32 writes, including the first.
  constexpr int batch=32;
  static std::atomic_uint writes{0};
  if(writes.fetch_add(1)%batch)return;
  const auto files=QFileInfo(path).dir().entryInfoList(QDir::Files|QDir::NoSymLinks,QDir::Time);
  static const QRegularExpression key("^[0-9a-f]{64}$");
  for(qsizetype i=Count-batch+1;i<files.size();++i)
    if(key.match(files[i].fileName()).hasMatch())QFile::remove(files[i].absoluteFilePath());
}

struct Target {
  QPointer<QTreeWidget> tree;
  QPersistentModelIndex index;
  QVariant id;
  void show(const QImage &image) const {
    if(!image.isNull() && tree && index.isValid() && index.model()==tree->model() && index.data(Qt::UserRole+1)==id)
      tree->model()->setData(index,QIcon(QPixmap::fromImage(image)),Qt::DecorationRole);
  }
};

struct Loader final: QObject {
  QCache<QString,Entry> memory{128};
  QHash<QString,QList<Target>> waiting;
  std::atomic_uint epoch{0};
  QThreadPool disk,network;
  unsigned priority=0;
#ifdef MYPASS_TEST_HARNESS
  std::function<void()> syntheticMiss;
#endif
  Loader():QObject(QCoreApplication::instance()){
    disk.setMaxThreadCount(4);
    network.setMaxThreadCount(Parallel);
  }
  ~Loader() override {clear();disk.waitForDone();network.waitForDone();}
  void clear(){
    ++epoch;
    disk.clear();
    network.clear();
    waiting.clear();
    memory.clear();
  }
  void complete(const QString &host,unsigned generation,const Entry &entry){
    QMetaObject::invokeMethod(this,[this,host,generation,entry]{
      if(generation!=epoch.load())return;
      memory.insert(host,new Entry(entry));
      const auto targets=waiting.take(host);
      for(const auto &target:targets)target.show(entry.image);
    },Qt::QueuedConnection);
  }
  void bind(const QString &host,const Target &target){
    if(auto e=memory.object(host);e && e->expiry>QDateTime::currentMSecsSinceEpoch()){
      target.show(e->image);return;
    }
    if(auto it=waiting.find(host);it!=waiting.end()){
      for(const auto &pending:std::as_const(it.value()))
        if(pending.index==target.index && pending.id==target.id)return;
      it->append(target);
      return;
    }
    if(waiting.size()>=Count)return;
    waiting[host].append(target);
    const auto generation=epoch.load();
    // New viewport misses outrank pending work left behind by scrolling.
    const int rank=int(++priority & 0x7fffffffU);
    disk.start([this,host,generation,rank]{
      if(generation!=epoch.load())return;
      const auto root=cacheRoot();
      const auto hash=QCryptographicHash::hash(host.toLatin1(),QCryptographicHash::Sha256).toHex();
      const auto path=root.isEmpty()?QString():root+"/"+QString::fromLatin1(hash);
      const auto hit=cached(path);
      if(!hit.image.isNull())return complete(host,generation,hit);
      if(generation!=epoch.load())return;
      network.start([this,host,generation,path]{
        if(generation!=epoch.load())return;
#ifdef MYPASS_TEST_HARNESS
        if(syntheticMiss)syntheticMiss();
        const QImage image; // Synthetic tests never contact sites.
#else
        const auto image=fetch(QUrl("https://"+host+"/favicon.ico"),true,epoch,generation);
#endif
        if(generation!=epoch.load())return;
        complete(host,generation,{image,QDateTime::currentMSecsSinceEpoch()+(image.isNull()?900000:Week)});
        if(!image.isNull() && !path.isEmpty())store(path,image);
      },rank);
    },rank);
  }
};

inline Loader &loader(){
  static QPointer<Loader> state;
  if(!state)state=new Loader;
  return *state;
}
} // namespace mp::site_icons

namespace mp {
inline void favicon(QTreeWidget *list,QTreeWidgetItem *item,const QString &origin){
  const auto host=site_icons::hostname(origin);
  if(host.isEmpty() || !list || !item || item->treeWidget()!=list)return;
  site_icons::loader().bind(host,{list,list->indexFromItem(item),item->data(0,Qt::UserRole+1)});
}
inline void clearFavicons(){site_icons::loader().clear();}
}
