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
#include <memory>
#include <mutex>

namespace mp::site_icons {
constexpr int Limit=256*1024, Count=512, Parallel=4, Pending=64;
constexpr qint64 Retry=60000;
constexpr qint64 Week=7LL*24*60*60*1000;

inline QString singleHostname(const QString &origin,const QUrl &url) {
  if(origin.size()>2048 || origin.contains('\\'))return {};
  auto host=url.host(QUrl::EncodeUnicode).toLower();
  if(host.endsWith('.'))host.chop(1);
  static const QRegularExpression dns(R"(^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$)");
  static const QSet<QString> reserved{"localhost","internal","local","localdomain","lan","home","arpa",
    "test","invalid","example","onion","corp","private","intranet","alt","i2p"};
  if(!url.isValid() || (url.scheme()!="https" && url.scheme()!="http") ||
     url.port(url.scheme()=="https"?443:80)!=(url.scheme()=="https"?443:80) || url.authority().contains('@') ||
     host.size()>253 || !dns.match(host).hasMatch() || reserved.contains(host.section('.',-1)))return {};
  return host;
}
inline QString hostname(const QString &origins) {
  for (const auto &origin:origins.split(QLatin1Char('\n'),Qt::SkipEmptyParts)) {
    const auto raw=origin.trimmed();
    if(raw.isEmpty())continue;
    const QUrl url(raw.contains("://") ? raw : "https://"+raw,QUrl::StrictMode);
    if(!url.isValid() || !url.userInfo().isEmpty() || url.host().isEmpty() ||
       (url.scheme()!="https" && url.scheme()!="http"))continue;
    // An ineligible primary label keeps its own fallback, never another site's icon.
    return singleHostname(raw,url);
  }
  return {};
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
  QByteArray format;
  if(png)format="png";
  else if(bytes.startsWith(QByteArray("\0\0\1\0",4)))format="ico";
  else if(bytes.startsWith(QByteArrayLiteral("\xff\xd8\xff")))format="jpeg";
  else if(bytes.startsWith("GIF87a")||bytes.startsWith("GIF89a"))format="gif";
  else if(bytes.startsWith("RIFF") && bytes.mid(8,4)=="WEBP")format="webp";
  else return {};
  QBuffer buffer;
  buffer.setData(bytes);
  if(!buffer.open(QIODevice::ReadOnly))return {};
  QImageReader reader(&buffer,format);
  reader.setAutoDetectImageFormat(false);
  const auto size=reader.size();
  if(size.isEmpty() || size.width()>1024 || size.height()>1024)return {};
  const auto image=reader.read();
  if(image.isNull() || image.size()!=size)return {};
  return image.scaled(48,48,Qt::KeepAspectRatio,Qt::SmoothTransformation);
}

// Authorize every hop against the original hostname, never a chain of aliases.
inline QUrl redirect(const QUrl &origin,const QByteArray &location,bool html=false,const QString &owner={}) {
  if(location.isEmpty() || location.size()>2048 || location.contains('\\'))return {};
  const auto relative=QUrl::fromEncoded(location,QUrl::StrictMode);
  if(!relative.isValid())return {};
  auto next=origin.resolved(relative);
  // Strip public asset version stamps. Other queries remain ineligible.
  static const QRegularExpression version(R"(^(?:v|ver|version)=[a-zA-Z0-9._-]{1,64}$)");
  if(!html && next.hasQuery() && version.match(next.query(QUrl::FullyEncoded)).hasMatch())
    next.setQuery(QString{});
  const auto host=singleHostname(next.toString(QUrl::FullyEncoded),next);
  static const QRegularExpression imagePath(R"(^/[A-Za-z0-9_./-]+[.](ico|png|jpe?g|webp|gif)$)",QRegularExpression::CaseInsensitiveOption);
  if(host.isEmpty() || next.scheme()!="https" || next.port(443)!=443 || next.hasQuery() || next.hasFragment() ||
     (html ? (!next.path().isEmpty() && next.path()!="/") :
             !imagePath.match(next.path(QUrl::FullyEncoded)).hasMatch()))return {};
  const auto original=owner.isEmpty()?origin.host(QUrl::EncodeUnicode):owner;
  const auto alias=original.startsWith("www.")?original.mid(4):"www."+original;
  return host==original || host==alias ? next : QUrl{};
}

// A single visible host owns one cancel token across cache and network.
struct Cancellation {
  std::atomic_bool stopped{false};
  std::mutex commitLock;
  bool load()const{return stopped.load();}
  void store(bool value){std::lock_guard guard(commitLock);stopped.store(value);}
  template<class F> bool commit(F &&action){
    std::lock_guard guard(commitLock);
    return !stopped.load() && action();
  }
};
using Cancel = std::shared_ptr<Cancellation>;
inline QList<QUrl> candidates(const QUrl &origin,const QByteArray &html,const QString &owner={}) {
  QList<QUrl> result;
  static const QRegularExpression links(R"(<link\b[^>]{0,2048}>)",QRegularExpression::CaseInsensitiveOption);
  static const QRegularExpression attrs(R"ATTR(([a-zA-Z][-a-zA-Z0-9]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))ATTR");
  auto matches=links.globalMatch(QString::fromUtf8(html));
  while(matches.hasNext() && result.size()<4) {
    QHash<QString,QString> fields;
    auto attributes=attrs.globalMatch(matches.next().captured());
    while(attributes.hasNext()) {
      const auto a=attributes.next();
      const auto value=a.capturedStart(2)>=0?a.captured(2):a.capturedStart(3)>=0?a.captured(3):a.captured(4);
      fields.insert(a.captured(1).toLower(),value);
    }
    const auto rel=fields.value("rel").toLower().split(QRegularExpression(R"(\s+)"),Qt::SkipEmptyParts);
    if(!rel.contains("icon")&&!rel.contains("apple-touch-icon")&&!rel.contains("apple-touch-icon-precomposed"))continue;
    const auto target=redirect(origin,fields.value("href").toUtf8(),false,owner);
    if(!target.isEmpty() && !result.contains(target))result.append(target);
  }
  return result;
}
inline QUrl declared(const QUrl &origin,const QByteArray &html) {
  return candidates(origin,html).value(0);
}

#ifdef MYPASS_FAVICON_LOOPBACK_TEST
inline quint16 fixturePort=0;
#endif
// Pin the transport to an already validated address. TLS SNI, certificate
// validation and HTTP Host still use the original hostname. No proxy/cookies.
inline QByteArray requestBytes(QUrl url,bool html,const Cancel &cancel,QDeadlineTimer deadline,QByteArray &location) {
  if(cancel->load() || deadline.hasExpired())return {};
  const auto host=url.host(QUrl::EncodeUnicode);
#ifdef MYPASS_FAVICON_LOOPBACK_TEST
  const QHostAddress chosen(QHostAddress::LocalHost);
  url.setPort(fixturePort);
#else
  // A slow resolver must not occupy a worker after the viewport retires.
  QList<QHostAddress> ips;
  {
    QEventLoop resolving;
    QTimer timeout;
    const int lookup=QHostInfo::lookupHost(host,&resolving,[&](const QHostInfo &info){
      ips=info.addresses();
      resolving.quit();
    });
    if(lookup<0)return {};
    QObject::connect(&timeout,&QTimer::timeout,&resolving,[&]{
      if(cancel->load() || deadline.hasExpired())resolving.quit();
    });
    timeout.start(100);
    resolving.exec();
    if(ips.isEmpty())QHostInfo::abortHostLookup(lookup);
  }
  if(ips.isEmpty() || cancel->load() || deadline.hasExpired())return {};
  QHostAddress chosen=ips.first();
  for(const auto &ip:ips){
    if(!publicAddress(ip))return {};
    if(ip.protocol()==QAbstractSocket::IPv4Protocol)chosen=ip;
  }
#endif
  QNetworkAccessManager manager;
  manager.setProxy(QNetworkProxy::NoProxy);
  if(cancel->load()||deadline.hasExpired())return {};
  url.setHost(chosen.toString());
  QNetworkRequest request(url);
  request.setPeerVerifyName(host);
  request.setRawHeader("Host",host.toLatin1());
  // Let Qt negotiate and stream-decompress gzip/deflate. Apply the body
  // cap to decoded bytes as well as Qt's decompression ratio guard.
  request.setDecompressedSafetyCheckThreshold(Limit);
  request.setRawHeader("Accept",html?"text/html":"image/*");
  request.setAttribute(QNetworkRequest::Http2AllowedAttribute,false);
  request.setAttribute(QNetworkRequest::RedirectPolicyAttribute,QNetworkRequest::ManualRedirectPolicy);
  request.setAttribute(QNetworkRequest::CookieLoadControlAttribute,QNetworkRequest::Manual);
  request.setAttribute(QNetworkRequest::CookieSaveControlAttribute,QNetworkRequest::Manual);
  request.setAttribute(QNetworkRequest::AuthenticationReuseAttribute,QNetworkRequest::Manual);
  QEventLoop loop;
  auto reply=manager.get(request);
  reply->setReadBufferSize(Limit+1);
  // Read only the head of a large public landing page. A large declared
  // Content-Length must not discard an otherwise valid icon declaration.
  bool prefix=false;
  QObject::connect(reply,&QNetworkReply::readyRead,&loop,[reply,html,&prefix,&loop]{
    if(html){
      if(reply->bytesAvailable()>=Limit){prefix=true;loop.quit();}
      return;
    }
    if(reply->bytesAvailable()>Limit || reply->header(QNetworkRequest::ContentLengthHeader).toLongLong()>Limit)
      reply->abort();
  });
  QObject::connect(reply,&QNetworkReply::finished,&loop,&QEventLoop::quit);
  // The cancel token is set by the GUI immediately on visibility loss.
  // Only an in-flight bounded download owns this small timer, no idle timer.
  QTimer cancelCheck;
  QObject::connect(&cancelCheck,&QTimer::timeout,&loop,[reply,cancel,deadline]{
    if(cancel->load()||deadline.hasExpired())reply->abort();
  });
  cancelCheck.start(100);
  if(!prefix && !reply->isFinished())loop.exec();
  if(reply->error()!=QNetworkReply::NoError || cancel->load() || deadline.hasExpired())return {};
  const auto status=reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
  if(status==301 || status==302 || status==303 || status==307 || status==308){
    location=reply->rawHeader("Location");
    return {};
  }
  if(status!=200 || (!html && reply->bytesAvailable()>Limit))return {};
  const auto bytes=reply->read(Limit);
  if(prefix)reply->abort();
  return bytes;
}

template<class Get>
inline QImage discover(const QString &host,Get get) {
  QSet<QUrl> visited;
  auto load=[&](QUrl &url,bool html){
    for(int hop=0;hop<=2 && visited.size()<8 && !visited.contains(url);++hop){
      visited.insert(url);
      QByteArray location;
      auto bytes=get(url,html,location);
      if(location.isEmpty())return bytes;
      const auto next=redirect(url,location,html,host);
      if(next.isEmpty())break;
      url=next;
    }
    return QByteArray{};
  };
  QUrl page("https://"+host+"/");
  auto ico=page.resolved(QUrl("/favicon.ico"));
  auto image=decode(load(ico,false));
  if(!image.isNull())return image;
  const auto html=load(page,true);
  auto links=candidates(page,html,host);
  links.append(page.resolved(QUrl("/favicon.ico")));
  links.append(page.resolved(QUrl("/favicon.png")));
  for(auto link:links){
    image=decode(load(link,false));
    if(!image.isNull())return image;
  }
  return {};
}

inline QImage fetch(const QString &host,const Cancel &cancel) {
  const QDeadlineTimer deadline(9000);
  return discover(host,[&](const QUrl &url,bool html,QByteArray &location){
    return requestBytes(url,html,cancel,deadline,location);
  });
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

inline std::unique_ptr<QTemporaryFile> stageIcon(const QString &path,const QImage &image) {
  auto file=std::make_unique<QTemporaryFile>(QFileInfo(path).dir().filePath(".icon-XXXXXX"));
  if(!file->open()||!file->setPermissions(QFile::ReadOwner|QFile::WriteOwner)||
     !image.save(file.get(),"PNG")||!file->flush()||::fsync(file->handle())!=0)return {};
  file->close();
  return file;
}
inline bool commitIcon(QTemporaryFile &staged,const QString &path,const Cancel &cancel={}) {
  // All encoding/flush precedes this gate. Only the atomic same-directory
  // rename is serialized with exact job retirement, never image conversion.
  const auto from=QFile::encodeName(staged.fileName()),to=QFile::encodeName(path);
  auto replace=[&]{return ::rename(from.constData(),to.constData())==0;};
  return cancel?cancel->commit(replace):replace();
}
inline void store(const QString &path,const QImage &image,const Cancel &cancel={}) {
  if(cancel&&cancel->load())return;
  auto staged=stageIcon(path,image);
  if(!staged||!commitIcon(*staged,path,cancel))return;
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
    if(!image.isNull() && tree && tree->isVisible() && index.isValid() && index.model()==tree->model() &&
       index.data(Qt::UserRole+1)==id && tree->visualRect(index).intersects(tree->viewport()->rect()))
      tree->model()->setData(index,QIcon(QPixmap::fromImage(image)),Qt::DecorationRole);
  }
};

struct Loader final: QObject {
  enum Phase { DiskQueued, DiskActive, NetworkQueued, NetworkActive };
  struct Job {
    Cancel cancel;
    QList<Target> targets;
    Phase phase=DiskQueued;
    unsigned rank=0;
    QString path;
  };
  QCache<QString,Entry> memory{128};
  QHash<QString,Job> waiting;
  QSet<QString> visible;
  QThreadPool disk,network;
  int diskCount=0,networkCount=0;
  unsigned priority=0;
#ifdef MYPASS_TEST_HARNESS
  std::function<void()> syntheticMiss;
#endif
  Loader():QObject(QCoreApplication::instance()){
    disk.setMaxThreadCount(2);
    network.setMaxThreadCount(Parallel);
  }
  ~Loader() override {cancelAll();disk.waitForDone();network.waitForDone();}
  void cancelAll(){
    for(auto &job:waiting)job.cancel->store(true);
    // Scheduled workers—including cancelled ones—each return one
    // completion, preserving the physical admission counts. Do not clear
    // their pool queue and silently lose those acknowledgements.
    waiting.clear();
    visible.clear();
  }
  void clear(){cancelAll();memory.clear();}
  void beginVisible(){visible.clear();}
  void endVisible(QTreeWidget *owner){
    for(auto it=waiting.begin();it!=waiting.end();){
      auto &targets=it->targets;
      targets.removeIf([&](const Target &target){
        return !target.tree || !target.index.isValid() ||
            (target.tree==owner && !visible.contains(it.key()));
      });
      if(!targets.isEmpty()){++it;continue;}
      it->cancel->store(true);
      it=waiting.erase(it);
    }
    visible.clear();
  }
  void pause(QTreeWidget *owner){beginVisible();endVisible(owner);}
  void publish(const QString &host,const Cancel &cancel,const Entry &entry){
    auto it=waiting.find(host);
    if(cancel->load()||it==waiting.end()||it->cancel!=cancel)return;
    memory.insert(host,new Entry(entry));
    const auto targets=std::move(it->targets);
    waiting.erase(it);
    for(const auto &target:targets)target.show(entry.image);
  }
  auto next(Phase phase){
    auto selected=waiting.end();
    for(auto it=waiting.begin();it!=waiting.end();++it)
      if(it->phase==phase && (selected==waiting.end()||it->rank>selected->rank))selected=it;
    return selected;
  }
  void pump(){
    while(diskCount<disk.maxThreadCount()){
      auto it=next(DiskQueued);
      if(it==waiting.end())break;
      const auto host=it.key();const auto cancel=it->cancel;
      it->phase=DiskActive;++diskCount;
      disk.start([this,host,cancel]{
        QString path;
        Entry hit{};
        if(!cancel->load()){
          const auto root=cacheRoot();
          const auto hash=QCryptographicHash::hash(host.toLatin1(),QCryptographicHash::Sha256).toHex();
          path=root.isEmpty()?QString():root+"/"+QString::fromLatin1(hash);
          if(!cancel->load())hit=cached(path);
        }
        QMetaObject::invokeMethod(this,[this,host,cancel,path,hit]{
          --diskCount;
          auto it=waiting.find(host);
          if(!cancel->load() && it!=waiting.end() && it->cancel==cancel){
            if(!hit.image.isNull())publish(host,cancel,hit);
            else {it->phase=NetworkQueued;it->path=path;}
          }
          pump();
        },Qt::QueuedConnection);
      });
    }
    while(networkCount<Parallel){
      auto it=next(NetworkQueued);
      if(it==waiting.end())break;
      const auto host=it.key(),path=it->path;const auto cancel=it->cancel;
      it->phase=NetworkActive;++networkCount;
      network.start([this,host,cancel,path]{
        QImage image;
        if(!cancel->load()){
#ifdef MYPASS_TEST_HARNESS
          if(syntheticMiss)syntheticMiss(); // Synthetic tests never contact sites.
#else
          image=fetch(host,cancel);
#endif
        }
        if(!cancel->load() && !image.isNull() && !path.isEmpty())store(path,image,cancel);
        QMetaObject::invokeMethod(this,[this,host,cancel,image]{
          --networkCount;
          publish(host,cancel,{image,QDateTime::currentMSecsSinceEpoch()+(image.isNull()?Retry:Week)});
          pump();
        },Qt::QueuedConnection);
      });
    }
  }
  void bind(const QString &host,const Target &target){
    visible.insert(host);
    if(auto e=memory.object(host);e && e->expiry>QDateTime::currentMSecsSinceEpoch()){
      target.show(e->image);return;
    }
    if(auto it=waiting.find(host);it!=waiting.end()){
      for(const auto &pending:std::as_const(it->targets))
        if(pending.index==target.index && pending.id==target.id)return;
      it->targets.append(target);
      return;
    }
    if(waiting.size()>=Pending)return;
    const auto cancel=std::make_shared<Cancellation>();
    waiting.insert(host,{cancel,{target},DiskQueued,++priority,{}});
    pump();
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
inline void clearFavicons(QTreeWidget *owner){auto &icons=site_icons::loader();icons.pause(owner);icons.memory.clear();}
inline void pauseFavicons(QTreeWidget *owner){site_icons::loader().pause(owner);}
inline void beginVisibleFavicons(){site_icons::loader().beginVisible();}
inline void markVisibleFavicon(const QString &origin){
  const auto host=site_icons::hostname(origin);
  if(!host.isEmpty())site_icons::loader().visible.insert(host);
}
inline void endVisibleFavicons(QTreeWidget *owner){site_icons::loader().endVisible(owner);}
}
