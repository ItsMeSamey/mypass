// SPDX-License-Identifier: MIT
// Compile standalone and run via favicon_https.py, with a temporary test CA.
#define MYPASS_FAVICON_LOOPBACK_TEST
#include "../favicon.hpp"
#include <QApplication>
#define CHECK(x) do { if(!(x))qFatal("favicon fixture failed at %d",__LINE__); } while(false)
int main(int argc,char **argv){
    QApplication app(argc,argv);
    using namespace mp::site_icons;
    CHECK(argc==3 && app.platformName()=="offscreen");
    fixturePort=QByteArray(argv[1]).toUShort();
    CHECK(fixturePort);
    auto config=QSslConfiguration::defaultConfiguration();
    const auto ca=QSslCertificate::fromPath(QString::fromLocal8Bit(argv[2]));
    CHECK(ca.size()==1);
    config.setCaCertificates(ca);
    QSslConfiguration::setDefaultConfiguration(config);
    QTemporaryDir dir;
    CHECK(dir.isValid() && qputenv("XDG_CACHE_HOME",QFile::encodeName(dir.path())));
    QTreeWidget tree;
    tree.resize(320,240);tree.show();
    auto item=new QTreeWidgetItem(&tree);
    item->setData(0,Qt::UserRole+1,"synthetic");
    app.processEvents();
    auto &icons=loader();
    // Maintained PSL treats private hosting suffixes as tenant boundaries.
    const QUrl subdomain("https://account.example.org/favicon.ico");
    CHECK(redirect(subdomain,"https://example.org/",true)==QUrl("https://example.org/"));
    CHECK(redirect(subdomain,"https://www.example.org/mark.png")==QUrl("https://www.example.org/mark.png"));
    CHECK(redirect(subdomain,"https://unrelated.example.org/mark.png").isEmpty());
    const QUrl tenant("https://one.github.io/favicon.ico");
    CHECK(redirect(tenant,"https://two.github.io/mark.png").isEmpty());
    CHECK(redirect(tenant,"https://github.io/mark.png").isEmpty());
    CHECK(mp::site_domain::registrable("login.example.co.uk")=="example.co.uk");
    CHECK(mp::site_domain::registrable("co.uk").isEmpty());
    int publicSuffixRequests=0;
    CHECK(discover("co.uk",[&](const QUrl &,bool,QByteArray &){++publicSuffixRequests;return QByteArray{};}).isNull());
    CHECK(publicSuffixRequests==0);
    auto idle=[&]{
        QDeadlineTimer limit(12000);
        while(!icons.waiting.isEmpty()&&!limit.hasExpired()){
            app.processEvents();
            QThread::msleep(2);
        }
        CHECK(icons.waiting.isEmpty());
    };
    const QString origins="android://invalid\nhttps://example.org/private?q=hidden\nhttps://other.org/";
    for(int i=0;i<3;++i){
        item->setIcon(0,{});
        if(i==2)icons.memory.clear();
        mp::favicon(&tree,item,origins);
        mp::favicon(&tree,item,"example.org");
        if(i==0)CHECK(item->icon(0).isNull() && icons.waiting.size()==1);
        idle();
        CHECK(!item->icon(0).isNull());
        CHECK(item->icon(0).pixmap(16,16).toImage().pixelColor(4,4)==QColor(Qt::green));
    }
    item->setIcon(0,{});
    mp::favicon(&tree,item,"account.example.org");
    idle();
    CHECK(!item->icon(0).isNull());
    CHECK(item->icon(0).pixmap(16,16).toImage().pixelColor(4,4)==QColor(Qt::green));
    item->setIcon(0,{});
    mp::favicon(&tree,item,"touch.example.org");
    idle();
    CHECK(!item->icon(0).isNull());
    CHECK(item->icon(0).pixmap(16,16).toImage().pixelColor(4,4)==QColor(Qt::green));
    mp::favicon(&tree,item,"miss.example.org");
    idle();
    auto entry=icons.memory.object("miss.example.org");
    CHECK(entry && entry->image.isNull() && entry->expiry<=QDateTime::currentMSecsSinceEpoch()+Retry);
    mp::favicon(&tree,item,"miss.example.org");
    CHECK(icons.waiting.isEmpty());
    entry->expiry=0;
    mp::favicon(&tree,item,"miss.example.org");
    CHECK(!icons.waiting.isEmpty());
    idle();
    // Revalidate an actual 8-day-old PNG through the same real HTTPS route.
    // First attempt is a transient miss, second returns equal pixels, third
    // differs. The private cache is the only filesystem involved.
    const QString refreshHost="refresh.example.org";
    const QString path=cacheRoot()+"/"+QString::fromLatin1(
        QCryptographicHash::hash(refreshHost.toLatin1(),QCryptographicHash::Sha256).toHex());
    auto clockNow=[] {return QDateTime::currentMSecsSinceEpoch();};
    auto age=[&](const QString &name,qint64 ageMs){
        QFile file(name);
        CHECK(file.open(QIODevice::ReadOnly));
        CHECK(file.setFileTime(QDateTime::fromMSecsSinceEpoch(clockNow()-ageMs),QFileDevice::FileModificationTime));
    };
    auto bytes=[](const QString &name){
        QFile file(name);CHECK(file.open(QIODevice::ReadOnly));return file.readAll();
    };
    auto stamp=[](const QString &name){
        struct stat st{};CHECK(!::lstat(QFile::encodeName(name).constData(),&st));return st;
    };
    auto green=[&]{return !item->icon(0).isNull() && item->icon(0).pixmap(16,16).toImage().pixelColor(4,4)==QColor(Qt::green);};
    auto drive=[&](auto predicate){
        QDeadlineTimer limit(3000);
        while(!predicate()&&!limit.hasExpired()){app.processEvents();QThread::msleep(2);}
        CHECK(predicate());
    };
    QImage seed(16,16,QImage::Format_ARGB32);seed.fill(Qt::green);
    store(path,seed);age(path,Week+24*60*60*1000);
    const auto original=stamp(path);const auto originalBytes=bytes(path);
    CHECK(!cached(path).image.isNull() && cached(path).expiry<clockNow() && cached(path).validUntil>clockNow());
    item->setIcon(0,{});
    mp::favicon(&tree,item,refreshHost);
    drive([&]{return green() && icons.waiting.contains(refreshHost);});
    idle();
    CHECK(green() && sameGeneration(original,stamp(path)) && bytes(path)==originalBytes);
    entry=icons.memory.object(refreshHost);
    CHECK(entry && !entry->image.isNull() && entry->expiry>clockNow() && entry->expiry<=clockNow()+Retry);
    item->setIcon(0,{});
    mp::favicon(&tree,item,refreshHost);
    CHECK(green() && icons.waiting.isEmpty()); // no second request within retry
    entry->expiry=0; // no wall-clock wait for the deterministic retry
    item->setIcon(0,{});
    mp::favicon(&tree,item,refreshHost);
    CHECK(green() && icons.waiting.contains(refreshHost));
    idle();
    const auto renewed=stamp(path);
    CHECK(green() && renewed.st_ino==original.st_ino && renewed.st_dev==original.st_dev &&
          renewed.st_mtim.tv_sec>original.st_mtim.tv_sec && bytes(path)==originalBytes);
    CHECK(cached(path).expiry>clockNow()+Week-5000);
    age(path,Week+24*60*60*1000);icons.memory.clear();
    item->setIcon(0,{});
    mp::favicon(&tree,item,refreshHost);
    idle();
    CHECK(item->icon(0).pixmap(16,16).toImage().pixelColor(4,4)==QColor(Qt::blue));
    CHECK(stamp(path).st_ino!=renewed.st_ino && bytes(path)!=originalBytes);
    CHECK(cached(path).image.pixelColor(4,4)==QColor(Qt::blue));

    const QString other=cacheRoot()+"/synthetic-age-check";
    store(other,seed);age(other,MaxAge+1000);
    CHECK(cached(other).image.isNull());
    age(other,-Week);CHECK(cached(other).image.isNull());
    age(other,0);const auto expected=readCache(other).stamp;
    auto cancelled=std::make_shared<Cancellation>();cancelled->store(true);
    CHECK(!refreshTimestamp(other,expected,cancelled) && sameGeneration(expected,stamp(other)));
    QImage red(16,16,QImage::Format_ARGB32);red.fill(Qt::red);store(other,red);
    auto replacement=stamp(other);
    CHECK(!refreshTimestamp(other,expected,std::make_shared<Cancellation>()) &&
          sameGeneration(replacement,stamp(other)));
    const QString symlink=cacheRoot()+"/synthetic-symlink";
    CHECK(QFile::link(other,symlink) && QFileInfo(symlink).isSymLink());
    CHECK(cached(symlink).image.isNull() && !refreshTimestamp(symlink,replacement,{}) &&
          sameGeneration(replacement,stamp(other)));
    const QString corrupt=cacheRoot()+"/synthetic-corrupt";
    { QFile file(corrupt);CHECK(file.open(QIODevice::WriteOnly)&&file.write("not PNG")==7); }
    CHECK(cached(corrupt).image.isNull());
    qInfo()<<"PASS stale immediate, bounded retry, equal-pixels inode/bytes preservation, changed atomic, age/symlink/cancel/generation";
    // Model notifications are synchronous and can clear the cache/retire a
    // viewport from within the first icon's actual setData(). The siblings
    // must not receive retired results and no pending refresh may start.
    const QString retiredHost="retired.example.org";
    const QString retiredPath=cacheRoot()+"/"+QString::fromLatin1(
        QCryptographicHash::hash(retiredHost.toLatin1(),QCryptographicHash::Sha256).toHex());
    store(retiredPath,seed);age(retiredPath,Week+24*60*60*1000);
    auto sibling=new QTreeWidgetItem(&tree);sibling->setData(0,Qt::UserRole+1,"sibling");
    app.processEvents();
    for(bool stale:{true,false}){
        icons.clear();item->setIcon(0,{});sibling->setIcon(0,{});
        age(retiredPath,stale?Week+24*60*60*1000:0);
        int notices=0;Cancel retired;
        const auto connection=QObject::connect(tree.model(),&QAbstractItemModel::dataChanged,&tree,
            [&](const QModelIndex &,const QModelIndex &,const QList<int>&roles){
                if(!roles.isEmpty()&&!roles.contains(Qt::DecorationRole))return;
                ++notices;
                auto it=icons.waiting.find(retiredHost);
                CHECK(it!=icons.waiting.end());
                retired=it->cancel;
                if(stale)CHECK(it->phase==Loader::NetworkQueued);
                icons.clear(); // exact production cancellation/clear path
            },Qt::DirectConnection);
        mp::favicon(&tree,item,retiredHost);mp::favicon(&tree,sibling,retiredHost);
        drive([&]{return notices==1 && retired && retired->load() &&
            icons.waiting.isEmpty() && icons.diskCount==0 && icons.networkCount==0;});
        QObject::disconnect(connection);
        CHECK(!icons.memory.object(retiredHost) && !item->icon(0).isNull() && sibling->icon(0).isNull());
    }
    // Same actual synchronous signal during memory-hit paint clears QCache
    // and both owner/visibility generations. No stale pointer or requeue.
    icons.clear();item->setIcon(0,{});
    mp::favicon(&tree,item,retiredHost);idle();
    entry=icons.memory.object(retiredHost);CHECK(entry && !entry->image.isNull());
    entry->expiry=0;
    item->setIcon(0,{});int memorySignals=0;
    const auto memoryConnection=QObject::connect(tree.model(),&QAbstractItemModel::dataChanged,&tree,
        [&](const QModelIndex &,const QModelIndex &,const QList<int>&roles){
            if(!roles.isEmpty()&&!roles.contains(Qt::DecorationRole))return;
            ++memorySignals;icons.pause(&tree);icons.clear();
        },Qt::DirectConnection);
    mp::favicon(&tree,item,retiredHost);
    QObject::disconnect(memoryConnection);
    CHECK(memorySignals==1 && icons.waiting.isEmpty() && icons.diskCount==0 &&
          icons.networkCount==0 && !icons.memory.object(retiredHost));
    qInfo()<<"PASS real reentrant dataChanged stale/fresh disk and stale memory cancellation, sibling and queue retirement";
    for(auto format:{"JPEG","WEBP","ICO"}){
        QImage sample(32,32,QImage::Format_ARGB32);
        sample.fill(Qt::green);
        QBuffer b;
        CHECK(b.open(QIODevice::WriteOnly));
        if(sample.save(&b,format)){
            CHECK(!decode(b.data()).isNull());
            qInfo()<<"decoded"<<format;
        }
    }
    qInfo()<<"PASS rendered icon, memory and disk cache, negative expiry and retry";
}
