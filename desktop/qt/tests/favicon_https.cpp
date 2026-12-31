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
