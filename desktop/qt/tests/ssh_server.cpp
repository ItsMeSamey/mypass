// SPDX-License-Identifier: MIT
#include "../ssh_server.hpp"
#include <functional>
using namespace mp::ssh_agent;
#define CHECK(x) do {if(!(x))qFatal("SSH fixture line %d",__LINE__);}while(false)
struct Client : QObject {
    QByteArray key=field("ssh-ed25519")+field(QByteArray(32,'a'));
    QByteArray signature=field("ssh-ed25519")+field(QByteArray(64,'s'));
    int offers=0,cancels=0;
    std::function<void(const QByteArray*)> pending;
    bool offerSsh(const QByteArray &pub,const QByteArray &data,quint32 flags,qint64 pid,
                  std::function<void(const QByteArray*)> reply){
        CHECK(pid==getpid());
        ++offers;
        if(pub.isEmpty()){
            QByteArray json="[{\"ref\":\""+QByteArray(64,'a')+"\",\"key\":\""+key.toBase64()+"\"}]";
            reply(&json);
        }else if(data=="wait")pending=reply;
        else if(pub==key&&!flags)reply(&signature);
        else if(flags==2 || flags==4){
            QByteArray blob=field(flags==2?"rsa-sha2-256":"rsa-sha2-512")+field(QByteArray(256,'r'));
            reply(&blob);
        }else return false;
        return true;
    }
    void finishSsh(const QByteArray*){++cancels;pending=nullptr;}
};
struct Shell {
    Client client;
    Client *sshWindow(){return &client;}
};
int main(int argc,char **argv){
    QCoreApplication app(argc,argv);
    QTemporaryDir dir;
    CHECK(dir.isValid() && qputenv("XDG_RUNTIME_DIR",QFile::encodeName(dir.path())));
    auto path=dir.filePath("mypass-ssh-agent.socket");
    Shell shell;
    auto &w=shell.client;
    Server<Shell,Client> agent(shell);
    QLocalSocket s;
    auto wait=[](auto done){
        QDeadlineTimer deadline(2000);
        while(!done()&&!deadline.hasExpired())QCoreApplication::processEvents(QEventLoop::AllEvents,5);
        CHECK(done());
    };
    s.connectToServer(path);
    wait([&]{return s.state()==QLocalSocket::ConnectedState;});
    auto check=[&](QByteArray request,QByteArray reply){
        s.write(field(request));
        wait([&]{return s.bytesAvailable()>=reply.size()+4;});
        CHECK(s.readAll()==field(reply));
    };
    auto sign=[](QByteArray key,int flags,QByteArray data="fixture"){
        return QByteArray(1,13)+field(key)+field(data)+number(flags);
    };
    const QByteArray fail(1,5);
    check(QByteArray(1,11),QByteArray(1,12)+number(1)+field(w.key)+number(0));
    check(QByteArray(1,27),fail);
    check(sign(w.key,2),fail);
    check(sign(w.key,0)+"x",fail);
    const auto rsa=field("ssh-rsa")+field(QByteArray::fromHex("010001"))+field(QByteArray(256,'b'));
    check(sign(rsa,0),fail);
    CHECK(w.offers==1);
    check(sign(w.key,0),QByteArray(1,14)+field(w.signature));
    for(int f:{2,4})check(sign(rsa,f),QByteArray(1,14)+field(field(f==2?"rsa-sha2-256":"rsa-sha2-512")+field(QByteArray(256,'r'))));
    s.write(field(sign(w.key,0,"wait")));
    wait([&]{return bool(w.pending);});
    auto late=w.pending;
    agent.revokeConnections();
    late(&w.signature);
    wait([&]{return s.state()==QLocalSocket::UnconnectedState;});
    CHECK(w.cancels==1 && !s.bytesAvailable());
    agent.shutdown();
    CHECK(!QFile::exists(path));
}
