// SPDX-License-Identifier: MIT
#pragma once
#include <QtCore>
#include <QLocalServer>
#include <QLocalSocket>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <cerrno>

namespace mp {
class Window;
class VaultShell;
namespace ssh_agent {
constexpr int MaxFrame=256*1024;
inline QByteArray number(quint32 n) {
    char b[4]; qToBigEndian(n,b); return QByteArray(b,4);
}
inline QByteArray field(const QByteArray &s) { return number(s.size())+s; }
struct Reader {
    QByteArrayView bytes;
    bool take(QByteArray &out,quint32 limit) {
        if(bytes.size()<4)return false;
        const auto n=qFromBigEndian<quint32>(bytes.data());
        if(!n||n>limit||n>bytes.size()-4)return false;
        out=QByteArray(bytes.data()+4,n);
        bytes=bytes.sliced(4+n);
        return true;
    }
};
inline QByteArray algorithm(const QByteArray &key) {
    Reader r{key};
    QByteArray name,a,b;
    if(!r.take(name,32)||!r.take(a,2049))return {};
    if(name=="ssh-ed25519" && a.size()==32 && r.bytes.isEmpty())return name;
    auto positive=[](const QByteArray &s){
        return !(s[0]&128) && (s[0]!=0 || (s.size()>1 && (s[1]&128)));
    };
    if(name=="ssh-rsa" && positive(a) && r.take(b,2049) && positive(b) && r.bytes.isEmpty())return name;
    return {};
}
inline QByteArray identities(const QByteArray &json) {
    if(json.size()>2*MaxFrame)return {};
    const auto doc=QJsonDocument::fromJson(json);
    if(!doc.isArray()||doc.array().size()>1024)return {};
    const auto rows=doc.array();
    QByteArray result=QByteArray(1,12)+number(rows.size());
    for(const auto &row:rows){
        auto obj=row.toObject();
        auto ref=obj.value("ref").toString().toLatin1();
        auto encoded=obj.value("key").toString().toLatin1();
        if(ref.size()!=64 || QByteArray::fromHex(ref).toHex()!=ref || encoded.size()>8192)return {};
        const auto key=QByteArray::fromBase64(encoded,QByteArray::AbortOnBase64DecodingErrors);
        if(key.toBase64()!=encoded || algorithm(key).isEmpty())return {};
        result+=field(key)+number(0);
        if(result.size()>MaxFrame)return {};
    }
    return result;
}
template<class Shell,class Client>
class Server final : public QObject {
    Shell &shell;
    QLockFile lock;
    QLocalServer server;
    QPointer<QLocalSocket> peer;
    QPointer<Client> offered;
    QTimer timer;
    qint64 pid=0;
    quint64 serial=0;
    bool waiting=false;
    QByteArray expected;
    void drop(){
        ++serial;
        timer.stop();
        waiting=false;
        auto w=offered;
        offered.clear();
        if(auto s=peer.data()){
            peer.clear();
            s->disconnect(this);
            s->abort();
            s->deleteLater();
        }
        if(w)w->finishSsh(nullptr);
    }
    void respond(QByteArray result={}){
        if(!peer)return;
        if(result.isEmpty())result=QByteArray(1,5);
        if(peer->bytesToWrite()>MaxFrame || peer->write(field(result))!=result.size()+4)return drop();
        timer.start(60000);
    }
    void complete(quint64 id,const QByteArray *payload){
        if(id!=serial || !waiting)return;
        waiting=false;
        const bool current=offered && shell.sshWindow()==offered.data();
        offered.clear();
        if(!current || !payload)return respond();
        if(expected.isEmpty())return respond(identities(*payload));
        Reader r{*payload};
        QByteArray name,sig;
        if(!r.take(name,32)||name!=expected||!r.take(sig,2048)||!r.bytes.isEmpty()||
           (name=="ssh-ed25519" && sig.size()!=64))return respond();
        respond(QByteArray(1,14)+field(*payload));
    }
    void read(){
        if(!peer)return;
        if(waiting)return drop();
        if(peer->bytesAvailable()<4)return;
        const auto head=peer->peek(4);
        if(head.size()!=4)return drop();
        const auto size=qFromBigEndian<quint32>(head.constData());
        if(!size || size>MaxFrame || peer->bytesAvailable()>size+4)return drop();
        if(peer->bytesAvailable()<size+4)return;
        const auto frame=peer->read(size+4);
        if(frame.size()!=size+4)return drop();
        QByteArray key,data;
        quint32 flags=0;
        expected.clear();
        if(frame[4]==13){
            Reader r{QByteArrayView(frame).sliced(5)};
            if(!r.take(key,8192)||!r.take(data,MaxFrame)||r.bytes.size()!=4)return respond();
            flags=qFromBigEndian<quint32>(r.bytes.data());
            const auto algo=algorithm(key);
            if(algo=="ssh-ed25519" && !flags)expected=algo;
            else if(algo=="ssh-rsa" && (flags==2||flags==4))expected=flags==2?"rsa-sha2-256":"rsa-sha2-512";
            else return respond();
        }else if(frame[4]!=11||size!=1)return respond();
        auto w=shell.sshWindow();
        if(!w)return respond();
        offered=w;
        waiting=true;
        timer.start(60000);
        const auto id=++serial;
        QPointer<Server> self(this);
        if(!w->offerSsh(key,data,flags,pid,[self,id](const QByteArray *payload){
            if(self)self->complete(id,payload);
        }) && self)self->complete(id,nullptr);
    }
    void accept(){
        while(server.hasPendingConnections()){
            auto s=server.nextPendingConnection();
            ucred cred{};
            socklen_t len=sizeof(cred);
            if(peer || getsockopt(s->socketDescriptor(),SOL_SOCKET,SO_PEERCRED,&cred,&len) ||
               len!=sizeof(cred)||cred.uid!=geteuid()||cred.pid<=0||!shell.sshWindow()){
                s->abort();s->deleteLater();continue;
            }
            peer=s;
            pid=cred.pid;
            s->setReadBufferSize(MaxFrame+5);
            connect(s,&QLocalSocket::disconnected,this,[this]{drop();});
            connect(s,&QLocalSocket::readyRead,this,[this]{read();});
            timer.start(5000);
            if(s->bytesAvailable())read();
        }
    }
public:
    explicit Server(Shell &owner):shell(owner),lock(qEnvironmentVariable("XDG_RUNTIME_DIR")+"/mypass-ssh-agent.lock"){
        const auto dir=qgetenv("XDG_RUNTIME_DIR");
        const auto path=dir+"/mypass-ssh-agent.socket";
        struct stat st{};
        if(!dir.startsWith('/') || lstat(dir.constData(),&st) || !S_ISDIR(st.st_mode) ||
           st.st_uid!=geteuid() || (st.st_mode&077) || QFile::encodeName(QFile::decodeName(path))!=path ||
           !lock.tryLock(0))return;
        if(!lstat(path.constData(),&st)){
            if(!S_ISSOCK(st.st_mode)||st.st_uid!=geteuid()||unlink(path.constData()))return;
        }else if(errno!=ENOENT)return;
        server.setSocketOptions(QLocalServer::UserAccessOption);
        timer.setSingleShot(true);
        connect(&timer,&QTimer::timeout,this,[this]{drop();});
        connect(&server,&QLocalServer::newConnection,this,[this]{accept();});
        server.listen(QFile::decodeName(path));
    }
    void revokeConnections(){drop();}
    void shutdown(){server.close();drop();if(lock.isLocked())lock.unlock();}
    ~Server() override {shutdown();}
};
}
using SshServer=ssh_agent::Server<VaultShell,Window>;
}
