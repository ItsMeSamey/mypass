// SPDX-License-Identifier: GPL-3.0-only
// A single native message. Desktop approval is required for every login.
#include <QCoreApplication>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcess>
#include "../../desktop/qt/browser_request.hpp"
#include <QDeadlineTimer>
#include <cstdio>
#include <poll.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static constexpr auto client="chrome-extension://oheopgkmpamjmcmembcoineijcmpblhc/";

static bool browser(){
    const pid_t parent=getppid();
    const QByteArray proc="/proc/"+QByteArray::number(parent);
    struct stat owner{},running{};
    if(parent<=1||stat(proc,&owner)||owner.st_uid!=geteuid()||stat(proc+"/exe",&running)
       ||running.st_uid||!S_ISREG(running.st_mode)||(running.st_mode&0022))return false;
    for(auto path:{"/usr/lib/chromium/chromium","/opt/google/chrome/chrome",
                   "/opt/brave.com/brave/brave","/opt/brave-bin/brave"}){
        struct stat expected{};
        if(!lstat(path,&expected)&&expected.st_dev==running.st_dev&&expected.st_ino==running.st_ino)
            return getppid()==parent;
    }
    return false;
}

static QJsonObject query(const QByteArray &bytes){
    const auto obj=QJsonDocument::fromJson(bytes).object();
    if(obj["v"].toInt()==2)return mp::BrowserPasskeyRequest::parse(bytes)?obj:QJsonObject{};
    if(bytes.count(',')!=2||!mp::BrowserRequest::parse(bytes))return {};
    return obj;
}

static QByteArray answer(const QJsonObject &request,const QByteArray &bytes){
    if(bytes.size()>16384||bytes.count('\n')!=1||!bytes.endsWith('\n'))return "false";
    const auto result=QJsonDocument::fromJson(bytes).object();
    if(result.size()!=5)return "false";
    if(request["v"].toInt()==2){
        for(auto key:{"v","request","origin","rpId"})if(request[key]!=result[key])return "false";
        const auto expected=mp::BrowserPasskeyRequest::parse(QJsonDocument(request).toJson(QJsonDocument::Compact));
        if(!expected)return "false";
        if(result["status"]=="unavailable"||result["status"]=="denied")
            return QJsonDocument(result).toJson(QJsonDocument::Compact);
        if(!result["assertion"].isObject()||!mp::validPasskeyAssertion(*expected,result["assertion"].toObject()))return "false";
        return QJsonDocument(result).toJson(QJsonDocument::Compact);
    }
    for(auto key:{"v","request","origin"})if(request[key]!=result[key])return "false";
    for(auto key:{"username","password"}){
        const auto value=result[key].toString();
        if(value.isEmpty()||value.contains(QChar::Null)||value.contains('\r')||value.contains('\n'))return "false";
    }
    return QJsonDocument(result).toJson(QJsonDocument::Compact);
}

static bool launch(){
    QProcess child;
    child.setWorkingDirectory("/");
    child.setProgram("/usr/bin/mypass");
    child.setStandardErrorFile(QProcess::nullDevice());
    child.setStandardInputFile(QProcess::nullDevice());
    child.setStandardOutputFile(QProcess::nullDevice());
    return child.startDetached();
}

static QByteArray line(int fd,QDeadlineTimer deadline){
    QByteArray data;
    while(!deadline.hasExpired()&&data.size()<16384){
        pollfd channel{fd,POLLIN,0};
        if(poll(&channel,1,deadline.remainingTime())<=0)return {};
        char buf[1024];
        auto n=read(fd,buf,sizeof buf);
        if(n<=0)return {};
        data.append(buf,n);
        if(data.contains('\n'))return data;
    }
    return {};
}

static bool sendAll(int fd,const QByteArray &message,QDeadlineTimer deadline){
    qsizetype at=0;
    while(at<message.size()&&!deadline.hasExpired()){
        const auto n=send(fd,message.constData()+at,size_t(message.size()-at),MSG_NOSIGNAL);
        if(n>0){at+=n;continue;}
        if(n<0&&(errno==EAGAIN||errno==EWOULDBLOCK||errno==EINTR)){
            pollfd channel{fd,POLLOUT,0};if(poll(&channel,1,deadline.remainingTime())>0)continue;
        }
        return false;
    }
    return at==message.size();
}

static QByteArray exchange(int fd,const QByteArray &bytes,const QJsonObject &request){
    ucred peer{};
    socklen_t n=sizeof peer;
    if(getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&n)||n!=sizeof peer||peer.uid!=geteuid())return "false";
    const auto msg=bytes+"\n";
    if(!sendAll(fd,msg,QDeadlineTimer(3000))||line(fd,QDeadlineTimer(3000))!="READY\n")return "false";
    // Let the server inspect the host executable before denying process inspection.
    if(prctl(PR_SET_DUMPABLE,0L)||send(fd,"OK\n",3,MSG_NOSIGNAL)!=3)return "false";
    return answer(request,line(fd,QDeadlineTimer(75000)));
}

static QByteArray dispatch(const QByteArray &bytes){
    if(bytes=="\"open-desktop\"")return launch()?"true":"false";
    const auto request=query(bytes);
    if(request.isEmpty()||!browser()||(request["v"].toInt()!=2&&bytes.size()>512))return "false";
    const auto dir=qgetenv("XDG_RUNTIME_DIR");
    const auto path=dir+(request["v"].toInt()==2?"/mypass-passkey-v2.socket":"/mypass-fill-v1.socket");
    sockaddr_un addr{};
    struct stat info{};
    if(!dir.startsWith('/')||lstat(dir,&info)||!S_ISDIR(info.st_mode)||info.st_uid!=geteuid()||
       (info.st_mode&0077)||size_t(path.size())>=sizeof addr.sun_path)return "false";
    addr.sun_family=AF_UNIX;
    memcpy(addr.sun_path,path.data(),path.size());
    QDeadlineTimer deadline(5000);
    bool started=false;
    while(!deadline.hasExpired()){
        if(lstat(path,&info)){
            if(errno!=ENOENT||(!started&&!launch()))return "false";
            started=true;
            usleep(100000);
            continue;
        }
        if(!S_ISSOCK(info.st_mode)||info.st_uid!=geteuid())return "false";
        const int fd=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
        if(fd<0)return "false";
        const bool connected=connect(fd,reinterpret_cast<sockaddr*>(&addr),sizeof addr)==0;
        auto result=connected?exchange(fd,bytes,request):QByteArray("false");
        close(fd);
        return browser()?result:QByteArray("false");
    }
    return "false";
}

int main(int argc,char **argv){
    if(argc!=2||QByteArray(argv[1])!=client)return 1;
    QCoreApplication app(argc,argv);
    quint32 n=0;
    if(fread(&n,sizeof n,1,stdin)!=1||!n||n>65536)return 1;
    QByteArray bytes(n,Qt::Uninitialized);
    if(fread(bytes.data(),1,n,stdin)!=n)return 1;
    auto response=dispatch(bytes);
    n=response.size();
    return fwrite(&n,sizeof n,1,stdout)!=1||fwrite(response.data(),1,n,stdout)!=n||fflush(stdout);
}
