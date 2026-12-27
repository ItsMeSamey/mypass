#define main host_main
#include "../native/open-desktop.cpp"
#undef main
#include <thread>

static void check(bool pass) { if(!pass)qFatal("host test failed"); }
int main(int argc,char **argv){
    QCoreApplication app(argc,argv);
    const QByteArray id="01234567-89ab-4def-8012-3456789abcde";
    const QByteArray wire="{\"v\":1,\"origin\":\"https://login.example.test\",\"request\":\""+id+"\"}";
    const auto request=query(wire);
    check(request.size()==3);
    check(!browser()); // The test runner is not a browser.
    for(auto site:{"http://login.example.test","https://example.test:8443","https://a@example.test",
                   "https://example.test/path","https://127.0.0.1","https://example.test."})
        check(query(QByteArray(wire).replace("https://login.example.test",site)).isEmpty());
    check(query(QByteArray(wire).replace(id,"invalid")).isEmpty());
    check(query(QByteArray(wire).replace("\"v\":1","\"v\":1,\"v\":1")).isEmpty());
    auto reply=request;
    reply["username"]="synthetic-user";
    reply["password"]="synthetic-value";
    const auto data=QJsonDocument(reply).toJson(QJsonDocument::Compact);
    check(answer(request,data+"\n")==data);
    check(answer(request,data+"\n\n")=="false");
    check(answer(request,QByteArray(data).replace(id,"other")+"\n")=="false");
    check(answer(request,QByteArray(data).replace("login.example.test","other.example.test")+"\n")=="false");
    check(answer(request,"{\"denied\":true}\n")=="false");
    int fds[2];
    check(!socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,fds));
    std::thread server([&]{
        check(line(fds[1],QDeadlineTimer(1500))==wire+"\n");
        check(write(fds[1],"READY\n",6)==6);
        check(line(fds[1],QDeadlineTimer(1500))=="OK\n");
        check(prctl(PR_GET_DUMPABLE)==0);
        check(write(fds[1],(data+"\n").constData(),data.size()+1)==data.size()+1);
    });
    check(exchange(fds[0],wire,request)==data);
    server.join();
    close(fds[0]); close(fds[1]);
    QProcess clientProcess;
    clientProcess.start(argv[1],{client});
    const quint32 length=wire.size();
    clientProcess.write(reinterpret_cast<const char*>(&length),4);
    clientProcess.write(wire);
    clientProcess.closeWriteChannel();
    check(clientProcess.waitForFinished(3000));
    const quint32 deny=5;
    check(clientProcess.readAllStandardOutput()==QByteArray(reinterpret_cast<const char*>(&deny),4)+"false");
    puts("PASS request, reply, socket handshake, untrusted parent denial");
}
