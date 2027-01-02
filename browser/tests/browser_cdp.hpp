#pragma once
// Private browser-owned synthetic fixture. Never attach to an existing browser.
#include <QCoreApplication>
#include <QByteArray>
#include <QFile>
#include <QDir>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonValue>
#include <QUrl>
#include <QUrlQuery>
#include <QHash>
#include <QSet>
#include <QStringList>
#include <QElapsedTimer>
#include <QThread>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <poll.h>
#include <stdexcept>
#include <sys/wait.h>
#include <unistd.h>

static void require(bool x,const char* m){if(!x)throw std::runtime_error(m);}
static QByteArray readFile(const QString& p){QFile f(p);require(f.open(QIODevice::ReadOnly),"input missing");auto b=f.readAll();require(!b.isEmpty()&&b.size()<4*1024*1024,"input bound");return b;}
static void writeFile(const QString& p,const QByteArray& b){QFile f(p);require(f.open(QIODevice::WriteOnly|QIODevice::NewOnly),"output exists/fails");require(f.write(b)==b.size()&&f.flush()&&::fsync(f.handle())==0,"output durability");}
static QString quote(const QString& s){auto b=QJsonDocument(QJsonArray{s}).toJson(QJsonDocument::Compact);return QString::fromUtf8(b.mid(1,b.size()-2));}
struct Browser {
  pid_t pid=-1; int tx=-1,rx=-1; QByteArray buf; int next=0;
  QHash<int,QJsonObject> replies; QHash<QString,QString> targets; QSet<int> fulfill; int served=0,unexpected=0; QJsonArray routeEvents;
  QString contextSession;QJsonArray contexts;QHash<QString,QString> pinnedContexts;
  QString source,out; QHash<QString,QByteArray> assets;
  const QString extension;const QHash<QString,QByteArray> nativeRoutes;
  Browser(const QString& browser,const QString& src,const QString& output,const QString& profile,
          const QString& realExtension={},const QHash<QString,QByteArray>& ceremonyRoutes={}):source(src),out(output),extension(realExtension),nativeRoutes(ceremonyRoutes){
    require(extension.isEmpty()==nativeRoutes.isEmpty(),"matching private extension/route mode");
    require(QDir(profile).exists()&&QDir(profile).entryList(QDir::AllEntries|QDir::NoDotAndDotDot).isEmpty(),"fresh private profile");
    for(const auto& name:QStringList{"popup.html","popup.css","popup.mjs","fill.mjs","login-fields.js","generate.mjs","generator-settings.mjs","vault-list.mjs","launch.mjs","mypass-32.png"})assets.insert(name,readFile(source+"/"+name));
    int a[2],b[2]; require(::pipe2(a,O_CLOEXEC)==0&&::pipe2(b,O_CLOEXEC)==0,"private pipes");
    int childIn=::fcntl(a[0],F_DUPFD_CLOEXEC,10),childOut=::fcntl(b[1],F_DUPFD_CLOEXEC,10);
    require(childIn>=10&&childOut>=10,"private fd duplication");
    ::close(a[0]);::close(b[1]);tx=a[1];rx=b[0];
    auto exe=QFile::encodeName(browser), dir=QFile::encodeName(profile),log=QFile::encodeName(out+"/browser.stderr");
    QByteArray profileArg="--user-data-dir="+dir;
    const QByteArray extensionOnly="--disable-extensions-except="+QFile::encodeName(extension),extensionLoad="--load-extension="+QFile::encodeName(extension);
    pid=::fork();require(pid>=0,"browser fork");
    if(pid==0){
      if(::setpgid(0,0)!=0||::dup2(childIn,3)!=3||::dup2(childOut,4)!=4)_exit(125);
      int err=::open(log.constData(),O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0600);if(err<0||::dup2(err,2)!=2)_exit(125);
      ::close(err);::close(childIn);::close(childOut); if(tx!=3&&tx!=4)::close(tx);if(rx!=3&&rx!=4)::close(rx);
      // Real sandbox stays enabled. A fresh test profile only, no user data.
      if(!extension.isEmpty())::execl(exe.constData(),exe.constData(),"--headless=new","--disable-gpu","--disable-background-networking","--disable-component-update","--no-first-run","--no-default-browser-check","--disable-sync","--no-proxy-server",profileArg.constData(),extensionOnly.constData(),extensionLoad.constData(),"--host-resolver-rules=MAP * ~NOTFOUND","--remote-debugging-pipe","about:blank",static_cast<char*>(nullptr));
      else ::execl(exe.constData(),exe.constData(),"--headless=new","--disable-gpu","--disable-background-networking","--disable-component-update","--no-first-run","--no-default-browser-check",profileArg.constData(),"--remote-debugging-pipe","about:blank",static_cast<char*>(nullptr));_exit(127);
    }
    ::close(childIn);::close(childOut);
  }
  ~Browser(){
    if(tx>=0)::close(tx);
    if(rx>=0)::close(rx);
    if(pid>0){int status=0;pid_t r=::waitpid(pid,&status,WNOHANG);if(r==0){::kill(-pid,SIGTERM);for(int i=0;i<30;++i){QThread::msleep(100);r=::waitpid(pid,&status,WNOHANG);if(r!=0)break;}if(r==0){::kill(-pid,SIGKILL);while(::waitpid(pid,&status,0)<0&&errno==EINTR){}}}}
  }
  void sendBytes(const QByteArray& b){qsizetype n=0;while(n<b.size()){auto k=::write(tx,b.constData()+n,size_t(b.size()-n));if(k<0&&errno==EINTR)continue;require(k>0,"CDP pipe write");n+=k;}}
  int send(const QString& method,const QJsonObject& params={},const QString& session={}){
    QJsonObject m{{"id",++next},{"method",method},{"params",params}};if(!session.isEmpty())m["sessionId"]=session;
    auto b=QJsonDocument(m).toJson(QJsonDocument::Compact);b.append('\0');sendBytes(b);return next;
  }
  QJsonObject message(int ms){
    QElapsedTimer t;t.start();
    while(true){auto n=buf.indexOf('\0');if(n>=0){auto b=buf.left(n);buf.remove(0,n+1);QJsonParseError e;auto d=QJsonDocument::fromJson(b,&e);require(e.error==QJsonParseError::NoError&&d.isObject(),"CDP JSON");return d.object();}
      require(buf.size()<16*1024*1024,"CDP buffer limit");int left=ms-int(t.elapsed());require(left>0,"CDP timed out");pollfd p{rx,POLLIN,0};int r=::poll(&p,1,left);if(r<0&&errno==EINTR)continue;if(r==0)throw std::runtime_error("CDP event timeout");require(r>0&&(p.revents&POLLIN),"CDP pipe closed");char data[8192];auto got=::read(rx,data,sizeof(data));if(got<0&&errno==EINTR)continue;require(got>0,"CDP read failed");buf.append(data,got);
    }
  }
  void intercept(const QJsonObject& m){
    auto p=m.value("params").toObject();auto req=p.value("request").toObject();QUrl url(req.value("url").toString());QString host=url.host(),name=url.path().mid(1),type;QByteArray data;
    const bool exactGet=req.value("method")=="GET"&&url.isValid()&&url.scheme()=="https"&&url.port(-1)==-1&&url.userInfo().isEmpty()&&!url.hasFragment();
    const bool synthetic=extension.isEmpty()?(host=="popup.test"||host=="login.example.test"):(host=="browser-enroll.test"||host=="foreign.test");
    if(!extension.isEmpty()){
      if(exactGet&&synthetic&&!url.hasQuery()&&nativeRoutes.contains(host+url.path())){data=nativeRoutes.value(host+url.path());type=url.path()=="/favicon.ico"?"image/png":"text/html";}
    }else if(exactGet&&host=="popup.test"){
      if(!url.hasQuery()&&assets.contains(name)){data=assets[name];type=name.endsWith(".html")?"text/html":name.endsWith(".css")?"text/css":name.endsWith(".png")?"image/png":"text/javascript";}
      else if(name=="_favicon/"){
        const auto q=QUrlQuery(url).queryItems(QUrl::FullyDecoded);
        const QSet<QPair<QString,QString>> expected{{"pageUrl","https://login.example.test/"},{"size","32"},{"fallbackToHost","true"}};
        if(q.size()==3&&QSet<QPair<QString,QString>>(q.begin(),q.end())==expected){data=assets["mypass-32.png"];type="image/png";}
      }
      else if(!url.hasQuery()&&name=="favicon.ico"){data=assets["mypass-32.png"];type="image/png";}
    }else if(exactGet&&!url.hasQuery()&&host=="login.example.test"){
      if(name=="signin"){data="<!doctype html><html><body><div id='fixture'></div></body></html>";type="text/html";}
      else if(name=="fill.mjs"||name=="login-fields.js"){data=assets[name];type="text/javascript";}
      else if(name=="favicon.ico"){data=assets["mypass-32.png"];type="image/png";}
    }
    const auto session=m.value("sessionId").toString();
    require(routeEvents.size()<128,"private route witness bound");
    routeEvents.append(QJsonObject{{"method",req.value("method").toString().left(16)},{"scheme",url.scheme().left(24)},{"host",host.left(253)},{"path",synthetic?url.path(QUrl::FullyEncoded).left(512):QStringLiteral("<redacted>")},{"query",synthetic?url.query(QUrl::FullyEncoded).left(512):QStringLiteral("<redacted>")},{"served",!data.isEmpty()}});
    if(data.isEmpty()){++unexpected;fulfill.insert(send("Fetch.failRequest",{{"requestId",p.value("requestId")},{"errorReason","BlockedByClient"}},session));return;}
    ++served;fulfill.insert(send("Fetch.fulfillRequest",{{"requestId",p.value("requestId")},{"responseCode",200},{"responseHeaders",QJsonArray{QJsonObject{{"name","Content-Type"},{"value",type}},QJsonObject{{"name","Cache-Control"},{"value","no-store"}}}},{"body",QString::fromLatin1(data.toBase64())}},session));
  }
  void routeWitness(const QString& stage){
    require(routeEvents.size()==served+unexpected,"private route accounting");
    writeFile(out+"/routes-"+stage+".json",QJsonDocument(QJsonObject{{"served",served},{"unexpected",unexpected},{"events",routeEvents}}).toJson(QJsonDocument::Indented));
  }
  void pump(int ms){
    auto m=message(ms);if(m.contains("id")){int id=m.value("id").toInt();if(fulfill.remove(id)){require(!m.contains("error"),"fixture intercept reply");}else{require(!replies.contains(id),"duplicate CDP reply");replies.insert(id,m);}return;}
    const auto method=m.value("method").toString();if(method=="Fetch.requestPaused"){intercept(m);return;}
    if(contextSession.isEmpty()||m.value("sessionId").toString()!=contextSession)return;
    const auto params=m.value("params").toObject();
    if(method=="Runtime.executionContextsCleared"){contexts=QJsonArray{};return;}
    if(method=="Runtime.executionContextDestroyed"){const auto id=params.value("executionContextId").toInt(-1);for(int i=contexts.size()-1;i>=0;--i)if(contexts.at(i).toObject().value("id").toInt(-2)==id)contexts.removeAt(i);return;}
    if(method=="Runtime.executionContextCreated"){const auto item=params.value("context").toObject();const int id=item.value("id").toInt(-1);require(id>0,"actual execution context id");for(int i=contexts.size()-1;i>=0;--i)if(contexts.at(i).toObject().value("id").toInt(-2)==id)contexts.removeAt(i);require(contexts.size()<16,"bounded actual extension context roster");const auto aux=item.value("auxData").toObject();const auto unique=item.value("uniqueId").toString();require(unique.size()<=128,"bounded exact context identity");contexts.append(QJsonObject{{"id",id},{"uniqueId",unique},{"origin",item.value("origin").toString().left(160)},{"default",aux.value("isDefault").toBool()},{"type",aux.value("type").toString().left(32)}});}
  }
  QJsonObject call(const QString& method,const QJsonObject& params={},const QString& session={},int maxMs=8000){int id=send(method,params,session);QElapsedTimer t;t.start();while(!replies.contains(id)){auto left=maxMs-int(t.elapsed());require(left>0,"CDP command timeout");pump(left);}auto m=replies.take(id);if(m.contains("error")&&method=="Runtime.evaluate"&&session==contextSession&&!pinnedContexts.contains(session)){auto e=m.value("error").toObject();auto text=e.value("message").toString().section(QLatin1Char('\n'),0,0).left(160);for(auto &c:text)if(!c.isPrint())c=QLatin1Char(' ');std::fprintf(stderr,"Actual extension context protocol error %d: %s\n",e.value("code").toInt(),qPrintable(text));}require(!m.contains("error"),"CDP command rejected");return m.value("result").toObject();}
  QString page(){auto t=call("Target.createTarget",{{"url","about:blank"}}).value("targetId").toString();require(!t.isEmpty(),"fresh target");auto s=call("Target.attachToTarget",{{"targetId",t},{"flatten",true}}).value("sessionId").toString();require(!s.isEmpty()&&!targets.contains(s),"fixture session");targets.insert(s,t);call("Page.enable",{},s);call("Runtime.enable",{},s);call("Fetch.enable",{{"patterns",QJsonArray{QJsonObject{{"urlPattern","*"}}}}},s);call("Page.bringToFront",{},s);return s;}
  void closePage(const QString& s){require(targets.contains(s),"exact owned target");const auto target=targets.take(s);auto r=call("Target.closeTarget",{{"targetId",target}});require(r.value("success").toBool(),"fixture target close");}
  QJsonValue eval(const QString&s,const QString&expression,int max=8000){QJsonObject params{{"expression",expression},{"awaitPromise",true},{"returnByValue",true}};if(pinnedContexts.contains(s))params["uniqueContextId"]=pinnedContexts.value(s);auto v=call("Runtime.evaluate",params,s,max);require(!v.contains("exceptionDetails"),"JavaScript exception in actual browser");return v.value("result").toObject().value("value");}
  void truth(const QString&s,const QString&e,const char*m){require(eval(s,e).toBool(),m);}
  void wait(const QString&s,const QString&predicate,const char*m){truth(s,"new Promise(resolve=>{const end=performance.now()+3000;const poll=()=>{if("+predicate+")resolve(true);else if(performance.now()>end)resolve(false);else setTimeout(poll,20)};poll()})",m);}
  void navigate(const QString&s,const QString&url){auto r=call("Page.navigate",{{"url",url}},s);require(!r.contains("errorText"),"private route navigation");wait(s,"location.href==="+quote(url)+"&&document.readyState==='complete'","route ready");}
  void metrics(const QString&s,int width,const QString&mode,bool reduced){call("Emulation.setDeviceMetricsOverride",{{"width",width},{"height",600},{"deviceScaleFactor",1},{"mobile",false}},s);call("Emulation.setEmulatedMedia",{{"features",QJsonArray{QJsonObject{{"name","prefers-color-scheme"},{"value",mode}},QJsonObject{{"name","prefers-reduced-motion"},{"value",reduced?"reduce":"no-preference"}}}}},s);}
  void enter(const QString&s){
    // Standard CDP translated Enter: include the generated character on keyDown,
    // not keyUp. Chromium keyboard layouts use carriage return for Enter.
    QJsonObject down{{"type","keyDown"},{"key","Enter"},{"code","Enter"},{"windowsVirtualKeyCode",13},{"text","\r"},{"unmodifiedText","\r"},{"autoRepeat",false},{"isKeypad",false},{"location",0}};
    call("Input.dispatchKeyEvent",down,s);
    call("Input.dispatchKeyEvent",{{"type","keyUp"},{"key","Enter"},{"code","Enter"},{"windowsVirtualKeyCode",13},{"isKeypad",false},{"location",0}},s);
  }
  void closeNaturally(){
    (void)send("Browser.close"); // orderly browser shutdown, not a signal on success
    QElapsedTimer t;t.start();int status=0;
    while(t.elapsed()<5000){auto r=::waitpid(pid,&status,WNOHANG);if(r==pid){pid=-1;require(WIFEXITED(status)&&WEXITSTATUS(status)==0,"browser natural exit");return;}if(r<0&&errno!=EINTR)throw std::runtime_error("browser wait failed");QThread::msleep(50);}
    throw std::runtime_error("browser did not retire naturally");
  }
  QByteArray screenshot(const QString&s,const QString&name){auto data=call("Page.captureScreenshot",{{"format","png"},{"captureBeyondViewport",false}},s).value("data").toString();auto bytes=QByteArray::fromBase64(data.toLatin1());require(bytes.startsWith(QByteArray::fromHex("89504e470d0a1a0a")),"real screenshot PNG");writeFile(out+"/"+name,bytes);return bytes;}
};
