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
  QString source,out; QHash<QString,QByteArray> assets;
  Browser(const QString& browser,const QString& src,const QString& output,const QString& profile):source(src),out(output){
    require(QDir(profile).exists()&&QDir(profile).entryList(QDir::AllEntries|QDir::NoDotAndDotDot).isEmpty(),"fresh private profile");
    for(const auto& name:QStringList{"popup.html","popup.css","popup.mjs","fill.mjs","generate.mjs","launch.mjs","mypass-32.png"})assets.insert(name,readFile(source+"/"+name));
    int a[2],b[2]; require(::pipe2(a,O_CLOEXEC)==0&&::pipe2(b,O_CLOEXEC)==0,"private pipes");
    int childIn=::fcntl(a[0],F_DUPFD_CLOEXEC,10),childOut=::fcntl(b[1],F_DUPFD_CLOEXEC,10);
    require(childIn>=10&&childOut>=10,"private fd duplication");
    ::close(a[0]);::close(b[1]);tx=a[1];rx=b[0];
    auto exe=QFile::encodeName(browser), dir=QFile::encodeName(profile),log=QFile::encodeName(out+"/browser.stderr");
    QByteArray profileArg="--user-data-dir="+dir;
    pid=::fork();require(pid>=0,"browser fork");
    if(pid==0){
      if(::setpgid(0,0)!=0||::dup2(childIn,3)!=3||::dup2(childOut,4)!=4)_exit(125);
      int err=::open(log.constData(),O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0600);if(err<0||::dup2(err,2)!=2)_exit(125);
      ::close(err);::close(childIn);::close(childOut); if(tx!=3&&tx!=4)::close(tx);if(rx!=3&&rx!=4)::close(rx);
      // Real sandbox stays enabled. A fresh test profile only, no user data.
      ::execl(exe.constData(),exe.constData(),"--headless=new","--disable-gpu","--disable-background-networking","--disable-component-update","--no-first-run","--no-default-browser-check",profileArg.constData(),"--remote-debugging-pipe","about:blank",static_cast<char*>(nullptr));_exit(127);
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
      require(buf.size()<16*1024*1024,"CDP buffer limit");int left=ms-int(t.elapsed());require(left>0,"CDP timed out");pollfd p{rx,POLLIN,0};int r=::poll(&p,1,left);if(r<0&&errno==EINTR)continue;require(r>0&&(p.revents&POLLIN),"CDP pipe closed");char data[8192];auto got=::read(rx,data,sizeof(data));if(got<0&&errno==EINTR)continue;require(got>0,"CDP read failed");buf.append(data,got);
    }
  }
  void intercept(const QJsonObject& m){
    auto p=m.value("params").toObject();auto req=p.value("request").toObject();QUrl url(req.value("url").toString());QString host=url.host(),name=url.path().mid(1),type;QByteArray data;
    const bool exactGet=req.value("method")=="GET"&&url.isValid()&&url.scheme()=="https"&&url.port(-1)==-1&&url.userInfo().isEmpty()&&!url.hasFragment();
    const bool synthetic=host=="popup.test"||host=="login.example.test";
    if(exactGet&&host=="popup.test"){
      if(!url.hasQuery()&&assets.contains(name)){data=assets[name];type=name.endsWith(".html")?"text/html":name.endsWith(".css")?"text/css":name.endsWith(".png")?"image/png":"text/javascript";}
      else if(name=="_favicon/"){
        const auto q=QUrlQuery(url).queryItems(QUrl::FullyDecoded);
        const QSet<QPair<QString,QString>> expected{{"pageUrl","https://login.example.test/"},{"size","32"},{"fallbackToHost","true"}};
        if(q.size()==3&&QSet<QPair<QString,QString>>(q.begin(),q.end())==expected){data=assets["mypass-32.png"];type="image/png";}
      }
      else if(!url.hasQuery()&&name=="favicon.ico"){data=assets["mypass-32.png"];type="image/png";}
    }else if(exactGet&&!url.hasQuery()&&host=="login.example.test"){
      if(name=="signin"){data="<!doctype html><html><body><div id='fixture'></div></body></html>";type="text/html";}
      else if(name=="fill.mjs"){data=assets["fill.mjs"];type="text/javascript";}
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
  void pump(int ms){auto m=message(ms);if(m.contains("id")){int id=m.value("id").toInt();if(fulfill.remove(id)){require(!m.contains("error"),"fixture intercept reply");}else {require(!replies.contains(id),"duplicate CDP reply");replies.insert(id,m);}}else if(m.value("method")=="Fetch.requestPaused")intercept(m);}
  QJsonObject call(const QString& method,const QJsonObject& params={},const QString& session={},int maxMs=8000){int id=send(method,params,session);QElapsedTimer t;t.start();while(!replies.contains(id)){auto left=maxMs-int(t.elapsed());require(left>0,"CDP command timeout");pump(left);}auto m=replies.take(id);require(!m.contains("error"),"CDP command rejected");return m.value("result").toObject();}
  QString page(){auto t=call("Target.createTarget",{{"url","about:blank"}}).value("targetId").toString();require(!t.isEmpty(),"fresh target");auto s=call("Target.attachToTarget",{{"targetId",t},{"flatten",true}}).value("sessionId").toString();require(!s.isEmpty()&&!targets.contains(s),"fixture session");targets.insert(s,t);call("Page.enable",{},s);call("Runtime.enable",{},s);call("Fetch.enable",{{"patterns",QJsonArray{QJsonObject{{"urlPattern","*"}}}}},s);call("Page.bringToFront",{},s);return s;}
  void closePage(const QString& s){require(targets.contains(s),"exact owned target");const auto target=targets.take(s);auto r=call("Target.closeTarget",{{"targetId",target}});require(r.value("success").toBool(),"fixture target close");}
  QJsonValue eval(const QString&s,const QString& expression,int max=8000){auto v=call("Runtime.evaluate",{{"expression",expression},{"awaitPromise",true},{"returnByValue",true}},s,max);require(!v.contains("exceptionDetails"),"JavaScript exception in actual browser");return v.value("result").toObject().value("value");}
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
static const QString mock=R"JS((()=>{
  let eligible=false, queue=[];window.__sent=[];window.__watchArgs=[];
  window.__setEligible=value=>{eligible=value;const pending=queue;queue=[];for(const done of pending)done([{frameId:0,documentId:'synthetic-doc',result:eligible}])};
  window.chrome = {
    runtime:{getURL:path=>new URL(path,location.origin).href,sendMessage:async x=>{window.__sent.push(x);return true}},
    extension:{getViews:()=>[window]},permissions:{contains:async()=>false},
    scripting:{executeScript:async p=>{window.__watchArgs.push({target:p.target,args:p.args,world:p.world});if(p.args.length===4)return new Promise(resolve=>queue.push(resolve));return [{frameId:0,documentId:'synthetic-doc',result:eligible}]}},
    tabs:{query:async()=>[{id:1,windowId:2,url:'https://login.example.test/signin',status:'complete',favIconUrl:'https://login.example.test/icon'}],onUpdated:{addListener(){}},onActivated:{addListener(){}}}
  };
})())JS";
static const QString form="<form method=post action='/session'><input autocomplete=username><input type=password autocomplete=current-password><button>Sign in</button></form>";

int main(int argc,char**argv){QCoreApplication app(argc,argv);if(argc!=5)return 2;::signal(SIGPIPE,SIG_IGN);
 try{
  Browser b(QString::fromLocal8Bit(argv[1]),QString::fromLocal8Bit(argv[2]),QString::fromLocal8Bit(argv[3]),QString::fromLocal8Bit(argv[4]));
  auto version=b.call("Browser.getVersion");const auto product=version.value("product").toString();require(product.contains("Chrome")||product.contains("Brave"),"real Chromium-derived browser version");
  auto p=b.page();b.call("Page.addScriptToEvaluateOnNewDocument",{{"source",mock}},p);b.metrics(p,400,"light",false);b.navigate(p,"https://popup.test/popup.html");
  b.wait(p,"!document.getElementById('siteStatus').hidden&&window.__watchArgs.length>=2","actual popup initial detector");
  b.truth(p,"document.getElementById('fill').hidden&&document.getElementById('generatorPanel').hidden&&document.getElementById('generatorPanel').inert&&document.body.offsetWidth===400&&document.documentElement.scrollWidth<=innerWidth","comfortable no-login default");
  b.truth(p,"['open','copy','again','show'].every(id=>document.getElementById(id).getAttribute('aria-label'))&&document.querySelector('.brand').naturalWidth===32","accessible icon and real solid asset");
  b.screenshot(p,"popup-light-no-login.png");
  b.eval(p,"window.__setEligible(true)");b.wait(p,"!document.getElementById('fill').hidden","actual popup reactive eligible form");
  b.truth(p,"document.getElementById('site').textContent==='login.example.test'&&window.__sent.length===0&&window.__watchArgs[0].target.frameIds[0]===0&&window.__watchArgs[1].target.documentIds[0]==='synthetic-doc'","document-pinned no automatic fill");
  b.screenshot(p,"popup-light-login.png");
  b.call("Page.bringToFront",{},p);
  const auto beforeKey=b.eval(p,R"JS((()=>{window.__keyTrace=[];for(const type of ['keydown','keypress','keyup','click'])document.addEventListener(type,e=>window.__keyTrace.push({type:e.type,key:e.key??null,id:e.target?.id??null,trusted:e.isTrusted,focus:document.hasFocus(),active:document.activeElement?.id??null,userActivation:navigator.userActivation.isActive}),true);document.getElementById('fill').focus();return {focus:document.hasFocus(),active:document.activeElement?.id??null,disabled:document.getElementById('fill').disabled}})())JS");
  writeFile(b.out+"/keyboard-before.json",QJsonDocument(beforeKey.toObject()).toJson(QJsonDocument::Indented));
  require(beforeKey.toObject().value("focus").toBool()&&beforeKey.toObject().value("active")=="fill"&&!beforeKey.toObject().value("disabled").toBool(),"actual focused eligible Fill before key");
  b.enter(p);const auto keyTrace=b.eval(p,"window.__keyTrace");require(keyTrace.isArray(),"actual keyboard trace array");writeFile(b.out+"/keyboard-events.json",QJsonDocument(keyTrace.toArray()).toJson(QJsonDocument::Indented));
  bool trustedClick=false;for(const auto& entry:keyTrace.toArray()){auto event=entry.toObject();if(event.value("type")=="click"&&event.value("id")=="fill"&&event.value("active")=="fill"&&event.value("trusted").toBool()&&event.value("focus").toBool()&&event.value("userActivation").toBool())trustedClick=true;}
  require(trustedClick,"actual trusted focused activated keyboard click");b.wait(p,"window.__sent.length===1","trusted keyboard explicit fill");
  b.truth(p,"window.__sent[0].documentId==='synthetic-doc'&&window.__sent[0].documentUrl==='https://login.example.test/signin'","explicit synthetic worker request bound");
  b.eval(p,"window.__setEligible(false)");b.wait(p,"document.getElementById('fill').hidden","reactive removal");
  b.eval(p,"document.getElementById('generatorToggle').focus()");b.enter(p);b.wait(p,"!document.getElementById('generatorPanel').hidden","actual keyboard disclosure");
  b.truth(p,"document.activeElement.id==='generatorToggle'&&!document.getElementById('generatorPanel').inert&&document.getElementById('password').type==='password'","focus and secret initial state");
  b.eval(p,"document.getElementById('show').focus()");b.enter(p);b.truth(p,"document.getElementById('password').type==='text'","keyboard reveal");
  b.eval(p,"document.getElementById('options').focus()");b.enter(p);b.wait(p,"!document.getElementById('preferences').hidden","keyboard options");
  b.metrics(p,320,"dark",true);b.truth(p,"document.documentElement.scrollWidth<=innerWidth&&document.body.offsetHeight<=600&&getComputedStyle(document.getElementById('generatorPanel')).transitionDuration==='0s'","narrow dark reduced motion geometry");
  b.screenshot(p,"popup-dark-expanded.png");
  b.eval(p,"document.getElementById('generatorToggle').focus()");b.enter(p);b.wait(p,"document.getElementById('generatorPanel').hidden","keyboard collapse");b.truth(p,"document.getElementById('generatorPanel').inert&&document.getElementById('password').type==='password'&&document.activeElement.id==='generatorToggle'","hidden secret and focus restored");
  auto d=b.page();b.metrics(d,700,"light",true);b.navigate(d,"https://login.example.test/signin");
  b.truth(d,"(async()=>{window.__login=(await import('/fill.mjs')).login;return __login(location.href,null)===false})()","real DOM no fields");
  b.truth(d,"(async()=>{const p=__login(location.href,null,null,false);setTimeout(()=>document.getElementById('fixture').innerHTML="+quote(form)+",25);return await p===true})()","real mutation observer discovers form");
  b.truth(d,"(async()=>{const p=__login(location.href,null,null,true);setTimeout(()=>document.querySelector('input[type=password]').readOnly=true,25);return await p===false})()","real mutation observer removes readonly form");
  for(const auto& bad:QStringList{form+form,QString(form).replace("method=post","method=get"),QString(form).replace("/session","https://other.example.test/session"),QString(form).replace("current-password","new-password"),QString(form).replace("type=password","type=password hidden")}){
    b.truth(d,"(()=>{document.getElementById('fixture').innerHTML="+quote(bad)+";return __login(location.href,null)===false})()","real unsafe form rejects");
  }
  b.truth(d,"(async()=>{document.getElementById('fixture').innerHTML="+quote(form)+";let submits=0,inputs=0;document.querySelector('form').addEventListener('submit',e=>{e.preventDefault();submits++});document.querySelector('form').addEventListener('input',()=>inputs++);const wall=Date.now(),mono=performance.timeOrigin+performance.now();const bounds={wallFloor:wall,wallDeadline:wall+10000,monoFloor:mono,monoDeadline:mono+10000};const ok=__login(location.href,{origin:location.origin,username:'synthetic-user',password:'synthetic-password'},bounds);return ok===true&&submits===0&&inputs===2&&document.querySelector('input[type=password]').value==='synthetic-password'})()","real synthetic explicit fill without submit");
  b.truth(d,"__login(location.href,null)===false","nonempty fields never eligible or overwritten");
  b.routeWitness("baseline");
  require(b.served>=8&&b.unexpected==0,"only exact private baseline synthetic browser routes");
  writeFile(b.out+"/baseline-browser.json",QJsonDocument(QJsonObject{{"baseline_popup_geometry",true},{"dynamic_dom",true},{"keyboard",true},{"unsafe_form_cases",5},{"fill_no_submit",true},{"screenshots",3},{"real_extension_installed",false},{"native_host",false},{"real_vault",false}}).toJson(QJsonDocument::Indented));
  std::puts("MYPASS_GENUINE_PRIVATE_BRAVE_BASELINE_POPUP_DOM_PASS");std::fflush(stdout);
  b.closePage(d);b.closePage(p);
  b.closeNaturally();
  std::puts("MYPASS_GENUINE_PRIVATE_BRAVE_BASELINE_NATURAL_EXIT");return 0;
 }catch(const std::exception&e){std::fprintf(stderr,"private browser fixture failed: %s\n",e.what());return 1;}
}
