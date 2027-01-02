// Genuine isolated Brave, real extension and native host. No browser API mock.
#include "browser_cdp.hpp"
#include "../../desktop/qt/browser_request.hpp"
#include "../../desktop/qt/generator_settings.hpp"
#include <QFileInfo>
#include <QCryptographicHash>
#include <openssl/evp.h>
#include <openssl/x509.h>

namespace {
const QString origin="https://browser-enroll.test";
const QString rp="browser-enroll.test";
const QString fixedExtension="oheopgkmpamjmcmembcoineijcmpblhc";
const QStringList companions{"detector-admission.mjs","feature-controller.mjs","feature-owner.mjs","fill.mjs","generate.mjs","generator-settings.mjs","launch.mjs","login-detector.js","login-fields.js","manifest.json","mypass-128.png","mypass-16.png","mypass-32.png","mypass-48.png","passkey-protocol.mjs","passkeys-isolated.js","passkeys-main.js","popup.css","popup.html","popup.mjs","vault-list.mjs","worker.mjs"};
const QByteArray page=R"HTML(<!doctype html><meta charset=utf-8><button id=go>Use synthetic passkey</button><script>
window.fixtureMode='create';window.fixtureId='';window.fixtureResult=null;
const bytes=s=>Uint8Array.from(atob(s.replaceAll('-','+').replaceAll('_','/')),c=>c.charCodeAt(0));
const array=n=>new Uint8Array(32).fill(n);
document.querySelector('#go').addEventListener('click',async event=>{
 const trusted=event.isTrusted&&navigator.userActivation.isActive&&document.hasFocus();
 const mode=window.fixtureMode;
 const stop=new AbortController();
 const create=mode==='create'||mode==='exclude'||mode==='cancel';
 if(mode==='cancel')stop.abort();
 const timer=setTimeout(()=>stop.abort(),mode==='wrong-rp'||mode==='wrong-origin'||mode==='frame'?2500:15000);
 try{
   const id=window.fixtureId;
   const options=create?{challenge:array(71),rp:{id:'browser-enroll.test',name:'Synthetic fixture'},
       user:{id:new Uint8Array([9,8,7]),name:'fixture-browser-user',displayName:'Synthetic fixture'},
       pubKeyCredParams:[{type:'public-key',alg:-7}],attestation:'none',
       authenticatorSelection:{authenticatorAttachment:'platform',residentKey:'required',userVerification:'required'},
       excludeCredentials:mode==='exclude'?[{type:'public-key',id:bytes(id)}]:[],
       extensions:{credProps:true},timeout:15000}:
       {challenge:array(72),rpId:mode==='wrong-rp'?'foreign.invalid':'browser-enroll.test',
        allowCredentials:mode==='discover'?[]:[{type:'public-key',id:bytes(id)}],userVerification:'required',timeout:15000};
   const key=await navigator.credentials[create?'create':'get']({publicKey:options,signal:stop.signal});
   window.fixtureResult={trusted,secure:window.isSecureContext,top:window===top,accepted:true,
       instance:key instanceof PublicKeyCredential,answer:key.toJSON()};
 }catch(error){window.fixtureResult={trusted,secure:window.isSecureContext,top:window===top,accepted:false,error:error.name}}
 finally{clearTimeout(timer)}
});
</script>)HTML";
QString b64(const QByteArray &data){return QString::fromLatin1(data.toBase64(QByteArray::Base64UrlEncoding|QByteArray::OmitTrailingEquals));}
QByteArray vaultDigest(const QString& data){
  const QString path=data+"/mypass/personal/vault.mypass";
  QFileInfo info(path);
  require(info.isFile()&&!info.isSymLink()&&info.ownerId()==getuid()&&info.canonicalFilePath()==path,"exact private synthetic vault");
  QFile file(path);require(file.open(QIODevice::ReadOnly),"synthetic vault open");
  QCryptographicHash hash(QCryptographicHash::Sha256);require(hash.addData(&file),"synthetic vault digest");
  return hash.result();
}
QJsonObject wire(const QJsonObject& result,bool create){
  const auto answer=result.value("answer").toObject(),response=answer.value("response").toObject();
  require(result.value("accepted").toBool()&&result.value("instance").toBool()&&
          answer.value("type")=="public-key"&&answer.value("authenticatorAttachment")=="platform"&&
          answer.value("id")==answer.value("rawId")&&answer.value("id").isString(),"actual PublicKeyCredential shape");
  QJsonObject output{{"credentialId",answer.value("id")},{"authenticatorData",response.value("authenticatorData")},
                     {"clientDataJSON",response.value("clientDataJSON")}};
  if(create){
    require(response.value("publicKeyAlgorithm").toInt()==-7&&response.value("transports").toArray()==QJsonArray{"internal"}&&
            answer.value("clientExtensionResults").toObject().value("credProps").toObject().value("rk")==true,"actual ES256 resident credential");
    output.insert("publicKey",response.value("publicKey"));output.insert("attestationObject",response.value("attestationObject"));
  }else{
    output.insert("userHandle",response.value("userHandle"));output.insert("signature",response.value("signature"));
  }
  return output;
}
int proveExtensionContext(Browser& browser,const QString& session,const QString& url,const QString& id,bool worker){
  browser.contextSession=session;browser.contexts=QJsonArray{};
  std::fprintf(stderr,"Actual %s target href=%s extension=%s\n",worker?"worker":"popup",qPrintable(url),qPrintable(id));
  QElapsedTimer elapsed;elapsed.start();browser.call("Runtime.enable",{},session,5000);
  QHash<int,QByteArray> previous;
  const QString expression="(()=>({href:globalThis.location?.href==="+quote(url)+",chrome:typeof globalThis.chrome==='object',runtime:globalThis.chrome?.runtime?.id==="+quote(id)+",registry:typeof globalThis.chrome?.scripting?.getRegisteredContentScripts==='function',popup:!"+(worker?QStringLiteral("true"):QStringLiteral("false"))+"&&typeof globalThis.chrome?.extension?.getViews==='function'&&globalThis.chrome.extension.getViews({type:'popup'}).includes(window)}))()";
  while(elapsed.elapsed()<5000){
    const auto snapshot=browser.contexts;
    for(const auto& entry:snapshot){
      const auto context=entry.toObject();const int contextId=context.value("id").toInt(-1);const auto unique=context.value("uniqueId").toString();const auto remaining=5000-int(elapsed.elapsed());if(remaining<=0)break;
      QJsonObject observation;
      if(unique.isEmpty()){if(!previous.contains(contextId)){previous.insert(contextId,"missing unique identity");std::fprintf(stderr,"Actual extension context id=%d has no uniqueContextId, not admitted\n",contextId);}continue;}
      try{
        const auto reply=browser.call("Runtime.evaluate",{{"expression",expression},{"uniqueContextId",unique},{"returnByValue",true}},session,remaining);
        observation=reply.value("result").toObject().value("value").toObject();observation["exception"]=reply.contains("exceptionDetails");
      }catch(const std::exception&){bool alive=false;for(const auto& row:browser.contexts)if(row.toObject()==context)alive=true;if(alive)throw;continue;}
      bool alive=false;for(const auto& row:browser.contexts)if(row.toObject()==context)alive=true;
      const auto record=QJsonDocument(QJsonObject{{"context",context},{"api",observation},{"alive",alive}}).toJson(QJsonDocument::Compact);
      if(previous.value(contextId)!=record){previous[contextId]=record;std::fprintf(stderr,"Actual %s extension context at %lld ms: %s\n",worker?"worker":"popup",static_cast<long long>(elapsed.elapsed()),record.constData());}
      if(alive&&!unique.isEmpty()&&!observation.value("exception").toBool()&&observation.value("href").toBool()&&observation.value("runtime").toBool()&&
         observation.value("chrome").toBool()&&(worker?observation.value("registry").toBool():observation.value("popup").toBool())){
        browser.pinnedContexts[session]=unique;std::fprintf(stderr,"Actual %s context admitted id=%d at %lld ms\n",worker?"worker":"popup",contextId,static_cast<long long>(elapsed.elapsed()));return contextId;
      }
    }
    if(elapsed.elapsed()<5000){const int left=qMax(1,5000-int(elapsed.elapsed()));try{browser.pump(qMin(25,left));}catch(const std::exception& error){if(QByteArray(error.what())!="CDP event timeout")throw;}}
  }
  std::fprintf(stderr,"Actual %s context deadline elapsed=%lld ms roster=%lld\n",worker?"worker":"popup",static_cast<long long>(elapsed.elapsed()),static_cast<long long>(browser.contexts.size()));
  throw std::runtime_error(worker?"No exact actual extension worker context with registry API before deadline":"No exact actual action popup extension context before deadline");
}
bool signedBy(const mp::BrowserPasskeyRequest& request,const QJsonObject& assertion,const QString& publicKey){
  if(!mp::validPasskeyAssertion(request,assertion))return false;
  const auto der=mp::passkeyBase64(publicKey,91,91),auth=mp::passkeyBase64(assertion.value("authenticatorData").toString(),37,37),
    client=mp::passkeyBase64(assertion.value("clientDataJSON").toString(),1,4096),signature=mp::passkeyBase64(assertion.value("signature").toString(),1,80);
  if(!der||!auth||!client||!signature||quint8(auth->at(32))!=0x0d)return false;
  const auto *begin=reinterpret_cast<const unsigned char*>(der->constData()),*cursor=begin;
  EVP_PKEY *key=d2i_PUBKEY(nullptr,&cursor,der->size());
  if(!key||cursor!=begin+der->size()){EVP_PKEY_free(key);return false;}
  const QByteArray message=*auth+QCryptographicHash::hash(*client,QCryptographicHash::Sha256);
  EVP_MD_CTX *ctx=EVP_MD_CTX_new();
  const bool ok=ctx&&EVP_DigestVerifyInit(ctx,nullptr,EVP_sha256(),nullptr,key)==1&&
     EVP_DigestVerify(ctx,reinterpret_cast<const unsigned char*>(signature->constData()),size_t(signature->size()),
                      reinterpret_cast<const unsigned char*>(message.constData()),size_t(message.size()))==1;
  EVP_MD_CTX_free(ctx);EVP_PKEY_free(key);return ok;
}
}
int main(int argc,char**argv){
 QCoreApplication app(argc,argv);if(argc!=4)return 2;::signal(SIGPIPE,SIG_IGN);
 try{
   const QString browser=app.arguments().at(1),source=app.arguments().at(2),out=app.arguments().at(3);
   const QString data=QDir::cleanPath(qEnvironmentVariable("XDG_DATA_HOME"));
   const QString config=QDir::cleanPath(qEnvironmentVariable("XDG_CONFIG_HOME"));
   const QFileInfo output(out),binary(browser),host("/usr/bin/mypass"),sourceDir(source),dataDir(data),configDir(config),runtime(QDir::cleanPath(qEnvironmentVariable("XDG_RUNTIME_DIR")));
   require(getuid()==1000&&data.startsWith("/fixture/")&&data.endsWith("/data")&&out.startsWith("/fixture/")&&
           output.isDir()&&!output.isSymLink()&&output.ownerId()==getuid()&&output.canonicalFilePath()==out&&
           sourceDir.isDir()&&!sourceDir.isSymLink()&&sourceDir.canonicalFilePath()==source&&
           (source.startsWith("/fixture/")||source=="/usr/share/mypass/companion")&&
           dataDir.isDir()&&!dataDir.isSymLink()&&dataDir.canonicalFilePath()==data&&dataDir.dir()==output.dir()&&
           config==output.dir().filePath("config")&&configDir.isDir()&&!configDir.isSymLink()&&configDir.canonicalFilePath()==config&&configDir.ownerId()==getuid()&&
           !(configDir.permissions()&(QFileDevice::ReadGroup|QFileDevice::WriteGroup|QFileDevice::ExeGroup|QFileDevice::ReadOther|QFileDevice::WriteOther|QFileDevice::ExeOther))&&
           runtime.isDir()&&!runtime.isSymLink()&&runtime.canonicalFilePath()==runtime.absoluteFilePath()&&runtime.dir()==output.dir()&&
           !(output.permissions()&(QFileDevice::ReadGroup|QFileDevice::WriteGroup|QFileDevice::ExeGroup|QFileDevice::ReadOther|QFileDevice::WriteOther|QFileDevice::ExeOther))&&
           QDir(out).entryList(QDir::AllEntries|QDir::NoDotAndDotDot).isEmpty()&&!QFileInfo::exists("/home/a"),"exact isolated fixture paths");
   QSettings canonical("ItsMeSamey","MyPass");require(canonical.fileName()==config+"/ItsMeSamey/MyPass.conf","actual canonical private desktop settings path");
   require(binary.isFile()&&binary.ownerId()==0&&!binary.isWritable()&&host.isFile()&&host.ownerId()==0&&!host.isWritable(),"real root-owned browser and host");
   const auto manifest=QJsonDocument::fromJson(readFile("/etc/brave/native-messaging-hosts/dev.itsmesamey.mypass.json")).object();
   require(manifest.value("path")=="/usr/bin/mypass"&&manifest.value("allowed_origins").toArray()==QJsonArray{"chrome-extension://"+fixedExtension+"/"},"exact real native host manifest");
   const QString extension=out+"/extension",profile=out+"/profile";
   require(QDir().mkdir(extension)&&QDir().mkdir(profile),"fresh owned extension/profile");
   auto names=QDir(source).entryList(QDir::AllEntries|QDir::Hidden|QDir::System|QDir::NoDotAndDotDot);auto expected=companions;expected.sort();names.sort();
   require(names==expected,"exact source companion roster");
   for(const auto& name:companions){
     const QFileInfo info(source+"/"+name);require(info.isFile()&&!info.isSymLink(),"regular companion source");
     auto bytes=readFile(info.filePath());
     if(name=="manifest.json"){
       auto value=QJsonDocument::fromJson(bytes).object();
       require(value.value("version")=="0.1.0"&&value.value("manifest_version").toInt()==3&&
               value.value("permissions").toArray().contains("nativeMessaging")&&value.value("host_permissions").toArray()==QJsonArray{"https://*/*"}&&!value.contains("optional_host_permissions"),"exact production extension identity/permissions");
       // Genuine production manifest and dynamic registry, no widened private header.
       require(!value.contains("content_scripts"),"actual production dynamic script owner only");
       // Keep exact shipped manifest bytes.
     }
     writeFile(extension+"/"+name,bytes);
   }
   QHash<QString,QByteArray> routes{{"browser-enroll.test/ceremony",page},{"foreign.test/ceremony",page},
     {"browser-enroll.test/frame","<!doctype html><iframe title='Synthetic frame' src='/ceremony'></iframe>"},
     {"browser-enroll.test/favicon.ico",readFile(source+"/mypass-32.png")},{"foreign.test/favicon.ico",readFile(source+"/mypass-32.png")}};
   const auto before=vaultDigest(data);
   Browser b(browser,source,out,profile,extension,routes);
   const auto ext=QString("chrome-extension://")+fixedExtension+"/";
   auto exactTarget=[&](const QString& url,const QString& type=QString()){
     QElapsedTimer timer;timer.start();
     while(timer.elapsed()<8000){
       QString target;for(const auto &entry:b.call("Target.getTargets").value("targetInfos").toArray()){
         auto info=entry.toObject();if(info.value("url")==url&&(type.isEmpty()||info.value("type")==type)){require(target.isEmpty(),"single exact extension target");target=info.value("targetId").toString();}}
       if(!target.isEmpty())return target;QThread::msleep(25);
     }throw std::runtime_error("exact extension target unavailable");
   };
   const auto worker=exactTarget(ext+"worker.mjs","service_worker");
   const auto ws=b.call("Target.attachToTarget",{{"targetId",worker},{"flatten",true}}).value("sessionId").toString();require(!ws.isEmpty(),"exact worker debug session");
   proveExtensionContext(b,ws,ext+"worker.mjs",fixedExtension,true);
   b.truth(ws,"(async()=>{const end=performance.now()+5000;while(performance.now()<end){const scripts=await chrome.scripting.getRegisteredContentScripts({ids:[\"mypass-passkey-isolated\",\"mypass-passkey-main\"]});if(scripts.length===2&&scripts.every(x=>!x.allFrames&&x.runAt===\"document_start\"&&x.matches.length===1&&x.matches[0]===\"https://*/*\"))return true;await new Promise(r=>setTimeout(r,25))}return false})()","actual always-on dynamic passkey scripts under private browser grant");
   require(mp::generatorSettings("length",48)&&mp::generatorSettings("avoid",true),"actual desktop canonical generator prefs seed");
   for(int i=0;i<4;++i)require(bool(mp::generatorSettings(QString("class%1").arg(i),true)),"exact initial enabled class");
   auto initial=mp::generatorSettings();require(initial&&initial->length==48&&initial->classes==15&&initial->avoid,"exact complete seeded canonical settings");
   b.truth(ws,"(async()=>{await chrome.action.openPopup();return true})()","actual browser action popup opens");
   const auto popupTarget=exactTarget(ext+"popup.html");
   const auto ps=b.call("Target.attachToTarget",{{"targetId",popupTarget},{"flatten",true}}).value("sessionId").toString();require(!ps.isEmpty(),"exact action popup debug session");
   proveExtensionContext(b,ps,ext+"popup.html",fixedExtension,false);b.call("Page.enable",{},ps);
   b.wait(ps,"document.readyState==='complete'&&chrome.extension.getViews({type:'popup'}).includes(window)","actual browser action popup, not ordinary extension tab");
   const QString geometryExpression=R"JS((()=>{const rect=e=>{const r=e.getBoundingClientRect(),s=getComputedStyle(e);return {x:r.x,y:r.y,w:r.width,h:r.height,offsetW:e.offsetWidth,offsetH:e.offsetHeight,clientW:e.clientWidth,clientH:e.clientHeight,scrollW:e.scrollWidth,scrollH:e.scrollHeight,cssW:s.width,cssH:s.height}};return {innerW:innerWidth,innerH:innerHeight,outerW:outerWidth,outerH:outerHeight,dpr:devicePixelRatio,availW:screen.availWidth,availH:screen.availHeight,ready:document.readyState,sheets:document.styleSheets.length,viewportW:visualViewport?.width??null,viewportH:visualViewport?.height??null,root:rect(document.documentElement),body:rect(document.body),main:rect(document.querySelector('main')),header:rect(document.querySelector('header'))}})())JS";
   const auto initialGeometry=b.eval(ps,geometryExpression).toObject();
   const auto geometryMatches=[](const QJsonObject& g){const auto body=g.value("body").toObject(),root=g.value("root").toObject(),header=g.value("header").toObject();const int w=g.value("innerW").toInt(),h=g.value("innerH").toInt();const bool roomy=g.value("availW").toInt()>=1000&&g.value("availH").toInt()>=700;return w>=320&&w<=460&&h>=480&&h<=560&&(!roomy||(w==460&&h==560))&&root.value("offsetW").toInt()==460&&root.value("offsetH").toInt()==560&&root.value("clientW").toInt()==w&&root.value("clientH").toInt()==h&&body.value("offsetW").toInt()==w&&body.value("offsetH").toInt()==h&&body.value("scrollW").toInt()==w&&body.value("scrollH").toInt()==h&&header.value("y").toInt()==0&&header.value("h").toInt()==48&&header.value("w").toInt()==w;};
   const auto initialBytes=QJsonDocument(initialGeometry).toJson(QJsonDocument::Compact);
   std::fprintf(stderr,"Actual action popup initial geometry: %s\n",initialBytes.constData());
   writeFile(out+"/actual-action-geometry-initial.json",initialBytes);
   if(!geometryMatches(initialGeometry)){
     QJsonArray samples;
     for(int i=0;i<3;++i){
       const auto witness=b.eval(ps,"new Promise(resolve=>{let done=false;const start=performance.now();const finish=frame=>{if(done)return;done=true;resolve({frame,elapsed:performance.now()-start,geometry:"+geometryExpression+"})};requestAnimationFrame(()=>finish(true));setTimeout(()=>finish(false),120)})",1500).toObject();
       samples.append(witness);const auto bytes=QJsonDocument(witness).toJson(QJsonDocument::Compact);std::fprintf(stderr,"Actual action popup frame %d geometry: %s\n",i+1,bytes.constData());
     }
     writeFile(out+"/actual-action-geometry-frames.json",QJsonDocument(samples).toJson(QJsonDocument::Indented));
     try{b.screenshot(ps,"actual-action-geometry-red.png");}catch(const std::exception&){std::fputs("Actual popup diagnostic screenshot unavailable\n",stderr);}
   }
   require(geometryMatches(initialGeometry),"actual action popup intrinsic preferred 460 by 560 and responsive browser-constrained native viewport");
   const QString fitShell=R"JS((()=>{const body=document.body,main=document.querySelector("main"),header=document.querySelector("header"),root=document.documentElement;const fits=e=>{if(e.getClientRects().length===0)return true;const r=e.getBoundingClientRect(),hit=document.elementFromPoint(r.x+r.width/2,r.y+r.height/2);return r.width>0&&r.height>0&&r.left>=0&&r.top>=0&&r.right<=innerWidth&&r.bottom<=innerHeight&&!!hit&&e.contains(hit)};return body.offsetWidth===innerWidth&&body.offsetHeight===innerHeight&&root.clientWidth===innerWidth&&root.clientHeight===innerHeight&&getComputedStyle(root).overflow==="hidden"&&scrollX===0&&scrollY===0&&main.scrollWidth<=main.clientWidth&&header.getBoundingClientRect().top===0&&header.getBoundingClientRect().bottom===48&&[...document.querySelectorAll("header button,[role=tabpanel]:not([hidden]) button,[role=tabpanel]:not([hidden]) textarea,[role=tabpanel]:not([hidden]) input")].every(fits)})())JS";
   b.truth(ps,fitShell,"actual first-open every visible native popup control fits and is hit-testable");
   b.truth(ws,"(async()=>await chrome.permissions.contains({origins:['https://*/*']}))()","actual existing required HTTPS permission without a prompt");
   b.truth(ps,"new Promise(resolve=>{const end=performance.now()+6500;const poll=()=>{const list=document.getElementById('vaultRows');if(!list.hidden&&list.children.length>=3)resolve(true);else if(performance.now()>end)resolve(false);else setTimeout(poll,30)};poll()})","actual unlocked synthetic list with no sign-in fields");
   b.truth(ps,"(()=>{const list=document.getElementById('vaultRows'),t=list.textContent,probe=document.createElement('span');probe.style.color=document.documentElement.style.getPropertyValue('--accent');document.body.append(probe);const expected=getComputedStyle(probe).color;probe.remove();return list.children.length===3&&t.includes('ordinary-user')&&t.includes('imported')&&t.includes('fixture-user')&&!t.includes('ordinary-secret')&&!t.includes('synthetic private note')&&document.getElementById('fill').hidden&&document.getElementById('open').hidden&&document.querySelectorAll('[role=tab]').length===2&&!document.getElementById('settingsTab')&&!!document.documentElement.style.getPropertyValue('--accent')&&getComputedStyle(document.querySelector('.brand-accent')).fill===expected})()","actual metadata-only normal/imported/registered list and native accent");

   b.truth(ps,"(()=>{document.getElementById('generatorTab').focus();return document.activeElement.id==='generatorTab'})()","actual generator tab focus");b.enter(ps);
   b.wait(ps,"document.getElementById('password').value.length===48&&document.getElementById('simple').checked","actual desktop to browser settings read");
   b.truth(ps,"(()=>{const p=document.getElementById('password');return !/[01IlO•]/ .test(p.value)&&p.scrollHeight<=p.clientHeight&&p.scrollWidth<=p.clientWidth})()","actual readable complete generated value");
   b.eval(ps,"document.getElementById('size').focus()");
   b.call("Input.dispatchKeyEvent",{{"type","rawKeyDown"},{"key","End"},{"code","End"},{"windowsVirtualKeyCode",35}},ps);
   b.call("Input.dispatchKeyEvent",{{"type","keyUp"},{"key","End"},{"code","End"},{"windowsVirtualKeyCode",35}},ps);
   b.wait(ps,"document.getElementById('password').value.length===64","actual trusted generator range to64");
   b.truth(ps,fitShell,"actual constrained generator 64-character controls fit and are hit-testable");
   b.truth(ps,"(()=>{const p=document.getElementById('password'),a=document.querySelector('.secret-actions');return p.value.length===64&&p.scrollWidth<=p.clientWidth&&p.scrollHeight<=p.clientHeight&&a.getBoundingClientRect().top>=p.getBoundingClientRect().bottom&&p.offsetWidth>=innerWidth-60})()","actual full64 visible, no clipped glyph or action width loss");
   QElapsedTimer storedTimer;storedTimer.start();bool stored=false;while(storedTimer.elapsed()<3000){auto prefs=mp::generatorSettings();if(prefs&&prefs->length==64&&prefs->avoid){stored=true;break;}QThread::msleep(25);}require(stored,"actual browser to desktop durable prefs");
   auto space=[&]{b.call("Input.dispatchKeyEvent",{{"type","keyDown"},{"key"," "},{"code","Space"},{"windowsVirtualKeyCode",32},{"text"," "},{"unmodifiedText"," "}},ps);b.call("Input.dispatchKeyEvent",{{"type","keyUp"},{"key"," "},{"code","Space"},{"windowsVirtualKeyCode",32}},ps);};
   for(int i=0;i<3;++i){b.eval(ps,QString("document.querySelectorAll('fieldset input')[%1].focus()").arg(i));space();}
   b.eval(ps,"document.getElementById('simple').focus()");space();
   storedTimer.restart();stored=false;while(storedTimer.elapsed()<3000){auto prefs=mp::generatorSettings();if(prefs&&prefs->classes==8&&!prefs->avoid){stored=true;break;}QThread::msleep(25);}require(stored,"actual browser all selected character classes and lookalike policy persisted");
   b.wait(ps,"/^[!@#$%^&*()_+=?\\-]{64}$/.test(document.getElementById('password').value)","all symbol password actual generated output");
   b.screenshot(ps,"actual-action-generator-64.png");
   require(mp::generatorSettings("class0",true)&&mp::generatorSettings("class3",false)&&mp::generatorSettings("length",32)&&mp::generatorSettings("avoid",true),"actual desktop updates independent canonical fields");
   b.eval(ps,"document.getElementById('vaultTab').focus()");b.enter(ps);b.eval(ps,"document.getElementById('generatorTab').focus()");b.enter(ps);
   b.wait(ps,"document.getElementById('password').value.length===32&&document.querySelectorAll('fieldset input')[0].checked&&[...document.querySelectorAll('fieldset input')].slice(1).every(x=>!x.checked)&&document.getElementById('simple').checked&&/^[a-km-z]{32}$/.test(document.getElementById('password').value)","actual desktop to browser every generator field refresh");
   b.screenshot(ps,"actual-action-generator.png");
   b.eval(ps,"document.getElementById('vaultTab').focus()");b.enter(ps);
   b.wait(ps,"!document.getElementById('vaultPanel').hidden","actual vault header switch");
   b.truth(ps,fitShell,"actual visible compact controls fit and are hit-testable");
   b.truth(ps,"document.getElementById('generatorTab').getBoundingClientRect().right>=innerWidth-20&&!document.getElementById('settingsTab')","generator top-right and no settings");
   const auto afterTabs=b.eval(ps,geometryExpression).toObject();require(geometryMatches(afterTabs)&&afterTabs.value("innerW")==initialGeometry.value("innerW")&&afterTabs.value("innerH")==initialGeometry.value("innerH")&&afterTabs.value("body")==initialGeometry.value("body")&&afterTabs.value("header")==initialGeometry.value("header"),"actual exact native shell stable after deliberate tab switches");
   require(b.call("Target.closeTarget",{{"targetId",popupTarget}}).value("success").toBool(),"exact private action popup closed");
   require(vaultDigest(data)==before,"generator settings route never mutates synthetic vault");
   std::puts("MYPASS_GENUINE_PRIVATE_BRAVE_ACTION_POPUP_NATIVE_SHARED_GENERATOR_PASS");
   auto exercise=[&](const QString& mode,const QString& id=QString()){
     auto s=b.page();bool frame=mode=="frame";
     b.navigate(s,(mode=="wrong-origin"?QString("https://foreign.test"):origin)+(frame?"/frame":"/ceremony"));
     const QString doc=frame?"document.querySelector('iframe').contentWindow.":"window.";
     b.truth(s,"("+doc+"isSecureContext&&typeof "+doc+"navigator.credentials.create==='function')","actual secure WebAuthn document");
     const QString button=frame?"document.querySelector('iframe').contentDocument.getElementById('go')":"document.getElementById('go')";
     b.truth(s,"(()=>{"+doc+"fixtureMode="+quote(mode)+";"+doc+"fixtureId="+quote(id)+";"+button+".focus();return "+button+"===("+doc+"document.activeElement)})()","actual focused WebAuthn button");
     b.enter(s);
     const auto state=b.eval(s,"new Promise(resolve=>{const end=performance.now()+17000;const poll=()=>{const r="+doc+"fixtureResult;if(r!==null)resolve(r);else if(performance.now()>end)resolve(null);else setTimeout(poll,20)};poll()})",20000).toObject();
     require(state.value("trusted").toBool()&&state.value("secure").toBool()&&state.value("top").toBool()!=frame,"actual trusted WebAuthn activation and top-frame context");
     b.closePage(s);return state;
   };
   require(!exercise("cancel").value("accepted").toBool()&&vaultDigest(data)==before,"aborted registration has no vault mutation");
   auto registration=wire(exercise("create"),true);
   mp::BrowserPasskeyRequest req{origin,rp,b64(QByteArray(32,char(71))),"01234567-89ab-4def-8012-3456789abcde",{},true,"CQgH","fixture-browser-user"};
   require(mp::validPasskeyRegistration(req,registration),"actual native registration valid exact RP/client/public key");
   const auto id=registration.value("credentialId").toString(),pub=registration.value("publicKey").toString();
   const auto registered=vaultDigest(data);require(registered!=before,"actual synthetic native registration committed");
   require(!exercise("exclude",id).value("accepted").toBool()&&vaultDigest(data)==registered,"actual duplicate exclusion no second registration");
   req.create=false;req.challenge=b64(QByteArray(32,char(72)));req.allow=QJsonArray{id};
   auto assertion=wire(exercise("get",id),false);
   require(assertion.value("credentialId")==id&&assertion.value("userHandle")=="CQgH"&&signedBy(req,assertion,pub),"actual new native passkey 0x0d exact assertion signature");
   req.allow=QJsonArray{};assertion=wire(exercise("discover",id),false);
   require(assertion.value("credentialId")==id&&assertion.value("userHandle")=="CQgH"&&signedBy(req,assertion,pub),"actual discoverable new credential signature");
   require(!exercise("wrong-rp",id).value("accepted").toBool()&&!exercise("wrong-origin",id).value("accepted").toBool()&&!exercise("frame",id).value("accepted").toBool(),"actual wrong RP/origin/frame denied");
   const auto final=vaultDigest(data);require(final==registered,"actual assertions and negatives do not mutate fixture vault");
   b.routeWitness("native-ceremony");require(b.served>=8&&b.unexpected==0,"exact private real native ceremony routes");
   b.closeNaturally();
   writeFile(out+"/native-ceremony.json",QJsonDocument(QJsonObject{{"real_extension",true},{"real_native_host",true},{"native_popup",true},{"shared_generator_settings",true},{"register",true},{"excluded",true},{"cancel",true},{"explicit_get",true},{"discoverable_get",true},{"signed_flags",13},{"wrong_rp",true},{"wrong_origin",true},{"frame_denied",true},{"trusted_keyboard",true},{"synthetic_vault_changed_only_registration",true},{"vault_before_sha256",QString::fromLatin1(before.toHex())},{"vault_registered_sha256",QString::fromLatin1(registered.toHex())},{"vault_after_sha256",QString::fromLatin1(final.toHex())},{"natural_exit",true}}).toJson(QJsonDocument::Indented));
   std::puts("MYPASS_GENUINE_PRIVATE_BRAVE_NEW_NATIVE_PASSKEY_CREATE_ASSERT_PASS");return 0;
 }catch(const std::exception& e){std::fprintf(stderr,"private native browser ceremony failed: %s\n",e.what());return 1;}
}
