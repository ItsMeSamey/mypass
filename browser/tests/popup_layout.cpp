#include "browser_cdp.hpp"
static const QString mock=R"JS((()=>{
  let eligible=false, queue=[],granted=false,prefs={length:64,classes:15,avoid:true};window.__sent=[];window.__watchArgs=[];window.__featureEvents=[];
  window.__setEligible=value=>{eligible=value;const pending=queue;queue=[];for(const done of pending)done([{frameId:0,documentId:'synthetic-doc',result:eligible}])};
  window.chrome = {
    runtime:{getURL:path=>new URL(path,location.origin).href,sendMessage:async x=>{if(x.action==='generator-settings'){if(x.field==='length')prefs.length=x.value;return {...prefs}}if(x.action==='feature-status')return {revision:'12345678-1234-4abc-8abc-123456789abc',broad:granted,detect:true,passkeys:granted,matches:granted?1:0};if(x.action==='feature-set'){window.__featureEvents.push({feature:x.feature,enabled:x.enabled});return {revision:'12345678-1234-4abc-8abc-123456789abc',broad:granted,detect:true,passkeys:granted,matches:granted?1:0}}window.__sent.push(x);return true}},
    extension:{getViews:()=>[window]},permissions:{contains:async()=>granted,request:async()=>{window.__featureEvents.push({trusted:navigator.userActivation.isActive});granted=true;return true}},
    scripting:{executeScript:async p=>{window.__watchArgs.push({target:p.target,args:p.args,world:p.world});if(p.args.length===4)return new Promise(resolve=>queue.push(resolve));return [{frameId:0,documentId:'synthetic-doc',result:eligible}]}},
    tabs:{query:async()=>[{id:1,windowId:2,url:'https://login.example.test/signin',status:'complete',favIconUrl:'https://login.example.test/icon'}],onUpdated:{addListener(){}},onActivated:{addListener(){}}}
  };
})())JS";
static const QString form="<form method=post action='/session'><input autocomplete=username><input type=password autocomplete=current-password><button>Sign in</button></form>";

int main(int argc,char**argv){QCoreApplication app(argc,argv);if(argc!=5)return 2;::signal(SIGPIPE,SIG_IGN);
 try{
  Browser b(QString::fromLocal8Bit(argv[1]),QString::fromLocal8Bit(argv[2]),QString::fromLocal8Bit(argv[3]),QString::fromLocal8Bit(argv[4]));
  auto version=b.call("Browser.getVersion");const auto product=version.value("product").toString();require(product.contains("Chrome")||product.contains("Brave"),"real Chromium-derived browser version");
  auto p=b.page();b.call("Page.addScriptToEvaluateOnNewDocument",{{"source",mock}},p);b.metrics(p,800,"light",false);b.navigate(p,"https://popup.test/popup.html");
  b.wait(p,"document.getElementById('siteStatus').hidden&&window.__watchArgs.length>=2","actual popup initial detector");
  b.truth(p,"document.getElementById('fill').hidden&&document.getElementById('generatorPanel').hidden&&document.getElementById('generatorPanel').inert&&document.body.offsetWidth===800&&document.body.offsetHeight===560&&document.documentElement.scrollWidth<=innerWidth","comfortable no-login default");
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
  const auto geometry=b.eval(p,"[document.body.offsetWidth,document.body.offsetHeight,document.querySelector('nav').getBoundingClientRect().top]");
  b.eval(p,"document.getElementById('settingsTab').focus()");b.enter(p);b.wait(p,"!document.getElementById('settingsPanel').hidden&&!document.getElementById('siteAccess').disabled","actual settings tab");
  b.truth(p,"!document.getElementById('siteAccess').hidden&&!document.getElementById('passkeys')","no passkeys off switch, real access action only");
  b.eval(p,"document.getElementById('siteAccess').focus()");b.enter(p);b.wait(p,"document.getElementById('siteAccess').hidden","trusted browser site permission gesture");
  b.truth(p,"window.__featureEvents.length===1&&window.__featureEvents[0].trusted===true&&window.__sent.length===1","permission gesture only, no credential transaction");
  require(b.eval(p,"[document.body.offsetWidth,document.body.offsetHeight,document.querySelector('nav').getBoundingClientRect().top]")==geometry,"settings keep exact popup geometry");
  b.screenshot(p,"popup-light-settings.png");
  b.eval(p,"window.__setEligible(false)");b.wait(p,"document.getElementById('fill').hidden","reactive removal");
  b.eval(p,"document.getElementById('generatorTab').focus()");b.enter(p);b.wait(p,"!document.getElementById('generatorPanel').hidden&&document.getElementById('password').value.length===64","actual keyboard generator tab and shared settings");
  b.truth(p,R"JS((()=>{const p=document.getElementById('password'),a=document.querySelector('.secret-actions');const x=p.getBoundingClientRect(),y=a.getBoundingClientRect();return document.activeElement.id==='generatorTab'&&!document.getElementById('generatorPanel').inert&&p.value.length===64&&!/[01IlO•]/.test(p.value)&&p.scrollWidth<=p.clientWidth&&p.scrollHeight<=p.clientHeight&&x.width>=740&&y.top>=x.bottom&&['show','again','copy'].every(id=>document.getElementById(id).getBoundingClientRect().width<=36)&&getComputedStyle(document.querySelector('main')).scrollbarWidth==='thin'})())JS","full generated value, separate compact actions and thin scrollbar");
  require(b.eval(p,"[document.body.offsetWidth,document.body.offsetHeight,document.querySelector('nav').getBoundingClientRect().top]")==geometry,"generator exact popup geometry");
  b.screenshot(p,"popup-light-generator.png");
  b.eval(p,"window.__original=document.getElementById('password').value;document.getElementById('generatorTab').focus()");b.enter(p);b.truth(p,"document.getElementById('password').value===window.__original","same active generator tab does not regenerate");
  b.eval(p,"document.getElementById('vaultTab').focus()");b.enter(p);b.eval(p,"document.getElementById('generatorTab').focus()");b.enter(p);
  b.wait(p,"document.getElementById('password').value===window.__original","returning visible generator retains exact value");
  b.eval(p,"window.__first=document.getElementById('password').value;document.getElementById('show').focus()");b.enter(p);b.truth(p,"document.getElementById('password').value==='•'.repeat(64)","keyboard eye masks all characters");
  b.eval(p,"document.getElementById('vaultTab').focus()");b.enter(p);b.eval(p,"document.getElementById('generatorTab').focus()");b.enter(p);b.wait(p,"document.getElementById('password').value==='•'.repeat(64)","explicitly masked value remains masked across tabs");b.eval(p,"document.getElementById('show').focus()");
  b.enter(p);b.truth(p,"document.getElementById('password').value===window.__first","keyboard eye restores exact value");
  b.eval(p,"document.getElementById('again').focus()");b.enter(p);b.truth(p,"document.getElementById('password').value.length===64&&document.getElementById('password').value!==window.__first","keyboard regenerate preserves settings");
  b.metrics(p,800,"dark",true);b.truth(p,"document.documentElement.scrollWidth<=innerWidth&&document.body.offsetHeight===560&&getComputedStyle(document.querySelector('nav button')).transitionDuration==='0s'","dark reduced motion geometry");
  b.screenshot(p,"popup-dark-generator.png");
  b.eval(p,"document.getElementById('vaultTab').focus()");b.enter(p);b.wait(p,"document.getElementById('generatorPanel').hidden","keyboard vault tab");b.truth(p,"document.getElementById('generatorPanel').inert&&document.activeElement.id==='vaultTab'","hidden value and focus respected");
  auto d=b.page();b.metrics(d,700,"light",true);b.navigate(d,"https://login.example.test/signin");
  b.truth(d,"(async()=>{window.__login=(await import('/fill.mjs')).login;return __login(location.href,null)===false})()","real DOM no fields");
  b.truth(d,"(async()=>{const p=__login(location.href,null,null,false);setTimeout(()=>document.getElementById('fixture').innerHTML="+quote(form)+",25);return await p===true})()","real mutation observer discovers form");
  b.truth(d,"(()=>{const name=document.querySelector('input[autocomplete=username]'),pwd=document.querySelector('input[type=password]');let reads=0;for(const field of [name,pwd])Object.defineProperty(field,'value',{configurable:true,get(){reads++;throw Error('passive value access')}});const eligible=__login(location.href,null,null,null,true);const write=__login(location.href,{origin:location.origin,username:'synthetic-user',password:'synthetic-secret'},null,null,true);const watch=__login(location.href,null,null,false,true);for(const field of [name,pwd])delete field.value;return eligible===true&&write===false&&watch===false&&reads===0})()","actual passive structural detection reads neither input and cannot deliver");
  b.truth(d,"(async()=>{const p=__login(location.href,null,null,true);setTimeout(()=>document.querySelector('input[type=password]').readOnly=true,25);return await p===false})()","real mutation observer removes readonly form");
  for(const auto& bad:QStringList{form+form,QString(form).replace("method=post","method=get"),QString(form).replace("/session","https://other.example.test/session"),QString(form).replace("current-password","new-password"),QString(form).replace("type=password","type=password hidden")}){
    b.truth(d,"(()=>{document.getElementById('fixture').innerHTML="+quote(bad)+";return __login(location.href,null)===false})()","real unsafe form rejects");
  }
  b.truth(d,"(async()=>{document.getElementById('fixture').innerHTML="+quote(form)+";let submits=0,inputs=0;document.querySelector('form').addEventListener('submit',e=>{e.preventDefault();submits++});document.querySelector('form').addEventListener('input',()=>inputs++);const wall=Date.now(),mono=performance.timeOrigin+performance.now();const bounds={wallFloor:wall,wallDeadline:wall+10000,monoFloor:mono,monoDeadline:mono+10000};const ok=__login(location.href,{origin:location.origin,username:'synthetic-user',password:'synthetic-password'},bounds);return ok===true&&submits===0&&inputs===2&&document.querySelector('input[type=password]').value==='synthetic-password'})()","real synthetic explicit fill without submit");
  b.truth(d,"__login(location.href,null)===false","nonempty password never eligible or overwritten");
  b.truth(d,"(()=>{document.getElementById('fixture').innerHTML="+quote(form)+";const name=document.querySelector('input[autocomplete=username]');name.value='synthetic-user';let reads=0;Object.defineProperty(name,'value',{configurable:true,get(){reads++;throw Error('unexpected username read')}});const eligible=__login(location.href,null);delete name.value;return eligible===true&&reads===0&&name.value==='synthetic-user'})()","prefilled detection does not read username");
  b.truth(d,"(()=>{const form=document.querySelector('form'),name=form.querySelector('input[autocomplete=username]'),pwd=form.querySelector('input[type=password]');let names=0,passwords=0,submits=0;name.addEventListener('input',()=>names++);pwd.addEventListener('input',()=>passwords++);form.addEventListener('submit',e=>{e.preventDefault();submits++});const wall=Date.now(),mono=performance.timeOrigin+performance.now(),bounds={wallFloor:wall,wallDeadline:wall+10000,monoFloor:mono,monoDeadline:mono+10000},credentials={origin:location.origin,username:'synthetic-user',password:'synthetic-password'};const rejected=__login(location.href,{...credentials,username:'different-user'},bounds);if(rejected!==false||name.value!=='synthetic-user'||pwd.value!==''||names||passwords||submits)return false;const accepted=__login(location.href,credentials,bounds);return accepted===true&&name.value==='synthetic-user'&&pwd.value==='synthetic-password'&&names===0&&passwords===1&&submits===0})()","selected matching prefilled account fills only password; mismatch writes neither");
  b.routeWitness("baseline");
  require(b.served>=8&&b.unexpected==0,"only exact private baseline synthetic browser routes");
  writeFile(b.out+"/baseline-browser.json",QJsonDocument(QJsonObject{{"baseline_popup_geometry",true},{"dynamic_dom",true},{"keyboard",true},{"unsafe_form_cases",5},{"fill_no_submit",true},{"screenshots",5},{"real_extension_installed",false},{"native_host",false},{"real_vault",false}}).toJson(QJsonDocument::Indented));
  std::puts("MYPASS_GENUINE_PRIVATE_BRAVE_BASELINE_POPUP_DOM_PASS");std::fflush(stdout);
  b.closePage(d);b.closePage(p);
  b.closeNaturally();
  std::puts("MYPASS_GENUINE_PRIVATE_BRAVE_BASELINE_NATURAL_EXIT");return 0;
 }catch(const std::exception&e){std::fprintf(stderr,"private browser fixture failed: %s\n",e.what());return 1;}
}
