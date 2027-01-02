// Passive structural indication only. No page values or native requests.
// Authorization uses the worker's original sender/document and durable owner.
;(() => {
  const classifier=globalThis.__mypassLoginFields
  if(globalThis.__mypassDetectorWake){globalThis.__mypassDetectorWake();return}
  if(typeof classifier!=='function'||window!==top)return
  const key='mypass.features.v1'
  const events=['focusin','focusout','change','scroll']
  const attrs=['type','autocomplete','method','target','action','disabled','readonly','hidden','aria-hidden','inert','style','class','form','formaction','formmethod','formtarget']
  let revision=null,epoch=0,observer=null,timer=null,last=null,retired=false
  const visible=()=>!document.prerendering&&document.visibilityState==='visible'
  function stop(){
    ++epoch;revision=null;last=null
    clearTimeout(timer);timer=null
    observer?.disconnect();observer=null
    for(const event of events)document.removeEventListener(event,schedule,true)
    window.removeEventListener('resize',schedule)
    window.removeEventListener('popstate',schedule)
    window.removeEventListener('hashchange',schedule)
  }
  function sample(){
    timer=null
    if(!revision||!visible())return
    const owner=revision
    let eligible=false
    try{eligible=classifier(location.href,null,null,null,true)===true}catch{}
    if(eligible===last)return
    last=eligible
    // Only an exact boolean and opaque feature-owner generation. Browser
    // provides sender tab, frame, URL and document ID to the worker itself.
    chrome.runtime.sendMessage({action:'detector-state',revision:owner,eligible}).catch(()=>{if(revision===owner&&last===eligible)last=null})
  }
  function schedule(){if(revision&&visible()&&timer===null)timer=setTimeout(sample,200)}
  async function start(){
    stop()
    if(retired||!visible())return
    const attempt=epoch
    try{
      const state=(await chrome.storage.local.get(key))[key]
      if(attempt!==epoch||retired||!visible()||state?.detect!==true||typeof state.detectRevision!=='string')return
      const answer=await chrome.runtime.sendMessage({action:'detector-ready',revision:state.detectRevision})
      if(attempt!==epoch||retired||!visible()||answer?.revision!==state.detectRevision)return
      revision=state.detectRevision
      observer=new MutationObserver(schedule)
      observer.observe(document,{subtree:true,childList:true,attributes:true,attributeFilter:attrs})
      for(const event of events)document.addEventListener(event,schedule,true)
      window.addEventListener('resize',schedule)
      window.addEventListener('popstate',schedule)
      window.addEventListener('hashchange',schedule)
      sample()
    }catch{if(attempt===epoch)stop()}
  }
  // Explicit original-worker retirement complements the durable policy fence.
  chrome.runtime.onMessage.addListener((message,sender)=>{if(sender.id===chrome.runtime.id&&!sender.tab&&message?.action==='detector-retire')stop()})
  chrome.storage.onChanged.addListener((changes,area)=>{if(area==='local'&&Object.hasOwn(changes,key))void start()})
  document.addEventListener('visibilitychange',()=>{if(visible())void start();else stop()})
  document.addEventListener('prerenderingchange',()=>{void start()})
  window.addEventListener('pagehide',()=>{retired=true;stop()})
  window.addEventListener('pageshow',()=>{if(retired){retired=false;void start()}})
  // Explicit active-document wake is idempotent with registered injection.
  globalThis.__mypassDetectorWake=()=>{if(!retired)void start()}
  void start()
})()
