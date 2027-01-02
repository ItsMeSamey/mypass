import {fill} from './fill.mjs'
import {generatorController} from './generator-settings.mjs'
const generator=generatorController(chrome)

// Browser popups close when desktop MyPass takes focus. Keep one request in memory.
let busy = false
chrome.runtime.onMessage.addListener((message,sender,reply) => {
  if (busy || sender.id !== chrome.runtime.id || sender.tab ||
      sender.url !== chrome.runtime.getURL('popup.html') || message?.action !== 'fill' ||
      typeof message.documentId !== 'string' || !message.documentId || typeof message.documentUrl !== 'string') return false
  busy = true
  fill(chrome,message).then(reply, () => reply(false)).finally(() => { busy = false })
  return true
})

// Separate durable passive detection and explicit passkey ownership.
import {requestFromSender,validateResponse} from './passkey-protocol.mjs'
import {createFeatureController} from './feature-controller.mjs'
import {currentDetectorOwner} from './detector-admission.mjs'
const nativeClosers=new Map(),nativeTabs=new Map(),tabs=new Map(),badgeWrites=new Map()
let nativeGeneration=0,passkeyBusy=false
const tabGeneration=id=>tabs.get(id)?.generation??0
const nativeTabGeneration=id=>nativeTabs.get(id)??0
function retireNativeTab(id){
  nativeTabs.set(id,nativeTabGeneration(id)+1)
  for(const [close,tabId] of [...nativeClosers])if(tabId===id)close({status:'denied'})
}
async function passkeyDocument(sender,generation){
  try{
    const id=sender?.tab?.id
    if(!Number.isInteger(id)||id<0||sender.documentLifecycle!=='active'||typeof sender.documentId!=='string'||!sender.documentId)return false
    const tab=await chrome.tabs.get(id)
    const current=t=>t?.id===id&&!t.incognito&&!t.discarded&&!t.pendingUrl&&
      ['loading','complete'].includes(t.status)&&new URL(t.url).origin===sender.origin
    if(!current(tab)||generation!==nativeTabGeneration(id))return false
    const probe=await chrome.scripting.executeScript({target:{tabId:id,frameIds:[0]},world:'ISOLATED',
      func:()=>window===top&&!document.prerendering?location.origin:null})
    return Array.isArray(probe)&&probe.length===1&&probe[0].frameId===0&&
      probe[0].documentId===sender.documentId&&probe[0].result===sender.origin&&
      generation===nativeTabGeneration(id)
  }catch{return false}
}
function retireNative(){
  ++nativeGeneration
  for(const close of [...nativeClosers.keys()])close({status:'denied'})
}
function badge(id,generation,eligible){
  const before=badgeWrites.get(id)??Promise.resolve()
  const work=before.catch(()=>{}).then(async()=>{
    if(tabGeneration(id)!==generation)return
    try{await chrome.action.setBadgeText({tabId:id,text:eligible?'•':''})}catch{}
  })
  badgeWrites.set(id,work)
  work.finally(()=>{if(badgeWrites.get(id)===work)badgeWrites.delete(id)})
}
function retireTab(id){
  const generation=tabGeneration(id)+1
  tabs.set(id,{generation,owner:null});badge(id,generation,false)
}
function invalidateDetectors(){
  for(const id of tabs.keys())retireTab(id)
}
const features=createFeatureController(chrome,{retireNative,invalidateDetectors,tabGeneration})
async function wakeActive(){
  try{
    const active=await chrome.tabs.query({active:true,lastFocusedWindow:true})
    if(active?.length===1)await features.wake(active[0].id)
  }catch{}
}
async function nativeOwner(sender,generation,documentGeneration){
  for(let i=0;i<2;++i){
    const owner=await features.passkeyOwner()
    if(!owner||!await passkeyDocument(sender,documentGeneration)||generation!==nativeGeneration||
      documentGeneration!==nativeTabGeneration(sender?.tab?.id))return null
    if(owner.epoch===features.epoch())return owner
  }
  return null
}
const popupSender=sender=>sender?.id===chrome.runtime.id&&!sender.tab&&sender.url===chrome.runtime.getURL('popup.html')
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
chrome.runtime.onMessage.addListener((message,sender,reply)=>{
  const keys=Object.keys(message??{}).sort().join(',')
  if(popupSender(sender)&&message?.action==='generator-settings'){generator(message).then(reply,()=>reply(null));return true}
  if(popupSender(sender)&&message?.action==='feature-status'&&keys==='action'){
    features.status().then(value=>{reply(value);void wakeActive()},()=>reply(null));return true
  }
  if(popupSender(sender)&&message?.action==='feature-set'&&keys==='action,enabled,feature,revision'&&
    message.feature==='detect'&&typeof message.enabled==='boolean'&&
    typeof message.revision==='string'&&uuid.test(message.revision)){
    features.set(message.feature,message.enabled,message.revision)
      .then(value=>{reply(value);void wakeActive()},()=>reply(null));return true
  }
  if(!['detector-ready','detector-state'].includes(message?.action))return false
  const id=sender?.tab?.id,generation=tabGeneration(id),epoch=features.epoch()
  void currentDetectorOwner(chrome,sender,message).then(owner=>{
    if(!owner||generation!==tabGeneration(id)||epoch!==features.epoch()){reply(false);return}
    const current=tabs.get(id)
    if(message.action==='detector-ready'){
      if(current?.owner&&current.owner.documentId!==owner.documentId){retireTab(id);reply(false);void features.wake(id);return}
      tabs.set(id,{generation,owner});badge(id,generation,false);reply({revision:owner.revision});return
    }
    if(current?.owner?.documentId!==owner.documentId||current.owner.revision!==owner.revision){reply(false);return}
    badge(id,generation,message.eligible);reply(true)
  },()=>reply(false))
  return true
})
chrome.tabs.onUpdated.addListener((id,change,tab)=>{
  if(change.status==='loading')retireNativeTab(id)
  if(change.url!==undefined||change.status==='loading')retireTab(id)
  if(change.status==='complete'&&tab.active)void features.wake(id)
})
chrome.tabs.onActivated.addListener(({tabId})=>{void features.wake(tabId)})
chrome.tabs.onRemoved.addListener(id=>{retireNativeTab(id);retireTab(id);tabs.delete(id);nativeTabs.delete(id)})
for(const [event,added] of [[chrome.permissions.onAdded,true],[chrome.permissions.onRemoved,false]])
  event.addListener(change=>{void features.permissionsChanged(added,change).then(wakeActive,()=>{})})
void features.startup().then(wakeActive,()=>{})

// One native credential request per original active document, never a
// page-selected origin. Both current grant and durable passkey generation
// independently fence native connect and the asynchronous validated reply.
chrome.runtime.onConnect.addListener(port=>{
  if(port.name!=='mypass-portable-passkey-v2')return
  const sender=port.sender,generation=nativeGeneration,documentGeneration=nativeTabGeneration(sender?.tab?.id)
  let native=null,started=false,finished=false,timer=null,owns=false
  const close=result=>{
    if(finished)return;finished=true;clearTimeout(timer);nativeClosers.delete(close)
    if(owns){passkeyBusy=false;owns=false}
    if(result)try{port.postMessage(result)}catch{}
    try{native?.disconnect()}catch{}
    try{port.disconnect()}catch{}
  }
  nativeClosers.set(close,sender?.tab?.id)
  port.onDisconnect.addListener(()=>close(null))
  port.onMessage.addListener(async message=>{
    // Registration may already be committed when its host exits. Only a
    // correlated explicit unavailable reply can hand it back to the browser.
    const failed={status:message&&Object.hasOwn(message,'excludeCredentialIds')?'denied':'unavailable'}
    if(started||passkeyBusy){close(failed);return}
    started=true
    const request=requestFromSender(message,sender,chrome.runtime.id)
    if(!request){close(failed);return}
    const owner=await nativeOwner(sender,generation,documentGeneration)
    if(finished)return
    if(!owner||owner.epoch!==features.epoch()||generation!==nativeGeneration||documentGeneration!==nativeTabGeneration(sender?.tab?.id)||passkeyBusy){close(failed);return}
    passkeyBusy=true;owns=true
    try{
      native=chrome.runtime.connectNative('dev.itsmesamey.mypass')
      let received=false
      native.onDisconnect.addListener(()=>{if(!received)close(failed)})
      native.onMessage.addListener(async response=>{
        if(finished)return
        if(received){close({status:'denied'});return}
        received=true
        if(response===false){close(failed);return}
        const result=await validateResponse(response,request).catch(()=>null)
        const current=await nativeOwner(sender,generation,documentGeneration)
        if(finished)return
        if(!current||current.revision!==owner.revision||current.epoch!==features.epoch()||generation!==nativeGeneration||documentGeneration!==nativeTabGeneration(sender?.tab?.id)){
          close({status:'denied'});return
        }
        close(result??{status:'denied'})
      })
      timer=setTimeout(()=>close({status:'denied'}),message.timeout)
      native.postMessage(request)
    }catch{close(failed)}
  })
})
