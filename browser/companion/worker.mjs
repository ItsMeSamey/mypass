import {fill} from './fill.mjs'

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

// Portable passkeys: separate per-document native port, no active-tab
// estimation, no page-supplied origin, and disconnect revokes pending approval.
import {requestFromSender,validateResponse} from './passkey-protocol.mjs'
let passkeyBusy=false
chrome.runtime.onConnect.addListener(port=>{
  if(port.name!=='mypass-portable-passkey-v2')return
  const sender=port.sender
  let native=null,started=false,finished=false,timer=null,owns=false
  const close=(result)=>{
    if(finished)return;finished=true;clearTimeout(timer);chrome.permissions.onRemoved.removeListener(revoked);if(owns){passkeyBusy=false;owns=false}
    if(result)try{port.postMessage(result)}catch{}
    try{native?.disconnect()}catch{}
    try{port.disconnect()}catch{}
  }
  const revoked=async()=>{if(!finished&&owns){try{if(!await chrome.permissions.contains({origins:['https://*/*']}))close({status:'denied'})}catch{close({status:'denied'})}}}
  chrome.permissions.onRemoved.addListener(revoked)
  port.onDisconnect.addListener(()=>close(null))
  port.onMessage.addListener(async message=>{
    // A registration may already have been committed when the host exits.
    // Only a correlated explicit 'unavailable' reply can hand it back.
    const failed={status:message && Object.hasOwn(message,'excludeCredentialIds')?'denied':'unavailable'}
    if(started||passkeyBusy){close(failed);return}
    started=true
    const request=requestFromSender(message,sender,chrome.runtime.id)
    if(!request){close(failed);return}
    let granted=false
    try{granted=await chrome.permissions.contains({origins:['https://*/*']})}catch{}
    if(finished)return
    if(!granted||passkeyBusy){close(failed);return}
    passkeyBusy=true;owns=true
    try{
      native=chrome.runtime.connectNative('dev.itsmesamey.mypass')
      // The one-shot helper exits after flushing its reply. Validation can
      // outlive the native port, but never the requesting document or timeout.
      let received=false
      native.onDisconnect.addListener(()=>{if(!received)close(failed)})
      native.onMessage.addListener(async response=>{
        if(finished)return
        if(received){close({status:'denied'});return}
        received=true
        if(response===false){close(failed);return}
        const result=await validateResponse(response,request).catch(()=>null)
        close(result??{status:'denied'})
      })
      timer=setTimeout(()=>close({status:'denied'}),message.timeout)
      native.postMessage(request)
    }catch{close(failed)}
  })
})
