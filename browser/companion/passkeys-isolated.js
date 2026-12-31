// Isolated bridge only on the browser-authorized top-level HTTPS document.
// The worker derives origin from its Port.sender, never from a page message.
(()=>{
  if(window!==top||location.protocol!=='https:'||document.prerendering)return
  const channel='mypass-browser-passkey-v2'
  let active=null
  window.addEventListener('message',event=>{
    if(event.source!==window||event.origin!==location.origin||event.data?.channel!==channel)return
    const m=event.data
    if(m.action==='cancel'&&active?.id===m.request){active.port.disconnect();active=null;return}
    if(m.action!=='request'||active||typeof m.request!=='string'||document.visibilityState!=='visible'||!navigator.userActivation.hasBeenActive)return
    const create=Object.hasOwn(m,'excludeCredentialIds')
    if(create===Object.hasOwn(m,'allowCredentialIds'))return
    const port=chrome.runtime.connect({name:'mypass-portable-passkey-v2'})
    const job={id:m.request,port};active=job
    const reply=result=>{if(active!==job)return;active=null;
      window.postMessage({channel,action:'result',request:job.id,result},location.origin)
      try{port.disconnect()}catch{}
    }
    port.onMessage.addListener(reply)
    port.onDisconnect.addListener(()=>reply({status:create?'denied':'unavailable'}))
    window.postMessage({channel,action:'accepted',request:job.id},location.origin)
    const base={request:m.request,rpId:m.rpId,challenge:m.challenge,timeout:m.timeout}
    port.postMessage(create?{...base,excludeCredentialIds:m.excludeCredentialIds,userHandle:m.userHandle,username:m.username}:
      {...base,allowCredentialIds:m.allowCredentialIds})
  })
  document.addEventListener('visibilitychange',()=>{if(document.visibilityState==='hidden'&&active){const job=active;active=null;job.port.disconnect();window.postMessage({channel,action:'result',request:job.id,result:{status:'denied'}},location.origin)}})
  window.addEventListener('pagehide',()=>{active?.port.disconnect();active=null})
})()
