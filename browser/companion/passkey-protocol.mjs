// Only the browser-authenticated isolated content-script sender establishes
// the origin. No active-tab guess, page origin claim or global WebAuthn proxy.
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
const dns = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/

export function decode(value, low, high) {
  if(typeof value !== 'string'||value.length>high*2||!/^[A-Za-z0-9_-]+$/.test(value))return null
  try {
    const raw=atob(value.replaceAll('-','+').replaceAll('_','/'))
    const bytes=Uint8Array.from(raw,c=>c.charCodeAt(0))
    if(bytes.length<low||bytes.length>high||btoa(raw).replaceAll('+','-').replaceAll('/','_').replaceAll('=','')!==value)return null
    return bytes
  } catch{return null}
}
export function senderOrigin(sender,extensionId) {
  try {
    if(sender?.id!==extensionId||sender.frameId!==0||!sender.tab||sender.tab.incognito||
       !sender.documentId||(sender.documentLifecycle&&sender.documentLifecycle!=='active')||
       typeof sender.origin!=='string'||typeof sender.url!=='string')return null
    const u=new URL(sender.url), origin=new URL(sender.origin)
    if(u.origin!==sender.origin||origin.origin!==sender.origin||origin.protocol!=='https:'||
       !dns.test(origin.hostname)||origin.username||origin.password||origin.hostname.length>253)return null
    return sender.origin
  }catch{return null}
}
export function requestFromSender(message,sender,extensionId) {
  const origin=senderOrigin(sender,extensionId)
  if(!origin||!message||Object.keys(message).sort().join(',')!=='allowCredentialIds,challenge,request,rpId,timeout'||
     !uuid.test(message.request)||typeof message.rpId!=='string'||!dns.test(message.rpId)||message.rpId.length>253||
     !decode(message.challenge,16,1024)||!Array.isArray(message.allowCredentialIds)||message.allowCredentialIds.length>128||
     !Number.isInteger(message.timeout)||message.timeout<1000||message.timeout>65000)return null
  const host=new URL(origin).hostname
  if(host!==message.rpId&&!host.endsWith('.'+message.rpId))return null
  const seen=new Set()
  for(const id of message.allowCredentialIds)if(!decode(id,1,1023)||seen.has(id))return null;else seen.add(id)
  return {v:2,request:message.request,origin,rpId:message.rpId,challenge:message.challenge,
    allowCredentialIds:message.allowCredentialIds}
}
export async function validateResponse(result,request) {
  if(!result||Object.keys(result).length!==5||result.v!==2||result.request!==request.request||
     result.origin!==request.origin||result.rpId!==request.rpId)return null
  if(result.status==='unavailable'||result.status==='denied')return {status:result.status}
  const a=result.assertion
  if(!a||Object.keys(a).sort().join(',')!=='authenticatorData,clientDataJSON,credentialId,signature,userHandle')return null
  const cred=decode(a.credentialId,1,1023),handle=decode(a.userHandle,1,64),auth=decode(a.authenticatorData,37,37),
    sig=decode(a.signature,1,80),client=decode(a.clientDataJSON,1,4096)
  if(!cred||!handle||!auth||!sig||!client||
     (request.allowCredentialIds.length&&!request.allowCredentialIds.includes(a.credentialId))||
     auth[32]!==0x1d||auth.slice(33).some(Boolean))return null
  const hash=new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(request.rpId)))
  if(hash.some((b,i)=>b!==auth[i]))return null
  try{
    const c=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(client))
    if(Object.keys(c).sort().join(',')!=='challenge,crossOrigin,origin,type'||c.type!=='webauthn.get'||
       c.challenge!==request.challenge||c.origin!==request.origin||c.crossOrigin!==false)return null
  }catch{return null}
  return {status:'ok',assertion:a}
}
