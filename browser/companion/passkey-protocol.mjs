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
function validUsername(name) {
  return typeof name==='string' && name.length<=1024 && !!name.trim() &&
    !/[\p{Cc}\p{Cs}]/u.test(name) && new TextEncoder().encode(name).length<=1024
}
export function requestFromSender(message,sender,extensionId) {
  const origin=senderOrigin(sender,extensionId)
  if(!origin||!message)return null
  const create=Object.hasOwn(message,'excludeCredentialIds')
  const keys=create?'challenge,excludeCredentialIds,request,rpId,timeout,userHandle,username':
    'allowCredentialIds,challenge,request,rpId,timeout'
  const ids=create?message.excludeCredentialIds:message.allowCredentialIds
  if(Object.keys(message).sort().join(',')!==keys||
     !uuid.test(message.request)||typeof message.rpId!=='string'||!dns.test(message.rpId)||message.rpId.length>253||
     !decode(message.challenge,16,1024)||!Array.isArray(ids)||ids.length>128||
     !Number.isInteger(message.timeout)||message.timeout<1000||message.timeout>65000)return null
  const host=new URL(origin).hostname
  if(host!==message.rpId&&!host.endsWith('.'+message.rpId))return null
  const seen=new Set()
  for(const id of ids)if(!decode(id,1,1023)||seen.has(id))return null;else seen.add(id)
  const common={v:2,request:message.request,origin,rpId:message.rpId,challenge:message.challenge}
  if(!create)return {...common,allowCredentialIds:ids}
  if(!decode(message.userHandle,1,64)||!validUsername(message.username))return null
  return {...common,excludeCredentialIds:ids,userHandle:message.userHandle,username:message.username}
}

const hex=s=>Uint8Array.from(s.match(/../g),n=>parseInt(n,16))
const same=(a,b)=>a.length===b.length&&a.every((v,i)=>v===b[i])
// Only the native provider's fixed ES256/none encoding is supported. Verify
// that all three representations refer to the same ID and public key.
const spkiPrefix=hex('3059301306072a8648ce3d020106082a8648ce3d03010703420004')
const nonePrefix=hex('a363666d74646e6f6e656761747453746d74a068617574684461746158a4')
async function registrationResponse(r,request) {
  if(!r||Object.keys(r).sort().join(',')!=='attestationObject,authenticatorData,clientDataJSON,credentialId,publicKey')return null
  const id=decode(r.credentialId,32,32),auth=decode(r.authenticatorData,164,164),key=decode(r.publicKey,91,91),
    client=decode(r.clientDataJSON,1,4096),att=decode(r.attestationObject,nonePrefix.length+164,nonePrefix.length+164)
  if(!id||!auth||!key||!client||!att||request.excludeCredentialIds.includes(r.credentialId)||
     auth[32]!==0x4d||auth.slice(33,54).some(Boolean)||auth[54]!==32||!same(auth.slice(55,87),id)||
     !same(att.slice(0,nonePrefix.length),nonePrefix)||!same(att.slice(nonePrefix.length),auth)||
     !same(key.slice(0,27),spkiPrefix)||
     !same(auth.slice(87),[...hex('a5010203262001215820'),...key.slice(27,59),...hex('225820'),...key.slice(59)]))return null
  try {
    const c=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(client))
    if(Object.keys(c).sort().join(',')!=='challenge,crossOrigin,origin,type'||c.type!=='webauthn.create'||
       c.challenge!==request.challenge||c.origin!==request.origin||c.crossOrigin!==false)return null
    const hash=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(request.rpId))
    if(!same(auth.slice(0,32),new Uint8Array(hash)))return null
    await crypto.subtle.importKey('spki',key,{name:'ECDSA',namedCurve:'P-256'},false,['verify'])
  } catch{return null}
  return {status:'ok',registration:r}
}
export async function validateResponse(result,request) {
  if(!result||Object.keys(result).length!==5||result.v!==2||result.request!==request.request||
     result.origin!==request.origin||result.rpId!==request.rpId)return null
  if(result.status==='unavailable'||result.status==='denied')return {status:result.status}
  if(Object.hasOwn(request,'excludeCredentialIds'))return registrationResponse(result.registration,request)
  const a=result.assertion
  if(!a||Object.keys(a).sort().join(',')!=='authenticatorData,clientDataJSON,credentialId,signature,userHandle')return null
  const cred=decode(a.credentialId,1,1023),handle=decode(a.userHandle,1,64),auth=decode(a.authenticatorData,37,37),
    sig=decode(a.signature,1,80),client=decode(a.clientDataJSON,1,4096)
  const listed=request.allowCredentialIds.includes(a.credentialId)
  if(!cred||!auth||!sig||!client||(request.allowCredentialIds.length&&!listed)||
     !(handle||(listed&&a.userHandle===''))||
     // Require user presence, user verification and backup eligibility.
     // A new vault passkey can still be waiting for its first backup.
     (auth[32]!==0x0d&&auth[32]!==0x1d)||auth.slice(33).some(Boolean))return null
  const hash=new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(request.rpId)))
  if(hash.some((b,i)=>b!==auth[i]))return null
  try{
    const c=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(client))
    if(Object.keys(c).sort().join(',')!=='challenge,crossOrigin,origin,type'||c.type!=='webauthn.get'||
       c.challenge!==request.challenge||c.origin!==request.origin||c.crossOrigin!==false)return null
  }catch{return null}
  return {status:'ok',assertion:handle?a:{...a,userHandle:null}}
}
