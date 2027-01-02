import test from 'node:test'
import assert from 'node:assert/strict'
import {senderOrigin, requestFromSender, validateResponse} from '../companion/passkey-protocol.mjs'
const id='fixture-extension'
const sender={id,frameId:0,tab:{id:4,incognito:false},documentId:'fixture-document',
  documentLifecycle:'active',url:'https://login.example.com/path',origin:'https://login.example.com'}
const b64=bytes=>Buffer.from(bytes).toString('base64url')
const message={request:'12345678-1234-4abc-8abc-123456789abc',rpId:'example.com',
  challenge:b64(new Uint8Array(32).fill(7)),allowCredentialIds:[b64([1,2,3,4])],timeout:30000}
test('authoritative browser sender origin and top frame, never page origin or active tab',()=>{
  assert.equal(senderOrigin(sender,id),sender.origin)
  assert.equal(requestFromSender(message,sender,id).origin,sender.origin)
  for(const forged of [
    {...sender,frameId:1},{...sender,tab:{id:4,incognito:true}},{...sender,documentId:null},
    {...sender,documentLifecycle:'prerender'},{...sender,origin:'https://evil.invalid'},
    {...sender,url:'https://evil.invalid/'},{...sender,id:'wrong-extension'},{...sender,tab:null},
    {...sender,origin:'null'},{...sender,url:'http://login.example.com/'}
  ])assert.equal(requestFromSender(message,forged,id),null)
  assert.equal(requestFromSender({...message,origin:'https://evil.invalid'},sender,id),null)
  assert.equal(requestFromSender({...message,rpId:'evil.invalid'},sender,id),null)
  assert.equal(requestFromSender({...message,allowCredentialIds:['AQID','AQID']},sender,id),null)
})
test('exact assertion correlation, challenge, origin, RP hash, credential and flags',async()=>{
  const request=requestFromSender(message,sender,id)
  const auth=new Uint8Array(37)
  auth.set(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(request.rpId))))
  auth[32]=0x1d
  const client={type:'webauthn.get',challenge:request.challenge,origin:request.origin,crossOrigin:false}
  const assertion={credentialId:message.allowCredentialIds[0],userHandle:b64([5,6,7]),authenticatorData:b64(auth),
    signature:b64(new Uint8Array(64).fill(2)),clientDataJSON:b64(JSON.stringify(client))}
  const result={v:2,request:request.request,origin:request.origin,rpId:request.rpId,assertion}
  assert.equal((await validateResponse(result,request)).status,'ok')
  const absent={...result,assertion:{...assertion,userHandle:''}}
  assert.equal((await validateResponse(absent,request)).assertion.userHandle,null)
  for(const allowCredentialIds of [[],['AQID']])
    assert.equal(await validateResponse(absent,{...request,allowCredentialIds}),null)
  for(const userHandle of [null,undefined,0,'!',b64(new Uint8Array(65))])
    assert.equal(await validateResponse({...result,assertion:{...assertion,userHandle}},request),null)
  assert.equal(await validateResponse({...result,origin:'https://evil.invalid'},request),null)
  assert.equal(await validateResponse({...result,request:'wrong'},request),null)
  assert.equal(await validateResponse({...result,assertion:{...assertion,credentialId:'AQID'}},request),null)
  for(const changed of [{...client,challenge:'wrong'},{...client,origin:'https://evil.invalid'},{...client,crossOrigin:true}]){
    assert.equal(await validateResponse({...result,assertion:{...assertion,clientDataJSON:b64(JSON.stringify(changed))}},request),null)
  }
  for(const flags of [0x0d,0x1d,0x09,0x0c,0x15,0x05,0x4d]){
    auth[32]=flags
    const reply=await validateResponse({...result,assertion:{...assertion,authenticatorData:b64(auth)}},request)
    if(flags===0x0d||flags===0x1d)assert.equal(reply.status,'ok')
    else assert.equal(reply,null)
  }
  auth[32]=0x1d;auth[36]=1;assert.equal(await validateResponse({...result,assertion:{...assertion,authenticatorData:b64(auth)}},request),null)
  const {assertion:_,...binding}=result
  assert.deepEqual(await validateResponse({...binding,status:'unavailable'},request),{status:'unavailable'})
  assert.deepEqual(await validateResponse({...binding,status:'denied'},request),{status:'denied'})
})

test('page receives a null WebAuthn handle only for a requested credential',async()=>{
  const {readFileSync}=await import('node:fs')
  const {runInNewContext}=await import('node:vm')
  const location=new URL(sender.origin)
  const navigator={credentials:{get:()=>assert.fail('unexpected fallback')},userActivation:{hasBeenActive:true}}
  let receive
  const window={
    PublicKeyCredential:class {}, AuthenticatorAssertionResponse:class {},
    addEventListener:(_,fn)=>{receive=fn},removeEventListener:()=>{},
    postMessage:m=>{
      const client={type:'webauthn.get',challenge:m.challenge,origin:location.origin,crossOrigin:false}
      const assertion={credentialId:'AQIDBA',userHandle:null,authenticatorData:b64(new Uint8Array(37)),
        signature:'AQID',clientDataJSON:b64(JSON.stringify(client))}
      receive({source:window,origin:location.origin,data:{...m,action:'result',result:{status:'ok',assertion}}})
    }
  }
  runInNewContext(readFileSync(new URL('../companion/passkeys-main.js',import.meta.url),'utf8'),
    {...window,window,top:window,navigator,location,document:{visibilityState:'visible'},crypto,atob,btoa,
      Uint8Array,ArrayBuffer,TextDecoder,setTimeout,clearTimeout})
  const get=id=>navigator.credentials.get({publicKey:{challenge:new Uint8Array(32),
    allowCredentials:id?[{type:'public-key',id:Uint8Array.from(id)}]:[]}})
  const credential=await get([1,2,3,4])
  assert.equal(credential.response.userHandle,null)
  assert.equal(credential.toJSON().response.userHandle,null)
  await assert.rejects(get())
  await assert.rejects(get([1,2,3]))
})

// Existing real worker/crypto tests use the current durable browser authority
// model, not a fake passkey owner. Only Chrome's API boundary is modeled.
function workerChrome(runtime,event){
  const broad='https://*/*',scripts=new Map()
  let state
  for(const [name,world] of [['isolated','ISOLATED'],['main','MAIN']]){
    const id='mypass-passkey-'+name
    scripts.set(id,{id,js:['passkeys-'+name+'.js'],matches:[broad],runAt:'document_start',allFrames:false,world,persistAcrossSessions:true})
  }
  return {runtime,storage:{local:{get:async key=>({[key]:structuredClone(state)}),set:async value=>{state=structuredClone(value['mypass.features.v1'])}}},
    permissions:{contains:async()=>true,getAll:async()=>({origins:[broad]}),onAdded:event(),onRemoved:event()},
    scripting:{executeScript:async request=>{assert.deepEqual(request.target,{tabId:sender.tab.id,frameIds:[0]});assert.equal(request.world,'ISOLATED');return [{frameId:0,documentId:sender.documentId,result:sender.origin}]},getRegisteredContentScripts:async({ids})=>ids.filter(x=>scripts.has(x)).map(x=>structuredClone(scripts.get(x))),
      registerContentScripts:async list=>{for(const item of list)scripts.set(item.id,structuredClone(item))},
      unregisterContentScripts:async({ids})=>{for(const id of ids)scripts.delete(id)}},
    tabs:{get:async tabId=>({id:tabId,url:sender.url,status:'complete',active:true}),query:async()=>[],
      onUpdated:event(),onActivated:event(),onRemoved:event()},action:{setBadgeText:async()=>{}}}
}

test('one-shot native host exit waits for assertion validation, not a missing reply',async t=>{
  function event(){
    const listeners=new Set()
    return {addListener:f=>listeners.add(f),removeListener:f=>listeners.delete(f),
      fire:(...args)=>Promise.all([...listeners].map(f=>f(...args)))}
  }
  const runtime={id,onConnect:event(),onMessage:event()}
  globalThis.chrome=workerChrome(runtime,event)
  t.after(()=>{delete globalThis.chrome})
  await import('../companion/worker.mjs')
  const auth=new Uint8Array(37)
  auth.set(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(message.rpId))))
  auth[32]=0x1d
  const client={type:'webauthn.get',challenge:message.challenge,origin:sender.origin,crossOrigin:false}
  const assertion={credentialId:message.allowCredentialIds[0],userHandle:b64([5,6,7]),authenticatorData:b64(auth),
    signature:b64(new Uint8Array(64).fill(2)),clientDataJSON:b64(JSON.stringify(client))}
  const response={v:2,request:message.request,origin:sender.origin,rpId:message.rpId,assertion}
  async function run(frame,action){
    const results=[]
    const port={name:'mypass-portable-passkey-v2',sender,onMessage:event(),onDisconnect:event(),
      postMessage:r=>results.push(r.status),disconnect(){}}
    const native={onMessage:event(),onDisconnect:event(),disconnect(){},
      postMessage:request=>assert.deepEqual(request,requestFromSender(message,sender,id))}
    runtime.connectNative=()=>native
    await runtime.onConnect.fire(port)
    await port.onMessage.fire(message)
    // The desktop helper exits after flushing a single native message. Its
    // disconnect may precede completion of the worker's WebCrypto digest.
    const pending=frame && native.onMessage.fire(frame)
    if(action==='cancel')await port.onDisconnect.fire()
    if(action==='duplicate')await native.onMessage.fire(frame)
    await native.onDisconnect.fire()
    await pending
    return results
  }
  assert.deepEqual(await run(response),['ok'])
  assert.deepEqual(await run(null),['unavailable'])
  const bad={...assertion,clientDataJSON:b64(JSON.stringify({...client,challenge:b64([1])}))}
  assert.deepEqual(await run({...response,assertion:bad}),['denied'])
  assert.deepEqual(await run(response,'duplicate'),['denied'])
  assert.deepEqual(await run(response,'cancel'),[])
  assert.deepEqual(await run(response),['ok'])
})

const creation={request:message.request,rpId:message.rpId,challenge:message.challenge,timeout:message.timeout,
  excludeCredentialIds:[],username:'synthetic',userHandle:b64([7,8,9])}
async function registrationFixture(){
  const request=requestFromSender(creation,sender,id)
  const pair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},false,['sign','verify'])
  const key=new Uint8Array(await crypto.subtle.exportKey('spki',pair.publicKey))
  const credentialId=new Uint8Array(32).fill(14)
  const client={type:'webauthn.create',challenge:creation.challenge,origin:sender.origin,crossOrigin:false}
  const rpHash=new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(request.rpId)))
  const auth=Buffer.concat([rpHash,Buffer.from([0x4d]),Buffer.alloc(21),Buffer.from([32]),credentialId,
    Buffer.from('a5010203262001215820','hex'),key.slice(27,59),Buffer.from([34,88,32]),key.slice(59)])
  const attest=Buffer.concat([Buffer.from('a363666d74646e6f6e656761747453746d74a068617574684461746158a4','hex'),auth])
  const registration={credentialId:b64(credentialId),clientDataJSON:b64(JSON.stringify(client)),
    publicKey:b64(key),authenticatorData:b64(auth),attestationObject:b64(attest)}
  return {request,client,registration,result:{v:2,request:creation.request,rpId:creation.rpId,origin:sender.origin,registration}}
}

test('creation binds sender, challenge, algorithm, RP, credential, public key and none attestation',async()=>{
  const {request,client,result,registration:r}=await registrationFixture()
  assert.deepEqual(request,{v:2,origin:sender.origin,...Object.fromEntries(Object.entries(creation).filter(([k])=>k!=='timeout'))})
  assert.deepEqual(await validateResponse(result,request),{status:'ok',registration:r})
  for(const bad of [{username:''},{username:'a\n'},{username:'ü'.repeat(513)},{userHandle:b64(new Uint8Array(65))},
    {userHandle:''},{allowCredentialIds:[]},{origin:sender.origin},{excludeCredentialIds:['AQID','AQID']},{rpId:'evil.test'}])
    assert.equal(requestFromSender({...creation,...bad},sender,id),null)
  assert.equal(requestFromSender(creation,{...sender,frameId:1},id),null)
  assert.equal(await validateResponse(result,{...request,excludeCredentialIds:[r.credentialId]}),null)
  assert.equal(await validateResponse(result,requestFromSender(message,sender,id)),null)
  const {registration,...binding}=result
  assert.equal(await validateResponse({...binding,assertion:r},request),null)
  assert.deepEqual(await validateResponse({...binding,status:'denied'},request),{status:'denied'})
  for(const mismatch of [{challenge:'bad'},{type:'webauthn.get'},{origin:'https://evil.test'},{crossOrigin:true}]){
    const clientDataJSON=b64(JSON.stringify({...client,...mismatch}))
    assert.equal(await validateResponse({...result,registration:{...r,clientDataJSON}},request),null)
  }
  for(const [key,offset] of [['attestationObject',6],['credentialId',7],['publicKey',40]]){
    const bytes=Buffer.from(r[key],'base64url');bytes[offset]^=1
    assert.equal(await validateResponse({...result,registration:{...r,[key]:b64(bytes)}},request),null)
  }
  for(const offset of [0,32,33,37,54,55,91,121,163]){
    const auth=Buffer.from(r.authenticatorData,'base64url'),att=Buffer.from(r.attestationObject,'base64url')
    auth[offset]^=1;auth.copy(att,att.length-auth.length)
    assert.equal(await validateResponse({...result,registration:{...r,authenticatorData:b64(auth),attestationObject:b64(att)}},request),null)
  }
})

test('explicit creation exposes standard WebAuthn response, preserves fallback and cancellation',async()=>{
  const {readFileSync}=await import('node:fs')
  const {runInNewContext}=await import('node:vm')
  const {registration}=await registrationFixture()
  const location=new URL(sender.origin)
  let calls=0,fallback=0,receive,mode='ok'
  const navigator={credentials:{get(){},create:()=>{fallback++;return 'browser'}},userActivation:{hasBeenActive:true}}
  const window={PublicKeyCredential:class {}, AuthenticatorAssertionResponse:class {},AuthenticatorAttestationResponse:class {},
    addEventListener:(_,fn)=>{receive=fn},removeEventListener:()=>{},
    postMessage:m=>{
      if(m.action==='cancel')return
      calls++;assert.equal(m.userHandle,creation.userHandle);assert.equal(m.username,creation.username)
      assert.equal('credProps' in m,false)
      assert.equal(m.rpId,creation.rpId);assert.equal(m.challenge,creation.challenge);assert.equal(m.allowCredentialIds,undefined)
      if(mode==='wait')return
      receive({source:window,origin:location.origin,data:{...m,action:'result',result:{status:mode,registration}}})
    }}
  runInNewContext(readFileSync(new URL('../companion/passkeys-main.js',import.meta.url),'utf8'),
    {...window,window,top:window,navigator,location,document:{visibilityState:'visible'},crypto,atob,btoa,
      Uint8Array,ArrayBuffer,TextDecoder,TextEncoder,setTimeout,clearTimeout,DOMException})
  const base={challenge:new Uint8Array(32).fill(7),rp:{name:'Fixture',id:creation.rpId},
    user:{id:Uint8Array.from([7,8,9]),name:creation.username,displayName:'Fixture'},
    pubKeyCredParams:[{type:'public-key',alg:-7}],authenticatorSelection:{residentKey:'required',userVerification:'required'}}
  const create=(extra={},options={})=>navigator.credentials.create({publicKey:{...base,...extra},...options})
  const credential=await create(), a=credential.response
  assert.ok(credential instanceof window.PublicKeyCredential && a instanceof window.AuthenticatorAttestationResponse)
  assert.equal(a.getPublicKeyAlgorithm(),-7)
  assert.equal(b64(a.getPublicKey()),registration.publicKey)
  assert.equal(b64(a.getAuthenticatorData()),registration.authenticatorData)
  assert.equal(credential.toJSON().response.attestationObject,registration.attestationObject)
  assert.equal(credential.toJSON().id,registration.credentialId)
  assert.equal('credProps' in credential.getClientExtensionResults(),false)
  const resident=await create({extensions:{credProps:true}})
  assert.equal(resident.getClientExtensionResults().credProps.rk,true)
  assert.equal(resident.toJSON().clientExtensionResults.credProps.rk,true)
  const optedOut=await create({extensions:{credProps:false}})
  assert.equal('credProps' in optedOut.toJSON().clientExtensionResults,false)
  await assert.rejects(create({excludeCredentials:[{type:'public-key',id:new Uint8Array(32).fill(14)}]}))
  mode='denied';await assert.rejects(create(),{name:'NotAllowedError'})
  mode='wait';const abort=new AbortController(),pending=create({},{signal:abort.signal})
  abort.abort();await assert.rejects(pending,{name:'AbortError'})
  assert.equal(fallback,0)
  for(const extra of [{attestation:'direct'},{pubKeyCredParams:[{type:'public-key',alg:-257}]},
    {authenticatorSelection:{authenticatorAttachment:'cross-platform'}},{extensions:{prf:{}}},
    {extensions:{credProps:'true'}},{extensions:{credProps:true,prf:{}}}])
    assert.equal(await create(extra),'browser')
  assert.equal(await create({},{mediation:'conditional'}),'browser')
  assert.equal(calls,6)
})

test('registration crosses both script worlds and worker, with no fallback after native failure',async t=>{
  const {readFileSync}=await import('node:fs')
  const {runInNewContext}=await import('node:vm')
  const {request,result}=await registrationFixture()
  const event=()=>{
    const listeners=new Set()
    return {addListener:f=>listeners.add(f),removeListener:f=>listeners.delete(f),
      fire:v=>{for(const fn of [...listeners])fn(v)}}
  }
  const runtime={id,onConnect:event(),onMessage:event()}
  const location=new URL(sender.origin),events=event()
  const window={PublicKeyCredential:class {},AuthenticatorAssertionResponse:class {},AuthenticatorAttestationResponse:class {},
    addEventListener:(name,fn)=>{if(name==='message')events.addListener(fn)},
    removeEventListener:(name,fn)=>events.removeListener(fn),
    postMessage:data=>queueMicrotask(()=>events.fire({source:window,origin:location.origin,data:structuredClone(data)}))}
  const navigator={credentials:{get(){},create:()=>assert.fail('unexpected browser fallback')},userActivation:{hasBeenActive:true}}
  const document={visibilityState:'visible',addEventListener(){}}
  let mode='normal',nativeRequest
  runtime.connect=({name})=>{
    const fromIsolated=event(),fromWorker=event(),disconnect=event()
    runtime.onConnect.fire({name,sender,onMessage:fromIsolated,onDisconnect:disconnect,
      postMessage:m=>fromWorker.fire(structuredClone(m)),disconnect:()=>{}})
    return {onMessage:fromWorker,onDisconnect:disconnect,disconnect:()=>disconnect.fire(),
      postMessage:m=>fromIsolated.fire(structuredClone(m))}
  }
  runtime.connectNative=()=>{
    const onMessage=event(),onDisconnect=event()
    return {onMessage,onDisconnect,disconnect(){},postMessage:m=>{
      nativeRequest=m
      if(mode==='normal')onMessage.fire({...result,request:m.request})
      if(mode==='denied')onMessage.fire({v:2,origin:sender.origin,rpId:m.rpId,request:m.request,status:'denied'})
      onDisconnect.fire()
    }}
  }
  globalThis.chrome=workerChrome(runtime,event)
  t.after(()=>{delete globalThis.chrome})
  await import('../companion/worker.mjs?registration')
  const load=name=>readFileSync(new URL('../companion/'+name,import.meta.url),'utf8')
  runInNewContext(load('passkeys-isolated.js'),{window,top:window,navigator,document,location,chrome})
  runInNewContext(load('passkeys-main.js'),{...window,window,top:window,navigator,document,location,crypto,atob,btoa,
    Uint8Array,ArrayBuffer,TextDecoder,TextEncoder,setTimeout,clearTimeout,DOMException})
  const create=()=>navigator.credentials.create({publicKey:{challenge:new Uint8Array(32).fill(7),rp:{name:'Fixture',id:creation.rpId},
    user:{id:Uint8Array.from([7,8,9]),name:creation.username,displayName:'Fixture'},pubKeyCredParams:[{type:'public-key',alg:-7}]}})
  const credential=await create()
  assert.deepEqual({...nativeRequest,request:request.request},request)
  assert.equal(credential.id,result.registration.credentialId)
  mode='denied';await assert.rejects(create(),{name:'NotAllowedError'})
  mode='disconnected';await assert.rejects(create(),{name:'NotAllowedError'})
})

test('pending and active native requests retire on broad revoke or original document navigation, not unrelated grants',async t=>{
  function event(){const listeners=new Set();return {addListener:f=>listeners.add(f),removeListener:f=>listeners.delete(f),
    fire:(...args)=>Promise.all([...listeners].map(f=>f(...args)))}}
  const runtime={id,onConnect:event(),onMessage:event()}
  const api=workerChrome(runtime,event);globalThis.chrome=api;t.after(()=>{delete globalThis.chrome})
  await import('../companion/worker.mjs?feature-authority-fences')
  for(let n=0;n<32;n++)await Promise.resolve()
  let connects=0,disconnected=0
  const portFixture=()=>{
    const replies=[]
    const native={onMessage:event(),onDisconnect:event(),disconnect(){disconnected++},postMessage(){}}
    runtime.connectNative=()=>{connects++;return native}
    return {native,replies,port:{name:'mypass-portable-passkey-v2',sender,onMessage:event(),onDisconnect:event(),
      postMessage:r=>replies.push(r.status),disconnect(){}}}
  }
  const original=api.scripting.getRegisteredContentScripts
  let entered,release
  const pendingRegistry=()=>{const ready=new Promise(r=>entered=r),held=new Promise(r=>release=r)
    let first=true
    api.scripting.getRegisteredContentScripts=async ids=>{
      if(first&&ids.ids.includes('mypass-passkey-main')){first=false;entered();await held}
      return original(ids)
    };return ready}
  // An unrelated site grant removal cannot invalidate a still-current
  // passkey owner. Revalidate the actual registry and permission once.
  let ready=pendingRegistry(),f=portFixture()
  await runtime.onConnect.fire(f.port);let pending=f.port.onMessage.fire(message);await ready
  await api.permissions.onRemoved.fire({origins:['https://unrelated.test/*']});release();await pending
  assert.equal(connects,1);assert.deepEqual(f.replies,[])
  await f.port.onDisconnect.fire();assert.equal(disconnected,1)
  // Original active document starts another real navigation: retire the
  // bound native port before an asynchronous response can publish.
  api.scripting.getRegisteredContentScripts=original
  f=portFixture();await runtime.onConnect.fire(f.port);await f.port.onMessage.fire(message)
  assert.equal(connects,2)
  await api.tabs.onUpdated.fire(sender.tab.id,{status:'loading'},{active:true})
  assert.deepEqual(f.replies,['denied']);assert.equal(disconnected,2)
  // A real broad revoke while a new registry lookup is pending admits no
  // native connection at all, even if the lookup returns an old roster.
  ready=pendingRegistry();f=portFixture();await runtime.onConnect.fire(f.port);pending=f.port.onMessage.fire(message);await ready
  api.permissions.contains=async()=>false;api.permissions.getAll=async()=>({origins:[]})
  await api.permissions.onRemoved.fire({origins:['https://*/*']});release();await pending
  assert.equal(connects,2);assert.deepEqual(f.replies,['denied'])
})

test('same URL replacement without navigation event denies native connect and validated reply',async t=>{
  function event(){const listeners=new Set();return {addListener:f=>listeners.add(f),removeListener:f=>listeners.delete(f),
    fire:(...args)=>Promise.all([...listeners].map(f=>f(...args)))}}
  const runtime={id,onConnect:event(),onMessage:event()},api=workerChrome(runtime,event)
  globalThis.chrome=api;t.after(()=>{delete globalThis.chrome})
  await import('../companion/worker.mjs?exact-document-probe')
  let actualDocument='replacement-at-same-url',connects=0
  const admittedReads=[],originalGet=api.tabs.get
  let delayedProbe=null
  api.tabs.get=async tabId=>{admittedReads.push('tab');return originalGet(tabId)}
  api.scripting.executeScript=async request=>{
    admittedReads.push('actual-frame')
    assert.deepEqual(request.target,{tabId:sender.tab.id,frameIds:[0]})
    if(delayedProbe){delayedProbe.entered.resolve();await delayedProbe.release.promise}
    return [{frameId:0,documentId:actualDocument,result:sender.origin}]
  }
  function fixture(){
    const replies=[],native={onMessage:event(),onDisconnect:event(),disconnect(){},postMessage(){}}
    runtime.connectNative=()=>{connects++;return native}
    return {replies,native,port:{name:'mypass-portable-passkey-v2',sender,onMessage:event(),onDisconnect:event(),
      postMessage:r=>replies.push(r.status),disconnect(){}}}
  }
  let f=fixture();await runtime.onConnect.fire(f.port);await f.port.onMessage.fire(message)
  assert.equal(connects,0);assert.deepEqual(f.replies,['unavailable'])
  assert.deepEqual(admittedReads.splice(0),['tab','actual-frame'])
  actualDocument=sender.documentId
  delayedProbe={entered:Promise.withResolvers(),release:Promise.withResolvers()}
  f=fixture();await runtime.onConnect.fire(f.port)
  const pending=f.port.onMessage.fire(message);await delayedProbe.entered.promise
  actualDocument='replacement-during-pending-frame-probe';delayedProbe.release.resolve();await pending;delayedProbe=null
  assert.equal(connects,0);assert.deepEqual(f.replies,['unavailable'])
  assert.deepEqual(admittedReads.splice(0),['tab','actual-frame'])
  actualDocument=sender.documentId
  f=fixture();await runtime.onConnect.fire(f.port);await f.port.onMessage.fire(message);assert.equal(connects,1)
  assert.deepEqual(admittedReads.splice(0),['tab','actual-frame'])
  const auth=new Uint8Array(37)
  auth.set(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(message.rpId))))
  auth[32]=0x1d
  const assertion={credentialId:message.allowCredentialIds[0],userHandle:b64([5,6,7]),authenticatorData:b64(auth),
    signature:b64(new Uint8Array(64).fill(2)),clientDataJSON:b64(JSON.stringify({type:'webauthn.get',challenge:message.challenge,origin:sender.origin,crossOrigin:false}))}
  actualDocument='replacement-at-same-url'
  await f.native.onMessage.fire({v:2,request:message.request,origin:sender.origin,rpId:message.rpId,assertion})
  assert.deepEqual(f.replies,['denied'])
  assert.deepEqual(admittedReads.splice(0),['tab','actual-frame'])
})
