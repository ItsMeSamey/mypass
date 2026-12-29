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
  assert.equal(await validateResponse({...result,origin:'https://evil.invalid'},request),null)
  assert.equal(await validateResponse({...result,request:'wrong'},request),null)
  assert.equal(await validateResponse({...result,assertion:{...assertion,credentialId:'AQID'}},request),null)
  for(const changed of [{...client,challenge:'wrong'},{...client,origin:'https://evil.invalid'},{...client,crossOrigin:true}]){
    assert.equal(await validateResponse({...result,assertion:{...assertion,clientDataJSON:b64(JSON.stringify(changed))}},request),null)
  }
  auth[32]=5;assert.equal(await validateResponse({...result,assertion:{...assertion,authenticatorData:b64(auth)}},request),null)
  auth[32]=0x1d;auth[36]=1;assert.equal(await validateResponse({...result,assertion:{...assertion,authenticatorData:b64(auth)}},request),null)
  const {assertion:_,...binding}=result
  assert.deepEqual(await validateResponse({...binding,status:'unavailable'},request),{status:'unavailable'})
  assert.deepEqual(await validateResponse({...binding,status:'denied'},request),{status:'denied'})
})
