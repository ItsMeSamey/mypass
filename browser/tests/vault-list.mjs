import test from 'node:test'
import assert from 'node:assert/strict'
import {listRequest,validList,requestList,nativeError} from '../companion/vault-list.mjs'
const request='12345678-1234-4abc-8abc-123456789abc',q={action:'vault-list',request,token:'',offset:0}
const theme={bg:'#202020',panel:'#272727',ink:'#eeeeee',secondary:'#bbbbbb',line:'#555555',field:'#303030',accent:'#4488aa',on:'#ffffff',dark:true}
const row={reference:'11'.repeat(32),title:'Example',username:'synthetic-user',domain:'example.test'}
const reply={v:5,request,token:'22'.repeat(16),offset:0,next:null,status:'ready',theme,rows:[row]}
test('metadata list validates exact fields, theme, cursor and bounded domain only',async()=>{
  assert.deepEqual(listRequest(q),{v:5,...q});assert.equal(validList(reply,q),true)
  for(const bad of [{...reply,rows:[{...row,password:'synthetic-secret'}]},{...reply,rows:[{...row,domain:'example.test/private?q=x'}]},
    {...reply,rows:[row,row]},{...reply,theme:{...theme,accent:'url(secret)'}},{...reply,request:'foreign'},{...reply,next:2}])assert.equal(validList(bad,q),false)
  for(const bad of [{...q,origin:'https://example.test'},{...q,token:'22'.repeat(16)},{...q,offset:1}])assert.equal(listRequest(bad),null)
  let calls=0;const api={runtime:{sendNativeMessage:async(host,m)=>{calls++;assert.equal(host,'dev.itsmesamey.mypass');assert.deepEqual(m,{v:5,...q});return reply}}}
  assert.deepEqual(await requestList(api,q),reply);assert.equal(calls,1)
  assert.equal(nativeError(Error('Specified native messaging host not found.')),'host-missing')
  assert.equal(nativeError(Error('private path or message')),'connector-unavailable')
  for(const error of ['connector-start-failed','connector-timeout'])assert.deepEqual(await requestList({runtime:{sendNativeMessage:async()=>({error})}},q),{error})
  assert.deepEqual(await requestList({runtime:{sendNativeMessage:async()=>({error:'connector-start-failed',path:'private'})}},q),{error:'connector-unavailable'})
})
