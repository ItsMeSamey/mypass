import test from 'node:test'
import assert from 'node:assert/strict'
import {policyKey,passkeyScripts,detectorScripts,exactScripts,initializePolicy,readPolicy,changePolicy,currentPasskeyOwner,grantedDetectionMatches} from '../companion/feature-owner.mjs'
function fake({grant=true,scripts=passkeyScripts(),state,origins=['https://*/*']}={}){
  let stored=state
  const calls=[]
  const api={
    storage:{local:{get:async()=>({[policyKey]:structuredClone(stored)}),set:async value=>{calls.push('persist');stored=structuredClone(value[policyKey])}}},
    permissions:{contains:async()=>grant,getAll:async()=>({origins})},
    scripting:{getRegisteredContentScripts:async()=>structuredClone(scripts)}
  }
  return {api,calls,setGrant:v=>grant=v,setScripts:v=>scripts=v}
}
test('default detection preserves only exact existing passkey consent',async()=>{
  const ready=fake(),p=await initializePolicy(ready.api)
  assert.equal(p.detect,true);assert.equal(p.passkeys,true);assert.equal(await currentPasskeyOwner(ready.api,'https://login.example.test'),p.passkeyRevision)
  for(const f of [fake({scripts:[passkeyScripts()[0]]}),fake({grant:false}),fake({scripts:[{...passkeyScripts()[0],allFrames:true},passkeyScripts()[1]]})]){
    const p=await initializePolicy(f.api)
    assert.equal(p.detect,true);assert.equal(p.passkeys,false);assert.equal(await currentPasskeyOwner(f.api,'https://login.example.test'),null)
  }
})
test('durable passkey retirement cannot regain ownership from stale scripts',async()=>{
  const f=fake(),p=await initializePolicy(f.api),off=await changePolicy(f.api,p,'passkeys',false)
  assert.equal(off.detect,true);assert.notEqual(off.revision,p.revision)
  assert.deepEqual(await initializePolicy(f.api),off)
  assert.equal(await currentPasskeyOwner(f.api,'https://login.example.test'),null)
  assert.deepEqual(await readPolicy(f.api),off)
  await assert.rejects(changePolicy(f.api,p,'passkeys',true))
})
test('owner rechecks durable setting and permission after pending script lookup',async()=>{
  for(const retire of ['setting','permission']){
    const f=fake(),p=await initializePolicy(f.api)
    let enter,release
    const entered=new Promise(r=>enter=r),pending=new Promise(r=>release=r)
    f.api.scripting.getRegisteredContentScripts=async()=>{enter();await pending;return passkeyScripts()}
    const owner=currentPasskeyOwner(f.api,'https://login.example.test');await entered
    if(retire==='setting')await changePolicy(f.api,p,'passkeys',false)
    else f.setGrant(false)
    release();assert.equal(await owner,null)
  }
})
test('detector registry uses exact already-granted HTTPS patterns without broadening',async()=>{
  const f=fake({origins:['http://example.test/*','https://login.example.test/*','https://login.example.test/*','https://*.other.test/*','file:///*']})
  f.api.permissions.contains=async({origins})=>origins[0]!=='https://*/*'
  const matches=await grantedDetectionMatches(f.api)
  assert.deepEqual(matches,['https://*.other.test/*','https://login.example.test/*'])
  const script=detectorScripts(matches)
  assert.equal(exactScripts(script,script),true)
  assert.equal(exactScripts([{...script[0],matches:['https://*/*']}],script),false)
  assert.equal(exactScripts([{...script[0],world:'MAIN'}],script),false)
  assert.equal(exactScripts([{...script[0],excludeMatches:['https://login.example.test/*']}],script),false)
  assert.deepEqual(f.calls,[])
})
test('unknown consent recheck preserves absent durable state for retry',async()=>{
  const f=fake()
  let checks=0
  f.api.permissions.contains=async()=>++checks===1?true:undefined
  await assert.rejects(initializePolicy(f.api))
  assert.deepEqual(f.calls,[])
  await assert.rejects(readPolicy(f.api))
})
