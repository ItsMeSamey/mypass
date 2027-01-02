import test from 'node:test'
import assert from 'node:assert/strict'
import {createFeatureController} from '../companion/feature-controller.mjs'
import {policyKey,passkeyScripts,readPolicy} from '../companion/feature-owner.mjs'
const broad='https://*/*',narrow='https://login.example.test/*'
function fixture({grants=[],scripts=[],stored}={}){
  const registered=new Map(scripts.map(x=>[x.id,structuredClone(x)])),calls=[],tabs=new Map()
  let state=stored,origins=[...grants],generation=0,probe=null,failRegister=false,failRead=false,retiredNative=0
  const api={
    storage:{local:{get:async()=>({[policyKey]:structuredClone(state)}),set:async v=>{state=structuredClone(v[policyKey]);calls.push('persist')}}},
    permissions:{getAll:async()=>({origins:[...origins]}),contains:async({origins:asks})=>asks.every(x=>origins.includes(x)||origins.includes(broad)),
      remove:async({origins:removed})=>{calls.push('remove');origins=origins.filter(x=>!removed.includes(x));return true}},
    scripting:{getRegisteredContentScripts:async({ids})=>{if(failRead)throw Error('registry offline');return ids.filter(id=>registered.has(id)).map(id=>structuredClone(registered.get(id)))},
      registerContentScripts:async list=>{if(failRegister&&list.some(x=>x.id.startsWith('mypass-passkey')))throw Error('registration failed');for(const x of list)registered.set(x.id,structuredClone(x));calls.push('register')},
      unregisterContentScripts:async({ids})=>{for(const id of ids)registered.delete(id);calls.push('unregister')},
      executeScript:async request=>{calls.push(request);if(request.func)return probe?await probe:[{frameId:0,documentId:'exact-doc',result:'https://login.example.test/login'}];return []}},
    tabs:{get:async id=>tabs.get(id)}
  }
  const controller=createFeatureController(api,{retireNative:()=>{retiredNative++;calls.push('retire-native')},invalidateDetectors:()=>{calls.push('retire-detectors')},tabGeneration:()=>generation})
  const set=(feature,enabled,status)=>controller.set(feature,enabled,status.revision)
  return {api,controller,set,calls,registered,tabs,get state(){return state},get origins(){return origins},get retiredNative(){return retiredNative},
    add:async x=>{origins.push(x);await controller.permissionsChanged(true,{origins:[x]})},
    remove:async x=>{origins=origins.filter(p=>p!==x);await controller.permissionsChanged(false,{origins:[x]})},
    failRegister:()=>failRegister=true,failRead:()=>failRead=true,navigate:()=>generation++,delayProbe:value=>probe=value}
}
test('existing narrow consent enables passive detection only; disabling never revokes browser managed sites',async()=>{
  const f=fixture({grants:[narrow]});const status=await f.controller.status()
  assert.equal(status.detect,true);assert.equal(status.passkeys,false);assert.equal(status.matches,1);assert.equal(status.broad,false)
  assert.deepEqual(f.registered.get('mypass-login-detector').matches,[narrow])
  const off=await f.set('detect',false,status)
  assert.equal(off.detect,false);assert.equal(f.registered.size,0);assert.deepEqual(f.origins,[narrow]);assert.equal(f.calls.includes('remove'),false)
})
test('passkeys automatically reconcile under existing broad grant; detector toggles do not retire them',async()=>{
  const f=fixture({grants:[broad]});const initial=await f.controller.status(),owner=await f.controller.passkeyOwner()
  assert.equal(initial.passkeys,true);assert.ok(owner);assert.deepEqual([...f.registered.keys()].filter(k=>k.startsWith('mypass-passkey')).sort(),passkeyScripts().map(x=>x.id).sort())
  const off=await f.set('detect',false,initial);assert.equal(off.passkeys,true);assert.equal((await f.controller.passkeyOwner()).revision,owner.revision)
  await assert.rejects(f.set('passkeys',false,off));assert.deepEqual(f.origins,[broad]);assert.equal(f.calls.includes('remove'),false)
  await f.remove(broad);assert.equal(await f.controller.passkeyOwner(),null);assert.equal(f.registered.size,0);assert.deepEqual(f.origins,[])
})
test('concurrent browser-managed or deliberate broad grant enables exact passkeys but never removes permission',async()=>{
  for(const event of ['external-before-request-resolves','explicit-request-resolves']){
    const f=fixture();await f.controller.status();await f.add(broad);const state=await f.controller.status();assert.equal(state.passkeys,true,event)
    await f.set('detect',false,state);assert.deepEqual(f.origins,[broad]);assert.equal(f.registered.size,2);assert.equal(f.calls.includes('remove'),false)
  }
})
test('failed registration remains unavailable without revoking actual broad or narrow grants',async()=>{
  const f=fixture({grants:[narrow]});await f.controller.status();f.failRegister();await assert.rejects(f.add(broad));assert.equal(await f.controller.passkeyOwner(),null)
  assert.deepEqual(f.origins,[narrow,broad]);assert.equal(f.calls.includes('remove'),false);f.failRead();await assert.rejects(f.controller.status())
})
test('active granted document wake probes one exact main frame and never injects a raced navigation',async()=>{
  const f=fixture({grants:[narrow]})
  await f.controller.status();f.tabs.set(9,{id:9,active:true,status:'complete',url:'https://login.example.test/login'})
  assert.equal(await f.controller.wake(9),true)
  const calls=f.calls.filter(x=>typeof x==='object')
  assert.deepEqual(calls[0].target,{tabId:9,frameIds:[0]})
  assert.deepEqual(calls[1].target,{tabId:9,documentIds:['exact-doc']})
  assert.deepEqual(calls[1].files,['login-fields.js','login-detector.js'])
  let release;f.delayProbe(new Promise(r=>release=r))
  const pending=f.controller.wake(9)
  for(let i=0;i<16;++i)await Promise.resolve()
  f.navigate();release([{frameId:0,documentId:'old-doc',result:'https://login.example.test/login'}])
  assert.equal(await pending,false);assert.equal(f.calls.filter(x=>typeof x==='object'&&x.files).length,1)
})
