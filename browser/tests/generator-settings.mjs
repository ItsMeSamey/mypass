import test from 'node:test'
import assert from 'node:assert/strict'
import {generatorController,settingsRequest,validSettings} from '../companion/generator-settings.mjs'
const defaults={length:24,classes:15,avoid:false}
test('settings transport accepts only one exact non-secret field and valid canonical reply',async()=>{
  assert.equal(validSettings(defaults),true)
  for(const value of [{...defaults,password:'secret'},{...defaults,length:65},{...defaults,classes:0},{...defaults,avoid:1}])assert.equal(validSettings(value),false)
  for(const message of [{action:'generator-settings',field:'password',value:'secret'},{action:'generator-settings',field:'length',value:12.5},{action:'generator-settings',field:'class4',value:true},{action:'generator-settings',origin:'https://example.test'}])assert.equal(settingsRequest(message),null)
  assert.deepEqual(settingsRequest({action:'generator-settings'}),{v:4,action:'generator-settings'})
  const calls=[];const send=generatorController({runtime:{sendNativeMessage:async(host,m)=>{calls.push([host,m]);return defaults}}})
  assert.equal(await send({action:'generator-settings',field:'password',value:'secret'}),null)
  assert.deepEqual(await send({action:'generator-settings'}),defaults);assert.equal(calls.length,1)
})
test('worker owns queued per-field writes even while a previous native call is pending',async()=>{
  const first=Promise.withResolvers(),calls=[];let current={...defaults}
  const run=generatorController({runtime:{sendNativeMessage:async(host,m)=>{
    calls.push(m);if(calls.length===1)await first.promise
    if(m.field==='length')current.length=m.value
    if(m.field==='avoid')current.avoid=m.value
    return {...current}
  }}})
  const a=run({action:'generator-settings',field:'length',value:64}),b=run({action:'generator-settings',field:'avoid',value:true}),c=run({action:'generator-settings'})
  await Promise.resolve();assert.equal(calls.length,1);first.resolve()
  assert.deepEqual(await a,{...defaults,length:64});assert.deepEqual(await b,{...defaults,length:64,avoid:true});assert.deepEqual(await c,await b)
})
test('actual worker settings listener admits only exact no-tab popup identity',async t=>{
  const id='synthetic-extension',url=`chrome-extension://${id}/popup.html`,listeners=[],calls=[]
  const event=()=>({addListener(){},removeListener(){}});let stored
  globalThis.chrome={runtime:{id,getURL:path=>`chrome-extension://${id}/${path}`,onMessage:{addListener:fn=>listeners.push(fn)},onConnect:event(),
    sendNativeMessage:async(host,message)=>{calls.push({host,message});return {...defaults,length:32}}},
    storage:{local:{get:async key=>({[key]:stored}),set:async value=>{stored=Object.values(value)[0]}}},
    permissions:{contains:async()=>false,getAll:async()=>({origins:[]}),onAdded:event(),onRemoved:event()},
    scripting:{getRegisteredContentScripts:async()=>[],unregisterContentScripts:async()=>assert.fail('no grant'),registerContentScripts:async()=>assert.fail('no grant')},
    tabs:{query:async()=>[],onUpdated:event(),onActivated:event(),onRemoved:event()},action:{setBadgeText:async()=>{}}}
  t.after(()=>{delete globalThis.chrome})
  await import('../companion/worker.mjs?generator-sender')
  const message={action:'generator-settings',field:'length',value:32},popup={id,url}
  for(const sender of [{...popup,tab:{id:1,url:'https://example.test'}},{id,url:`chrome-extension://${id}/other.html`},{id:'other',url}]){
    assert.ok(listeners.every(listener=>listener(message,sender,()=>assert.fail('unauthorized reply'))===false))
  }
  assert.deepEqual(calls,[])
  const invoke=message=>new Promise(resolve=>{assert.equal(listeners.filter(listener=>listener(message,popup,resolve)===true).length,1)})
  assert.deepEqual(await invoke({action:'generator-settings',field:'password',value:'synthetic-secret'}),null);assert.deepEqual(calls,[])
  assert.deepEqual(await invoke(message),{...defaults,length:32})
  assert.deepEqual(calls,[{host:'dev.itsmesamey.mypass',message:{v:4,...message}}])
})
