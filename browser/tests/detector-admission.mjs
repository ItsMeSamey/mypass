import test from 'node:test'
import assert from 'node:assert/strict'
import {currentDetectorOwner} from '../companion/detector-admission.mjs'
import {policyKey,detectorScripts} from '../companion/feature-owner.mjs'
const origin='https://synthetic.test',revision='12345678-1234-4123-8123-123456789abc'
const sender={id:'extension',frameId:0,documentLifecycle:'active',documentId:'document-a',url:origin+'/login',origin,tab:{id:9}}
const ready={action:'detector-ready',revision},status={action:'detector-state',revision,eligible:true}
function fixture(){
 let policy={detect:true,passkeys:false,revision,detectRevision:revision,passkeyRevision:revision},grant=true,resolveRegistry=null
 const tab={id:9,status:'complete',url:sender.url},matches=[origin+'/*'],seen=[]
 const api={runtime:{id:'extension'},storage:{local:{get:async()=>({[policyKey]:{...policy}})}},permissions:{contains:async request=>{seen.push(request);return grant&&(request.origins[0]!=='https://*/*'||matches.includes('https://*/*'))},getAll:async()=>({origins:matches})},scripting:{getRegisteredContentScripts:async()=>resolveRegistry?await resolveRegistry:detectorScripts(matches)},tabs:{get:async id=>{assert.equal(id,9);return tab}}}
 return {api,tab,seen,matches,disable:()=>{policy={...policy,detect:false}},revoke:()=>grant=false,delay:value=>resolveRegistry=value}
}
test('exact original browser sender and already granted site admit advisory detector only',async()=>{
 for(const state of ['loading','complete']){
  const f=fixture();f.tab.status=state
  assert.deepEqual(await currentDetectorOwner(f.api,sender,ready),{tabId:9,documentId:'document-a',revision})
  assert.deepEqual(await currentDetectorOwner(f.api,sender,status),{tabId:9,documentId:'document-a',revision})
  assert.deepEqual(f.seen,Array(2).fill([{origins:[origin+'/*']},{origins:['https://*/*']},{origins:[origin+'/*']},{origins:[origin+'/*']}]).flat())
 }
})
test('caller fields, foreign frame, stale tab, wrong grant and owner changes deny',async()=>{
 for(const bad of [{...sender,id:'page'},{...sender,frameId:1},{...sender,documentId:''},{...sender,documentLifecycle:'cached'},{...sender,origin:'https://foreign.test'},{...sender,tab:{id:9,incognito:true}}])assert.equal(await currentDetectorOwner(fixture().api,bad,ready),null)
 for(const bad of [{...ready,tabId:9},{...status,eligible:'yes'},{...status,url:sender.url},{...ready,revision:'stale'}])assert.equal(await currentDetectorOwner(fixture().api,sender,bad),null)
 for(const patch of [{url:origin+'/next'},{pendingUrl:origin+'/next'},{discarded:true},{incognito:true},{status:'unloaded'}]){const f=fixture();Object.assign(f.tab,patch);assert.equal(await currentDetectorOwner(f.api,sender,status),null)}
 for(const changed of ['revoke','disable']){
  const f=fixture();let resolve;f.delay(new Promise(r=>resolve=r));const pending=currentDetectorOwner(f.api,sender,ready)
  for(let n=0;n<8;n++)await Promise.resolve()
  f[changed]();resolve(detectorScripts(f.matches));assert.equal(await pending,null)
 }
 const f=fixture();f.api.scripting.getRegisteredContentScripts=async()=>[];assert.equal(await currentDetectorOwner(f.api,sender,status),null)
})
