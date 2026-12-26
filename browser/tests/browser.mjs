import {test} from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {spawnSync} from 'node:child_process'
import {createHash} from 'node:crypto'
import {endianness} from 'node:os'
import {site, target, once, checkReply} from '../extension/boundary.mjs'
const read = p => JSON.parse(readFileSync(p))
const manifest = read('extension/manifest.json')
const host = read('native/org.mypass.local.json')
const id = createHash('sha256').update(Buffer.from(manifest.key,'base64')).digest('hex')
  .slice(0,32).replace(/./g,x=>String.fromCharCode(97+parseInt(x,16)))
const click = {type:'click',isTrusted:true}
function fixture() {
  const win = {incognito:false,focused:true,type:'normal',id:2}
  const tab = {incognito:false,id:3,windowId:2,active:true,status:'complete',url:site+'/private?q=not-sent'}
  const frame = {errorOccurred:false,url:tab.url,documentId:'D1',frameType:'outermost_frame',documentLifecycle:'active',parentFrameId:-1}
  const api = {runtime:{id},windows:{getCurrent:async()=>win},tabs:{query:async()=>[tab]},
    webNavigation:{getFrame:async args=>{
      assert.deepEqual(args,{tabId:3,frameId:0})
      return frame
    }}}
  return {win,tab,frame,api}
}
test('packaged identity and JS to Linux executable, one frame only', async()=>{
  assert.deepEqual(host.allowed_origins,['chrome-extension://'+id+'/'])
  assert.deepEqual(manifest.permissions,['activeTab','webNavigation','nativeMessaging'])
  assert.equal(manifest.host_permissions,undefined)
  const {api} = fixture()
  api.runtime.sendNativeMessage = (name,req)=>{
    assert.equal(name,host.name)
    const body = Buffer.from(JSON.stringify(req))
    assert.ok(!body.includes('private'))
    const header = Buffer.alloc(4)
    header['writeUInt32'+endianness()](body.length)
    const run = spawnSync('build/mypass-native',host.allowed_origins,
      {input:Buffer.concat([header,body,header,body])})
    assert.equal(run.status,0)
    assert.equal(run.stderr.length,0)
    assert.equal(run.stdout['readUInt32'+endianness()](),run.stdout.length-4)
    return JSON.parse(run.stdout.subarray(4))
  }
  const send = once(api,await target(api),()=>true)
  assert.equal(await send(click,'fill'),'disabled')
  await assert.rejects(send(click,'fill'))
})
test('origin, document and frame restrictions',async()=>{
  for (const url of [site+'.invalid',site+':444','http://login.example.invalid','https://x@login.example.invalid','blob:'+site+'/a']) {
    const {tab,frame,api} = fixture()
    tab.url = frame.url = url
    await assert.rejects(target(api))
  }
  for (const [key,value] of [['win',{incognito:undefined}],['tab',{incognito:undefined}],['frame',{errorOccurred:undefined}],['win',{focused:false}],['tab',{incognito:true}],['tab',{active:false}],
    ['tab',{pendingUrl:site}],['frame',{parentFrameId:2}],['frame',{documentLifecycle:'cached'}],
    ['frame',{frameType:'sub_frame'}],['frame',{url:site}],['frame',{documentId:''}]]) {
    const f = fixture()
    Object.assign(f[key],value)
    await assert.rejects(target(f.api))
  }
})
test('gesture, operation and navigation before and during dispatch',async()=>{
  const {api,frame} = fixture()
  let calls=0
  api.runtime.sendNativeMessage = (_,req)=>{
    calls++
    frame.documentId='D2'
    return {id:req.id,v:1,state:'pending'}
  }
  const initial=await target(api)
  await assert.rejects(once(api,initial,()=>false)(click,'fill'))
  await assert.rejects(once(api,initial,()=>true)({...click,isTrusted:false},'fill'))
  await assert.rejects(once(api,initial,()=>true)(click,'export'))
  frame.documentId='D0'
  await assert.rejects(once(api,initial,()=>true)(click,'fill'))
  assert.equal(calls,0)
  frame.documentId='D1'
  await assert.rejects(once(api,initial,()=>true)(click,'reveal'))
  assert.equal(calls,1)
})
test('reply must match exactly',()=>{
  for(const delta of [{id:'AB'},{v:2},{extra:1},{state:'ok'}])
    assert.throws(()=>checkReply({id:'ab',v:1,state:'pending',...delta},'ab'))
})
