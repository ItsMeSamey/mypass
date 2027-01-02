import {test} from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {createHash} from 'node:crypto'
import {groups,generate} from '../companion/generate.mjs'

test('generator enforces every selected class and the exact alphabet', () => {
  for (let mask=1; mask<16; mask++) for (const simple of [false,true]) {
    const enabled = groups.map((_,i) => Boolean(mask & 1<<i))
    for (const length of [12,24,64]) {
      const value = generate(length, enabled, simple)
      assert.equal(value.length, length)
      groups.forEach((set,i) => assert.equal([...value].some(c => set.includes(c)),enabled[i]))
      if (simple) assert.doesNotMatch(value,/[01IlO]/)
    }
  }
  for (const length of [11,65,24.5,NaN]) assert.throws(()=>generate(length,[true]),RangeError)
  assert.throws(()=>generate(24,[]),RangeError)
})

test('one approved extension identity, required HTTPS site scope only', () => {
  const manifest = JSON.parse(readFileSync('companion/manifest.json'))
  const host = JSON.parse(readFileSync('native/dev.itsmesamey.mypass.json'))
  const id = createHash('sha256').update(Buffer.from(manifest.key,'base64')).digest('hex')
    .slice(0,32).replace(/./g,c=>String.fromCharCode(97+parseInt(c,16)))
  assert.equal(manifest.version,'0.1.0')
  assert.deepEqual(manifest.action.default_icon,{'16':'mypass-16.png','32':'mypass-32.png'})
  assert.deepEqual(manifest.icons,{'16':'mypass-16.png','32':'mypass-32.png','48':'mypass-48.png','128':'mypass-128.png'})
  for (const [size,path] of Object.entries(manifest.icons)) {
    const png=readFileSync('companion/'+path)
    assert.equal(png.subarray(0,8).toString('hex'),'89504e470d0a1a0a')
    assert.equal(png.readUInt32BE(16),Number(size))
    assert.equal(png.readUInt32BE(20),Number(size))
  }
  assert.deepEqual(manifest.permissions,['nativeMessaging','activeTab','scripting','favicon','storage'])
  for(const prop of ['optional_host_permissions','content_scripts','optional_permissions','externally_connectable'])
    assert.equal(manifest[prop],undefined)
  assert.deepEqual(manifest.host_permissions,['https://*/*'])
  assert.deepEqual(host.allowed_origins,['chrome-extension://'+id+'/'])
  assert.equal(host.path,'/usr/bin/mypass')
})

import {fill,site} from '../companion/fill.mjs'
const origin = 'https://login.example.test'
const target = {origin,tabId:6,windowId:1,documentId:'same',documentUrl:origin+'/signin'}
function fixture(change = () => {}) {
  const tab = {url:origin+'/signin',active:true,windowId:1,status:'complete'}
  let receive
  const messages = [], calls = []
  const api = {
    tabs:{get:async id => {assert.equal(id,target.tabId);return tab}},
    windows:{get:async () => ({type:'normal',focused:true})},
    scripting:{executeScript:async params => {
      calls.push(params)
      return [{frameId:0,documentId:'same',result:true}]
    }},
    runtime:{connectNative:host => {
      assert.equal(host,'dev.itsmesamey.mypass')
      return {
        onMessage:{addListener:cb => {receive=cb}},
        onDisconnect:{addListener:()=>{}},
        postMessage:query => {
          messages.push(query)
          const {documentUrl,...receipt}=query
          const reply={...receipt,username:'synthetic-user',password:'synthetic-value'}
          change({tab,reply,api})
          receive(reply)
        },
        disconnect:()=>{}
      }
    }}
  }
  return {api,messages,calls}
}

test('only canonical HTTPS site, never other schemes, userinfo or ports', () => {
  assert.equal(site(origin+'/login'),origin)
  for (const url of ['http://example.test','https://example.test:444','https://foo@example.test',
    'https://example.test.','https://localhost','https://127.0.0.1','data:,','file:///index.html'])
    assert.equal(site(url),null)
})
test('one desktop request per action, verified full page address, document-pinned delivery',async()=>{
  const f=fixture()
  assert.equal(await fill(f.api,target),true)
  assert.equal(f.messages.length,1)
  assert.deepEqual(Object.keys(f.messages[0]).sort(),['documentUrl','origin','request','v'])
  assert.equal(f.messages[0].origin,origin)
  assert.equal(f.calls.length,2)
  assert.deepEqual(f.calls[0].target,{tabId:6,frameIds:[0]})
  assert.equal(f.calls[0].args[1],null)
  assert.equal(f.calls[1].world,'ISOLATED')
  assert.deepEqual(f.calls[1].target,{tabId:6,documentIds:['same']})
})
test('denial, extra fields, different ID/site, stale tab or page never reach delivery',async()=>{
  for(const change of [
    ({reply})=>{delete reply.password},
    ({reply})=>{reply.denied=true},
    ({reply})=>{reply.request='wrong'},
    ({reply})=>{reply.origin='https://other.test'},
    ({tab})=>{tab.url=origin+'/other'},
    ({tab})=>{tab.url='https://other.test'},
    ({tab})=>{tab.active=false},
    ({tab})=>{tab.pendingUrl=origin+'/next'},
    ({tab})=>{tab.incognito=true}
  ]) {
    const f=fixture(change)
    assert.equal(await fill(f.api,target).catch(()=>false),false)
    assert.equal(f.calls.length,1)
  }
})
test('no desktop request without an eligible main-frame form',async()=>{
  const f=fixture()
  f.api.scripting.executeScript=async()=>[{frameId:0,documentId:'same',result:false}]
  assert.equal(await fill(f.api,target),false)
  assert.equal(f.messages.length,0)
})


test('wall-clock rollback during desktop approval never delivers a stale credential',async t=>{
  let wall=1_800_000_000_000
  t.mock.method(Date,'now',()=>wall)
  const f=fixture(()=>{wall-=60_000})
  assert.equal(await fill(f.api,target),false)
  assert.equal(f.messages.length,1)
  assert.equal(f.calls.length,1)
})

test('original approval deadline is bounded by wall and monotonic elapsed time',async()=>{
  for(const advance of [clock=>{clock.elapsed+=75_000},clock=>{clock.wall+=75_000}]) {
    const clock={wall:1_800_000_000_000,elapsed:500,origin:1_799_999_999_500}
    const f=fixture(()=>advance(clock))
    assert.equal(await fill(f.api,target,()=>({...clock})),false)
    assert.equal(f.messages.length,1)
    assert.equal(f.calls.length,1)
  }
})

test('post-approval tab recheck cannot renew or outlive the exact receipt',async()=>{
  for(const advance of [clock=>{clock.elapsed+=10_000},clock=>{clock.wall+=10_000},
                         clock=>{clock.wall-=50},clock=>{clock.elapsed-=1}]) {
    const clock={wall:1_800_000_000_000,elapsed:500,origin:1_799_999_999_500}
    const f=fixture(({api})=>{
      clock.wall+=100;clock.elapsed+=100
      const original=api.tabs.get
      api.tabs.get=async(...args)=>{advance(clock);return original(...args)}
    })
    assert.equal(await fill(f.api,target,()=>({...clock})),false)
    assert.equal(f.messages.length,1)
    assert.equal(f.calls.length,1)
  }
})

test('fresh approval retains the original same-document fill path',async()=>{
  const clock={wall:1_800_000_000_000,elapsed:500,origin:1_799_999_999_500}
  const f=fixture(()=>{clock.wall+=100;clock.elapsed+=100})
  assert.equal(await fill(f.api,target,()=>({...clock})),true)
  assert.equal(f.messages.length,1)
  assert.equal(f.calls.length,2)
  assert.deepEqual(f.calls[1].target,{tabId:6,documentIds:['same']})
})


test('delayed initial document probe never launches a stale native approval',async()=>{
  for(const advance of [clock=>{clock.elapsed+=75_000},clock=>{clock.wall+=75_000},
                         clock=>{clock.wall-=100},clock=>{clock.elapsed-=1}]) {
    const clock={wall:1_800_000_000_000,elapsed:500,origin:1_799_999_999_500}
    const f=fixture()
    const probe=f.api.scripting.executeScript
    f.api.scripting.executeScript=async params=>{
      const result=await probe(params)
      advance(clock)
      return result
    }
    assert.equal(await fill(f.api,target,()=>({...clock})),false)
    assert.equal(f.messages.length,0)
    assert.equal(f.calls.length,1)
  }
})

test('initial tab/window validation expiry or rollback stops before document probing',async()=>{
  for(const advance of [clock=>{clock.wall+=75_000},clock=>{clock.elapsed+=75_000},
                         clock=>{clock.wall-=1},clock=>{clock.elapsed-=1}]) {
    const clock={wall:1_800_000_000_000,elapsed:500,origin:1_799_999_999_500}
    const f=fixture()
    const window=f.api.windows.get
    f.api.windows.get=async id=>{const result=await window(id);advance(clock);return result}
    assert.equal(await fill(f.api,target,()=>({...clock})),false)
    assert.equal(f.messages.length,0)
    assert.equal(f.calls.length,0)
  }
})


test('renderer receives exact final wall and cross-context monotonic floors and deadlines',async()=>{
  const clock={wall:1_800_000_000_000,elapsed:500,origin:1_799_999_999_500}
  const f=fixture(({api})=>{
    clock.wall+=100; clock.elapsed+=100
    const original=api.tabs.get
    api.tabs.get=async(...args)=>{clock.wall+=73; clock.elapsed+=73; return original(...args)}
  })
  assert.equal(await fill(f.api,target,()=>({...clock})),true)
  assert.deepEqual(f.calls[1].args[2],{
    wallFloor:1_800_000_000_173,wallDeadline:1_800_000_010_100,
    monoFloor:1_800_000_000_173,monoDeadline:1_800_000_010_100
  })
  assert.deepEqual(Object.keys(f.messages[0]).sort(),['documentUrl','origin','request','v'])
  assert.deepEqual(f.calls[1].target,{tabId:6,documentIds:['same']})
})

test('invalid or changing worker monotonic origin cannot launch or deliver approval',async()=>{
  for(const originValue of [undefined,NaN,-1,Infinity]) {
    const f=fixture()
    assert.equal(await fill(f.api,target,()=>({wall:1_800_000_000_000,elapsed:500,origin:originValue})),false)
    assert.equal(f.messages.length,0)
  }
  const clock={wall:1_800_000_000_000,elapsed:500,origin:1_799_999_999_500}
  const f=fixture(()=>{clock.origin+=1})
  assert.equal(await fill(f.api,target,()=>({...clock})),false)
  assert.equal(f.calls.length,1)
})

import {launchDesktop} from '../companion/launch.mjs'
test('desktop launch requires explicit success and keeps native details private', async () => {
  const calls = []
  const runtime = {sendNativeMessage: async (...args) => { calls.push(args); return true }}
  assert.equal(await launchDesktop(runtime), '')
  assert.deepEqual(calls, [['dev.itsmesamey.mypass', 'open-desktop']])
  assert.match(await launchDesktop({sendNativeMessage: async () => 'true'}), /Launch failed/)
  const fail = message => launchDesktop({sendNativeMessage: async () => { throw Error(message) }})
  assert.match(await fail('Specified native messaging host not found.'), /Connector missing/)
  assert.doesNotMatch(await fail('private details'), /private details/)
})

test('desktop launch stops waiting without sending a duplicate request', async t => {
  t.mock.timers.enable({apis:['setTimeout']})
  let calls = 0
  const pending = launchDesktop({sendNativeMessage: () => { calls++; return new Promise(() => {}) }})
  t.mock.timers.tick(4000)
  assert.match(await pending, /slow/)
  assert.equal(calls, 1)
})

test('native send failure retires its approval deadline and disconnects once',async t=>{
  const f=fixture()
  const deadline={}
  const schedule=t.mock.method(globalThis,'setTimeout',()=>deadline)
  const clear=t.mock.method(globalThis,'clearTimeout',()=>{})
  const disconnect=t.mock.fn()
  const connect=f.api.runtime.connectNative
  f.api.runtime.connectNative=host=>({
    ...connect(host),disconnect,
    postMessage(){throw Error('closed')}
  })
  await assert.rejects(fill(f.api,target),/closed/)
  assert.equal(f.calls.length,1)
  assert.equal(disconnect.mock.callCount(),1)
  assert.equal(schedule.mock.callCount(),1)
  assert.equal(clear.mock.callCount(),1)
  assert.equal(clear.mock.calls[0].arguments[0],deadline)
})


test('popup detected document and full URL fence native approval before any disclosure',async()=>{
  for (const changed of [{documentId:''},{documentId:'old-document'},{documentUrl:origin+'/other'}]) {
    const f=fixture()
    assert.equal(await fill(f.api,{...target,...changed}),false)
    assert.equal(f.messages.length,0)
  }
  const f=fixture()
  f.api.scripting.executeScript=async()=>[{frameId:1,documentId:target.documentId,result:true}]
  assert.equal(await fill(f.api,target),false)
  assert.equal(f.messages.length,0)
})
