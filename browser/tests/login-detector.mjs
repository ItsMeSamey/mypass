import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {createContext,runInContext} from 'node:vm'
const source=readFileSync(new URL('../companion/login-detector.js',import.meta.url),'utf8')
const key='mypass.features.v1'
const drain=async()=>{for(let n=0;n<12;n++)await Promise.resolve()}
function fixture(){
  let state={detect:true,passkeys:false,detectRevision:'a'},allowed=true,eligible=true,witness=null
  const document=new EventTarget(),window=new EventTarget(),messages=[],calls=[],timers=new Map(),observers=[]
  Object.assign(document,{visibilityState:'visible',prerendering:false})
  let storageEvent,workerEvent,id=0
  class Observer{
    constructor(callback){this.callback=callback;this.active=false;observers.push(this)}
    observe(target,options){assert.equal(target,document);assert.equal(options.subtree,true);assert.equal(options.childList,true);assert.equal(options.attributes,true);assert.equal(options.attributeFilter.includes('value'),false);this.active=true}
    disconnect(){this.active=false}
  }
  const chrome={storage:{local:{get:async name=>{assert.equal(name,key);return {[key]:{...state}}}},onChanged:{addListener:cb=>storageEvent=cb}},runtime:{id:'extension',onMessage:{addListener:cb=>workerEvent=cb},sendMessage:async message=>{
    messages.push(JSON.parse(JSON.stringify(message)))
    if(message.action==='detector-ready')return witness?await witness:allowed?{revision:message.revision}:false
  }}}
  const sandbox=createContext({window,top:window,document,location:{href:'https://synthetic.test/login'},chrome,MutationObserver:Observer,
    __mypassLoginFields:(...args)=>{calls.push(args);return eligible},
    setTimeout:(fn,delay)=>{assert.equal(delay,200);timers.set(++id,fn);return id},clearTimeout:id=>timers.delete(id)});runInContext(source,sandbox)
  return {document,window,messages,calls,timers,observers,wake:()=>runInContext(source,sandbox),mutate:()=>observers.filter(o=>o.active).forEach(o=>o.callback()),
    runTimers:()=>{for(const [id,fn] of [...timers]){timers.delete(id);fn()}},
    change:next=>{state=next;storageEvent({[key]:{newValue:next}},'local')},
    allow:v=>allowed=v,setEligible:v=>eligible=v,delay:pending=>witness=pending,
    retire:sender=>workerEvent({action:'detector-retire'},sender)}
}
test('passive detector authorizes before observing, coalesces events and reports only structural state',async()=>{
  const f=fixture();assert.equal(f.calls.length,0);await drain()
  assert.deepEqual(f.messages,[{action:'detector-ready',revision:'a'},{action:'detector-state',revision:'a',eligible:true}])
  assert.deepEqual(f.calls,[['https://synthetic.test/login',null,null,null,true]])
  for(let n=0;n<30;n++){f.mutate();f.document.dispatchEvent(new Event('focusin'))}
  assert.equal(f.timers.size,1);f.runTimers();await drain();assert.equal(f.calls.length,2);assert.equal(f.messages.length,2)
  f.setEligible(false);f.mutate();f.runTimers();await drain();assert.deepEqual(f.messages.at(-1),{action:'detector-state',revision:'a',eligible:false})
  f.document.visibilityState='hidden';f.document.dispatchEvent(new Event('visibilitychange'));assert.equal(f.observers.some(o=>o.active),false)
  f.mutate();f.runTimers();assert.equal(f.calls.length,3)
})
test('durable retirement fences delayed authorization and old injected observers',async()=>{
  const f=fixture();let resolve;f.delay(new Promise(r=>resolve=r));await drain();assert.equal(f.calls.length,0)
  f.change({detect:false,passkeys:true,detectRevision:'b'});resolve({revision:'a'});await drain()
  assert.equal(f.calls.length,0);assert.equal(f.observers.length,0)
  f.delay(null);f.allow(false);f.change({detect:true,passkeys:true,detectRevision:'c'});await drain()
  assert.equal(f.calls.length,0);assert.equal(f.observers.length,0)
  f.allow(true);f.change({detect:true,passkeys:false,detectRevision:'d'});await drain();assert.equal(f.calls.length,1)
  f.mutate();f.retire({id:'foreign'});assert.equal(f.timers.size,1)
  f.retire({id:'extension'});assert.equal(f.timers.size,0);assert.equal(f.observers.some(o=>o.active),false)
  f.allow(false);f.window.dispatchEvent(new Event('pagehide'));f.window.dispatchEvent(new Event('pageshow'));await drain();assert.equal(f.calls.length,1)
})
test('registered and active-document injection share one isolated detector observer',async()=>{
  const f=fixture();await drain()
  assert.equal(f.observers.filter(o=>o.active).length,1)
  f.wake();f.wake();await drain()
  assert.equal(f.observers.filter(o=>o.active).length,1)
  assert.equal(f.calls.length,2)
  for(let n=0;n<25;n++)f.mutate()
  assert.equal(f.timers.size,1)
  f.change({detect:false,passkeys:true,detectRevision:'retired'});await drain()
  assert.equal(f.observers.filter(o=>o.active).length,0)
})
