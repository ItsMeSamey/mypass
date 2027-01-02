import {test} from 'node:test'
import assert from 'node:assert/strict'

const revision="12345678-1234-4abc-8abc-123456789abc"
const featureStatus=(extra={})=>({revision,broad:false,detect:true,passkeys:false,matches:0,...extra})
const theme={bg:'#202020',panel:'#272727',ink:'#eeeeee',secondary:'#bbbbbb',line:'#555555',field:'#303030',accent:'#4488aa',on:'#ffffff',dark:true}
const row={reference:'11'.repeat(32),title:'Example',username:'synthetic-user',domain:'example.test'}
const page=(m,rows=[row],extra={})=>({v:5,request:m.request,token:'11'.repeat(16),offset:m.offset,next:null,status:'ready',theme,rows,...extra})

function setup() {
  const nodes = new Map()
  function get(id) {
    if (!nodes.has(id)) nodes.set(id, {
      setAttribute(key, value) { this[key] = value },
      getAttribute(key) { return this[key] },
      classList: {add() {}, remove() {},toggle(){}},
      append(...items){this.children=(this.children??[]).concat(items)},
      replaceChildren(...items){this.children=items},
      removeAttribute(key) {
        if (key === 'aria-label') this.ariaLabel = null
        else delete this[key]
      },
      value: id==='vaultSearch'?'':"24", get valueAsNumber(){return Number(this.value)}
    })
    return nodes.get(id)
  }
  globalThis.window = {addEventListener() {}}
  globalThis.document = {
    getElementById:get, querySelector:get, hasFocus:()=>true,
    documentElement:{style:{setProperty(){}}},createElement:()=>({append(...items){this.children=(this.children??[]).concat(items)}}),createDocumentFragment:()=>({append(...items){this.children=(this.children??[]).concat(items)}}),
    querySelectorAll:()=>Array.from({length:4}, () => ({checked:true}))
  }
  Object.defineProperty(navigator, 'userActivation', {value:{isActive:true}, configurable:true})
  globalThis.chrome = {
    extension:{getViews:()=>[window]},
    scripting:{executeScript:async ({args})=>args.length===4 ? new Promise(()=>{}) : [{frameId:0,documentId:'same',result:true}]},
    runtime:{sendNativeMessage:async()=>true}
  }
  let fillMessage=async()=>true
  chrome.runtime.featureMessage=async()=>featureStatus()
  chrome.runtime.listMessage=async m=>page(m)
  chrome.runtime.generatorMessage=async()=>({length:24,classes:15,avoid:false})
  Object.defineProperty(chrome.runtime,'sendMessage',{configurable:true,
    get(){return message=>message?.action==='vault-list'?chrome.runtime.listMessage(message):message?.action==="generator-settings"?chrome.runtime.generatorMessage(message):typeof message?.action==='string'&&message.action.startsWith('feature-')?
      chrome.runtime.featureMessage(message):fillMessage(message)},
    set(handler){fillMessage=handler}})
  return get
}

test('new launch replaces the previous checkmark and gets its full display time', async t => {
  t.mock.timers.enable({apis:['setTimeout']})
  const get = setup()
  await import('../companion/popup.mjs')
  const open = get('open')
  await open.onclick({isTrusted:true})
  assert.equal(open.ariaLabel, 'Launch requested')
  t.mock.timers.tick(1000)
  const next = open.onclick({isTrusted:true})
  assert.equal(open.ariaLabel, 'Unlock vault')
  await next
  t.mock.timers.tick(500)
  assert.equal(open.ariaLabel, 'Launch requested')
  t.mock.timers.tick(1000)
  assert.equal(open.ariaLabel, 'Unlock vault')
})

test('always-on features reconcile without a permission prompt or settings controls',async()=>{
  const get=setup();let calls=[]
  chrome.permissions={request:async()=>assert.fail('background must never prompt'),remove:async()=>assert.fail('must never revoke')}
  chrome.runtime.featureMessage=async m=>{calls.push(m);return featureStatus({broad:true,passkeys:true,matches:1})}
  await import('../companion/popup.mjs?always');await new Promise(setImmediate)
  assert.deepEqual(calls,[{action:'feature-status'}]);assert.equal(get('vaultRows').hidden,false)
})
test('locked, actual empty, unavailable and paged list have separate UI states',async()=>{
  const get=setup();let state='locked',pending=0
  chrome.runtime.listMessage=async m=>{
    if(state==='locked')return page(m,[],{status:'locked',token:'',offset:0})
    if(state==='failed')return {error:'host-missing'}
    if(state==='empty')return page(m,[])
    if(++pending===1)return page(m,[row],{next:1})
    assert.equal(m.token,'11'.repeat(16));assert.equal(m.offset,1)
    return page(m,[{...row,reference:'22'.repeat(32),domain:'second.test'}])
  }
  await import('../companion/popup.mjs?list');await new Promise(setImmediate)
  assert.equal(get('open').hidden,false);assert.equal(get('vaultRows').hidden,true)
  state='failed';get('retryVault').onclick({isTrusted:true});await new Promise(setImmediate)
  assert.equal(get('open').hidden,true);assert.match(get('vaultState').textContent,/missing/);assert.equal(get('retryVault').hidden,false)
  state='empty';get('retryVault').onclick({isTrusted:true});await new Promise(setImmediate)
  assert.equal(get('vaultState').textContent,'No logins');assert.equal(get('open').hidden,true)
  state='ready';get('retryVault').onclick({isTrusted:true});await new Promise(setImmediate)
  assert.equal(get('vaultRows').hidden,false);assert.equal(get('vaultState').textContent,'');assert.equal(pending,2)
})
test('late launch and copy errors cannot overwrite a newer fill prompt', async () => {
  const get = setup()
  const launch = Promise.withResolvers()
  const copy = Promise.withResolvers()
  const fill = Promise.withResolvers()
  Object.defineProperty(navigator, 'clipboard', {
    configurable:true, value:{writeText:()=>copy.promise}
  })
  chrome.tabs = {query:async()=>[{id:1,windowId:2,url:'https://login.example.test',status:'complete'}]}
  chrome.runtime.sendNativeMessage = () => launch.promise
  chrome.runtime.sendMessage = () => fill.promise
  await import('../companion/popup.mjs?overlap')
  get("generatorTab").onclick();await new Promise(setImmediate);get("vaultTab").onclick()
  await new Promise(setImmediate)
  const tap = id => get(id).onclick({isTrusted:true})
  const pending = [tap('open'), tap('copy')]
  const approval = tap('fill')
  launch.resolve(false)
  copy.reject(Error())
  await Promise.all(pending)
  assert.equal(get('footer').textContent, 'Confirm in MyPass.')
  assert.equal(get('open').disabled, false)
  assert.equal(get('fill').disabled, true)
  fill.resolve(true)
  await approval
  assert.equal(get('footer').textContent, 'Login filled.')
  assert.equal(get('fill').disabled, false)
})

test('only the newest copy can confirm, even for the same generated value', async () => {
  const get = setup()
  const first = Promise.withResolvers()
  const second = Promise.withResolvers()
  const queue = [first,second]
  Object.defineProperty(navigator, 'clipboard', {
    configurable:true, value:{writeText:()=>queue.shift().promise}
  })
  await import('../companion/popup.mjs?copies')
  get("generatorTab").onclick();await new Promise(setImmediate)
  const copy = get('copy')
  const tap = () => copy.onclick({isTrusted:true})
  const older = tap()
  const newer = tap()
  second.reject(Error())
  await newer
  first.resolve()
  await older
  assert.notEqual(copy.ariaLabel, 'Copied')
  assert.match(get('footer').textContent, /Copy blocked/)
})

test('fill follows the original tab through loading and discards late eligibility replies', async () => {
  const get = setup()
  let update, sent = 0, queries = 0
  get('fill').hidden = true
  const tab = {id:1, windowId:2, url:'https://accounts.example.org', status:'loading'}
  const slow = Promise.withResolvers()
  chrome.tabs = {
    onUpdated:{addListener: listener => { update = listener }},
    query:async () => {
      queries++
      if (queries === 2) return slow.promise
      return [{...tab}]
    }
  }
  chrome.runtime.sendMessage = async () => { sent++; return true }
  await import('../companion/popup.mjs?navigation')
  await new Promise(setImmediate)
  const button = get('fill')
  assert.equal(button.hidden, true)
  update(2,{status:'complete'})
  assert.equal(queries, 1)
  tab.status = 'complete'
  update(1,{status:'complete'})
  tab.pendingUrl = 'https://next.example.org'
  update(1,{status:'loading'})
  slow.resolve([{...tab,pendingUrl:undefined}])
  await new Promise(setImmediate)
  assert.equal(button.hidden, true)
  delete tab.pendingUrl
  update(1,{status:'complete'})
  await new Promise(setImmediate)
  assert.equal(button.hidden, false)
  assert.equal(get('site').textContent, 'accounts.example.org')
  const previous = button.onclick
  tab.id = 3
  update(1,{discarded:true})
  await new Promise(setImmediate)
  assert.equal(button.hidden, true)
  await previous({isTrusted:true})
  assert.equal(sent, 0)
})

test('navigation clears the old prompt and ignores late fill confirmation', async () => {
  const get = setup()
  let update
  const result = Promise.withResolvers()
  const tab = {id:1, windowId:2, url:'https://accounts.example.org', status:'complete'}
  chrome.tabs = {
    onUpdated:{addListener: listener => { update = listener }},
    query:async () => [tab]
  }
  chrome.runtime.sendMessage = () => result.promise
  get('footer').textContent = ''
  await import('../companion/popup.mjs?pending')
  await new Promise(setImmediate)
  const approval = get('fill').onclick({isTrusted:true})
  assert.equal(get('footer').textContent, 'Confirm in MyPass.')
  tab.status = 'loading'
  update(1,{status:'loading'})
  result.resolve(true)
  await approval
  assert.equal(get('footer').textContent, '')
  assert.equal(get('fill').hidden, true)
})

test('a late initial query pins the opening tab before processing navigation', async () => {
  const get = setup()
  const opening = Promise.withResolvers()
  let update, queries = 0
  chrome.tabs = {
    onUpdated:{addListener: listener => { update = listener }},
    query:async () => ++queries === 1 ? opening.promise :
      [{id:2,windowId:2,url:'https://other.example.org',status:'complete'}]
  }
  await import('../companion/popup.mjs?opening')
  update(2,{status:'complete'})
  assert.equal(queries, 1)
  opening.resolve([{id:1,windowId:2,url:'https://accounts.example.org',status:'complete'}])
  await new Promise(setImmediate)
  assert.equal(queries, 2)
  assert.equal(get('fill').hidden, true)
  assert.equal(get('fill').onclick, null)
})

test('the popup uses only the local origin icon and rejects late or foreign artwork', async t => {
  const get = setup()
  const images = []
  let update
  const tab = {id:1, windowId:2, status:'complete',
    url:'https://www.example.org/login/private?token=never',
    favIconUrl:'https://www.example.org/icon.png?token=never'}
  chrome.tabs = {onUpdated:{addListener:cb=>{update=cb}},query:async()=>[tab]}
  chrome.runtime.getURL = path => 'chrome-extension://mock'+path
  globalThis.Image = class { constructor(){this.naturalWidth=32;images.push(this)} }
  t.after(()=>{delete globalThis.Image})
  const icon = get('siteIcon')
  icon.replaceChildren = image => {icon.rendered = image}
  await import('../companion/popup.mjs?icons')
  await new Promise(setImmediate)
  assert.equal(icon.textContent,'E')
  const url = new URL(images[0].src)
  assert.equal(url.protocol,'chrome-extension:')
  assert.equal(url.pathname,'/_favicon/')
  assert.equal(url.searchParams.get('pageUrl'),'https://www.example.org/')
  assert.ok(!url.href.includes('never'))
  update(1,{favIconUrl:'https://cdn.example.org/icon.png'})
  images[0].onload()
  assert.equal(images.length,1)
  assert.equal(icon.rendered,undefined)
  update(1,{favIconUrl:tab.favIconUrl})
  images[1].onload()
  assert.equal(icon.rendered,images[1])
  assert.equal(get('site').textContent,'www.example.org')
})


test('generator tab shows full value by default, eye masks only display, and changes dispatch exact settings',async t=>{
  t.mock.timers.enable({apis:['setTimeout']});const get=setup();let calls=[],prefs={length:64,classes:15,avoid:true}
  chrome.runtime.generatorMessage=async m=>{calls.push(m);if(m.field==='length')prefs.length=m.value;return {...prefs}}
  await import('../companion/popup.mjs?generator');get('generatorTab').onclick();await new Promise(setImmediate)
  assert.equal(get('generatorPanel').hidden,false);assert.equal(get('generatorPanel').inert,false);assert.equal(get('generatorTab').getAttribute('aria-selected'),'true')
  const original=get('password').value;assert.equal(original.length,64);assert.doesNotMatch(original,/[01IlO•]/)
  get("generatorTab").onclick();assert.equal(get("password").value,original)
  get("vaultTab").onclick();get("generatorTab").onclick();await new Promise(setImmediate);assert.equal(get("password").value,original)
  get('show').onclick();assert.equal(get('password').value,'•'.repeat(64));get("vaultTab").onclick();get("generatorTab").onclick();await new Promise(setImmediate);assert.equal(get("password").value,"•".repeat(64));let copied
  Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async v=>{copied=v}}});await get('copy').onclick({isTrusted:true});assert.equal(copied,original)
  t.mock.timers.tick(1500);assert.equal(get('copy').ariaLabel,'Copy password');get('show').onclick();assert.equal(get('password').value,original)
  get('size').value='32';get('size').oninput();await get('size').onchange();assert.deepEqual(calls.at(-1),{action:'generator-settings',field:'length',value:32});assert.equal(get('password').value.length,32)
  const second=get("password").value;get("vaultTab").onclick();assert.equal(get("generatorPanel").hidden,true);assert.equal(get("generatorPanel").inert,true)
  get("generatorTab").onclick();await new Promise(setImmediate);assert.equal(get("password").value,second)
})
test('automatic popup detection follows real document eligibility and invalidates old controls',async()=>{
  const get=setup(), first=Promise.withResolvers(), second=Promise.withResolvers(), third=Promise.withResolvers()
  const tab={id:1,windowId:2,url:'https://login.example.test/signin',status:'complete'}
  let activated, probes=0, sent=[]
  chrome.tabs={query:async()=>[tab],onActivated:{addListener:f=>{activated=f}}}
  chrome.scripting={executeScript:async ({target,world,args})=>{
    assert.equal(world,'ISOLATED');assert.equal(args[0],tab.url);assert.equal(args[1],null)
    if (++probes===1) {assert.deepEqual(target,{tabId:1,frameIds:[0]});return [{frameId:0,documentId:'one',result:false}]}
    assert.deepEqual(target,{tabId:1,documentIds:['one']});assert.equal(args[2],null)
    if(probes===2){assert.equal(args[3],false);return first.promise}
    if(probes===3){assert.equal(args[3],true);return second.promise}
    assert.equal(args[3],false);return third.promise
  }}
  chrome.runtime.sendMessage=async x=>{sent.push(x);return true}
  await import('../companion/popup.mjs?automatic-dynamic')
  await new Promise(setImmediate)
  assert.equal(get('fill').hidden,true);assert.equal(get('siteStatus').hidden,true);assert.equal(sent.length,0)
  first.resolve([{frameId:0,documentId:'one',result:true}]);await new Promise(setImmediate)
  assert.equal(get('fill').hidden,false);assert.equal(get('siteStatus').hidden,true)
  const old=get('fill').onclick;await old({isTrusted:true})
  assert.deepEqual(sent,[{action:'fill',origin:'https://login.example.test',tabId:1,windowId:2,documentId:'one',documentUrl:tab.url}])
  second.resolve([{frameId:0,documentId:'one',result:false}]);await new Promise(setImmediate)
  assert.equal(get('fill').hidden,true);await old({isTrusted:true});assert.equal(sent.length,1)
  activated({tabId:2});third.resolve([{frameId:0,documentId:'one',result:true}]);await new Promise(setImmediate)
  assert.equal(get('fill').hidden,true);assert.equal(sent.length,1)
})

test('delayed old popup settings read cannot overwrite later acknowledged durable change',async()=>{
  const get=setup(),stale=Promise.withResolvers();let durable={length:24,classes:15,avoid:false},calls=[]
  chrome.runtime.generatorMessage=async message=>{
    calls.push(message)
    if(calls.length===1)return stale.promise
    if(message.field==='length')durable={...durable,length:message.value}
    return {...durable}
  }
  await import('../companion/popup.mjs?stale-settings')
  get('generatorTab').onclick();assert.equal(calls.length,1);assert.equal(get('password').value.length,24)
  get('size').value='37';get('size').oninput();await get('size').onchange()
  assert.deepEqual(calls[1],{action:'generator-settings',field:'length',value:37})
  assert.equal(durable.length,37);const acknowledged=get('password').value;assert.equal(acknowledged.length,37)
  stale.resolve({length:64,classes:8,avoid:true});await new Promise(setImmediate)
  assert.equal(get('size').valueAsNumber,37);assert.equal(get('password').value,acknowledged)
  get('vaultTab').onclick();get('generatorTab').onclick();await new Promise(setImmediate)
  assert.equal(get('size').valueAsNumber,37);assert.equal(get('password').value,acknowledged);assert.deepEqual(durable,{length:37,classes:15,avoid:false})
})
