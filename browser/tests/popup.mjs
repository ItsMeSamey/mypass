import {test} from 'node:test'
import assert from 'node:assert/strict'

function setup() {
  const nodes = new Map()
  function get(id) {
    if (!nodes.has(id)) nodes.set(id, {
      setAttribute(key, value) { this[key] = value },
      getAttribute(key) { return this[key] },
      classList: {add() {}, remove() {}},
      removeAttribute(key) {
        if (key === 'aria-label') this.ariaLabel = null
        else delete this[key]
      },
      valueAsNumber: 24
    })
    return nodes.get(id)
  }
  globalThis.window = {addEventListener() {}}
  globalThis.document = {
    getElementById:get, querySelector:get, hasFocus:()=>true,
    querySelectorAll:()=>Array.from({length:4}, () => ({checked:true}))
  }
  Object.defineProperty(navigator, 'userActivation', {value:{isActive:true}, configurable:true})
  globalThis.chrome = {
    extension:{getViews:()=>[window]},
    scripting:{executeScript:async ({args})=>args.length===4 ? new Promise(()=>{}) : [{frameId:0,documentId:'same',result:true}]},
    runtime:{sendNativeMessage:async()=>true}
  }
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
  assert.equal(open.ariaLabel, 'Open vault')
  await next
  t.mock.timers.tick(500)
  assert.equal(open.ariaLabel, 'Launch requested')
  t.mock.timers.tick(1000)
  assert.equal(open.ariaLabel, 'Open vault')
})

test('host permission is serialized and failed registration releases the grant', async () => {
  const get = setup()
  let resolve, granted = false, requests = 0, removals = 0
  const initial = new Promise(done => { resolve = done })
  chrome.permissions = {
    contains: async () => { await initial; return granted },
    request: async () => { requests++; granted = true; return true },
    remove: async () => { removals++; granted = false; return true }
  }
  chrome.scripting = {
    getRegisteredContentScripts: async () => [],
    registerContentScripts: async () => { throw Error('private') }
  }
  await import('../companion/popup.mjs?registration')
  const button = get('passkeys')
  const tap = () => button.onclick({isTrusted:true})
  await tap()
  assert.equal(requests, 0)
  resolve()
  await new Promise(setImmediate)
  await Promise.all([tap(),tap()])
  assert.equal(requests, 1)
  assert.equal(removals, 1)
  assert.equal(get('passkeyState').textContent, 'Off')
  assert.equal(button.disabled, false)
  assert.doesNotMatch(get('footer').textContent, /private/)
})

test('incomplete registration can still revoke permission if cleanup fails', async () => {
  const get = setup()
  let granted = true
  chrome.permissions = {
    contains: async () => granted,
    remove: async () => { granted = false; return true }
  }
  chrome.scripting = {
    getRegisteredContentScripts: async () => [{id:'mypass-passkey-main'}],
    unregisterContentScripts: async () => { assert.equal(granted, false); throw Error() }
  }
  await import('../companion/popup.mjs?incomplete')
  await new Promise(setImmediate)
  assert.equal(get('passkeyState').textContent, 'Incomplete')
  await get('passkeys').onclick({isTrusted:true})
  assert.equal(granted, false)
  assert.equal(get('passkeyState').textContent, 'Off')
})

test('permission can be removed even when the scripting service is offline', async () => {
  const get = setup()
  let granted = true
  chrome.permissions = {
    contains: async () => granted,
    remove: async () => { granted = false; return true }
  }
  chrome.scripting = {getRegisteredContentScripts: async () => { throw Error() }}
  await import('../companion/popup.mjs?offline')
  await new Promise(setImmediate)
  assert.equal(get('passkeyState').textContent, 'Incomplete')
  await get('passkeys').onclick({isTrusted:true})
  assert.equal(granted, false)
  assert.equal(get('passkeyState').textContent, 'Off')
})

test('unknown passkey status enables retry without requesting or revoking access', async () => {
  const get = setup()
  const retry = Promise.withResolvers()
  let probes = 0, requests = 0, removals = 0, granted = true
  chrome.permissions = {
    contains: async () => {
      if (++probes === 1) throw Error('temporary status failure')
      if (probes === 2) await retry.promise
      return granted
    },
    request: async () => { requests++; granted = true; return true },
    remove: async () => { removals++; granted = false; return true }
  }
  chrome.scripting = {getRegisteredContentScripts:async()=>[]}
  await import('../companion/popup.mjs?statusretry')
  await new Promise(setImmediate)
  const button = get('passkeys')
  assert.equal(get('passkeyState').textContent, 'Unavailable')
  assert.equal(button.disabled, false)
  assert.equal(button.ariaBusy, 'false')
  assert.equal(button.getAttribute('aria-pressed'), undefined)
  assert.equal(button.title, 'Retry passkey status')
  await button.onclick({isTrusted:false})
  assert.equal(probes, 1)
  const pending = button.onclick({isTrusted:true})
  assert.equal(button.disabled, true)
  await button.onclick({isTrusted:true})
  assert.equal(probes, 2)
  assert.equal(requests, 0)
  assert.equal(removals, 0)
  retry.resolve()
  await pending
  assert.equal(get('passkeyState').textContent, 'Incomplete')
  assert.equal(button.getAttribute('aria-pressed'), 'true')
  assert.equal(button.disabled, false)
  assert.equal(requests, 0)
  assert.equal(removals, 0)
  await button.onclick({isTrusted:true})
  assert.equal(removals, 1)
  assert.equal(requests, 0)
  assert.equal(get('passkeyState').textContent, 'Off')
})

test('passkey status failure after registration allows retry without a second grant', async () => {
  const get = setup()
  let probes = 0, requests = 0, removals = 0, granted = false
  let scripts = []
  chrome.permissions = {
    contains: async () => {
      if (++probes === 2) throw Error('temporary status failure')
      return granted
    },
    request: async () => { requests++; granted = true; return true },
    remove: async () => { removals++; granted = false; return true }
  }
  chrome.scripting = {
    getRegisteredContentScripts: async () => scripts,
    registerContentScripts: async value => { scripts = value },
    unregisterContentScripts: async () => { scripts = [] }
  }
  await import('../companion/popup.mjs?poststatusretry')
  await new Promise(setImmediate)
  const button = get('passkeys')
  assert.equal(get('passkeyState').textContent, 'Off')
  await button.onclick({isTrusted:true})
  assert.equal(requests, 1)
  assert.equal(removals, 0)
  assert.equal(get('passkeyState').textContent, 'Unavailable')
  assert.equal(button.disabled, false)
  assert.equal(button.getAttribute('aria-pressed'), undefined)
  await button.onclick({isTrusted:true})
  assert.equal(probes, 3)
  assert.equal(requests, 1)
  assert.equal(removals, 0)
  assert.equal(get('passkeyState').textContent, 'On')
  assert.equal(button.getAttribute('aria-pressed'), 'true')
  assert.equal(button.disabled, false)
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

test('two registrations in the wrong script worlds never report ready', async () => {
  const get = setup()
  chrome.permissions = {contains:async()=>true}
  const scripts = ['main','isolated'].map(name=>({
    id:'mypass-passkey-'+name,js:['passkeys-'+name+'.js'],world:'MAIN',
    runAt:'document_start',matches:['https://*/*']
  }))
  chrome.scripting = {getRegisteredContentScripts:async()=>scripts}
  await import('../companion/popup.mjs?wrongworld')
  await new Promise(setImmediate)
  assert.equal(get('passkeyState').textContent,'Incomplete')
  scripts[1].world='ISOLATED'
  await import('../companion/popup.mjs?correctworld')
  await new Promise(setImmediate)
  assert.equal(get('passkeyState').textContent,'On')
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


test('icon-only actions retain accessible names and collapsed preferences are inert', async t => {
  t.mock.timers.enable({apis:['setTimeout']})
  const get = setup()
  const panel = get('preferences'), generator = get('generatorPanel')
  panel.hidden = panel.inert = generator.hidden = generator.inert = true
  await import('../companion/popup.mjs?compact-accessible')
  assert.equal(get('copy').ariaLabel, 'Copy password')
  get('generatorToggle').onclick()
  assert.equal(generator.hidden, false)
  assert.equal(generator.inert, false)
  assert.equal(get('generatorToggle').getAttribute('aria-expanded'),'true')
  get('options').onclick()
  assert.equal(panel.hidden, false)
  assert.equal(panel.inert, false)
  assert.equal(get('options').getAttribute('aria-expanded'), 'true')
  get('options').onclick()
  assert.equal(panel.hidden, true)
  assert.equal(panel.inert, true)
  assert.equal(get('options').getAttribute('aria-expanded'), 'false')
  Object.defineProperty(navigator, 'clipboard', {configurable:true,value:{writeText:async()=>{}}})
  await get('copy').onclick({isTrusted:true})
  assert.equal(get('copy').ariaLabel, 'Copied')
  t.mock.timers.tick(1500)
  assert.equal(get('copy').ariaLabel, 'Copy password')
  get('show').onclick()
  assert.equal(get('password').type, 'text')
  get('generatorToggle').onclick()
  assert.equal(generator.hidden, true)
  assert.equal(generator.inert, true)
  assert.equal(get('password').type, 'password')
  assert.equal(get('generatorToggle').getAttribute('aria-expanded'),'false')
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
  assert.equal(get('fill').hidden,true);assert.equal(get('siteStatus').textContent,'No sign-in fields detected');assert.equal(get('siteStatus').hidden,false);assert.equal(sent.length,0)
  first.resolve([{frameId:0,documentId:'one',result:true}]);await new Promise(setImmediate)
  assert.equal(get('fill').hidden,false);assert.equal(get('siteStatus').hidden,true)
  const old=get('fill').onclick;await old({isTrusted:true})
  assert.deepEqual(sent,[{action:'fill',origin:'https://login.example.test',tabId:1,windowId:2,documentId:'one',documentUrl:tab.url}])
  second.resolve([{frameId:0,documentId:'one',result:false}]);await new Promise(setImmediate)
  assert.equal(get('fill').hidden,true);await old({isTrusted:true});assert.equal(sent.length,1)
  activated({tabId:2});third.resolve([{frameId:0,documentId:'one',result:true}]);await new Promise(setImmediate)
  assert.equal(get('fill').hidden,true);assert.equal(sent.length,1)
})
