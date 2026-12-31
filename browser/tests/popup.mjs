import {test} from 'node:test'
import assert from 'node:assert/strict'

function setup() {
  const nodes = new Map()
  function get(id) {
    if (!nodes.has(id)) nodes.set(id, {
      setAttribute(key, value) { this[key] = value },
      getAttribute(key) { return this[key] },
      classList: {add() {}, remove() {}},
      removeAttribute() { this.ariaLabel = null },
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
  assert.equal(open.ariaLabel, null)
  await next
  t.mock.timers.tick(500)
  assert.equal(open.ariaLabel, 'Launch requested')
  t.mock.timers.tick(1000)
  assert.equal(open.ariaLabel, null)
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
