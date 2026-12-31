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
