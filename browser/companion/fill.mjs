export function site(url) {
  try {
    const u = new URL(url)
    const labels = u.hostname.split('.')
    if (u.protocol === 'https:' && !u.username && !u.password && !u.port &&
        u.hostname.length <= 253 && labels.length > 1 && /^[a-z]{2,63}$/.test(labels.at(-1)) &&
        labels.every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) return u.origin
  } catch {}
  return null
}

// Runs only in the isolated world of the main frame. Never return field values.
export function login(url, credentials) {
  if (window !== top || location.href !== url || location.protocol !== 'https:' ||
      document.visibilityState !== 'visible' || document.prerendering) return false
  const passwords = document.querySelectorAll('input[type=password]')
  if (passwords.length !== 1) return false
  const secret = passwords[0]
  const form = secret.form
  if (!form || !['','current-password'].includes(secret.autocomplete)) return false
  const attr = key => Element.prototype.getAttribute.call(form, key)
  if (attr('method')?.toLowerCase() !== 'post' || attr('autocomplete')?.toLowerCase() === 'off' ||
      (attr('target') && attr('target') !== '_self')) return false
  const action = new URL(attr('action') || location.href, document.baseURI)
  if (action.protocol !== 'https:' || action.origin !== location.origin || action.username || action.password ||
      Element.prototype.querySelector.call(form, '[formaction],[formmethod],[formtarget]')) return false
  const names = [...document.querySelectorAll('input')].filter(field =>
    field.form === form && ['text','email'].includes(field.type))
  if (names.length !== 1 || !['','username','email'].includes(names[0].autocomplete)) return false
  const name = names[0]
  if (!secret.autocomplete && !name.autocomplete && name.type !== 'email') return false
  function visible(field) {
    if (field.matches(':disabled') || field.readOnly || field.closest('[inert],[hidden],[aria-hidden=true]') ||
        field.value.length || !field.checkVisibility({checkOpacity:true, checkVisibilityCSS:true})) return false
    const box = field.getBoundingClientRect()
    return box.width > 8 && box.height > 8 &&
      document.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2) === field
  }
  if (!visible(name) || !visible(secret)) return false
  if (!credentials) return true
  if (!document.hasFocus() || location.origin !== credentials.origin ||
      (name.maxLength >= 0 && name.maxLength < credentials.username.length) ||
      (secret.maxLength >= 0 && secret.maxLength < credentials.password.length)) return false
  name.value = credentials.username
  secret.value = credentials.password
  for (const field of [name, secret]) field.dispatchEvent(new Event('input', {bubbles:true}))
  return true
}

function approve(api, query) {
  const port = api.runtime.connectNative('dev.itsmesamey.mypass')
  return new Promise(resolve => {
    const timer = setTimeout(() => resolve(false), 76000)
    port.onMessage.addListener(result => { clearTimeout(timer); resolve(result) })
    port.onDisconnect.addListener(() => {
      void api.runtime.lastError
      clearTimeout(timer)
      resolve(false)
    })
    port.postMessage(query)
  }).finally(() => port.disconnect())
}

export async function fill(api, target) {
  const {tabId,windowId,origin} = target
  async function current() {
    const tab = await api.tabs.get(tabId)
    if (!tab.active || tab.incognito || tab.discarded || tab.status !== 'complete' || tab.pendingUrl ||
        tab.windowId !== windowId || !origin || site(tab.url) !== origin) throw Error()
    const win = await api.windows.get(windowId)
    if (win.type !== 'normal' || win.incognito) throw Error()
    return {url:tab.url, focused:win.focused}
  }
  const initial = await current()
  if (!initial.focused) return false
  const [probe] = await api.scripting.executeScript({
    target:{tabId,frameIds:[0]}, world:'ISOLATED', func:login, args:[initial.url,null]
  })
  if (!probe?.result || probe.frameId !== 0 || !probe.documentId) return false
  const query = {v:1,origin,request:crypto.randomUUID()}
  const start = Date.now()
  const result = await approve(api,query)
  if (!result || Object.keys(result).length !== 5 || result.v !== 1 || result.origin !== origin ||
      result.request !== query.request || typeof result.username !== 'string' || !result.username ||
      typeof result.password !== 'string' || !result.password) return false
  // Desktop approval can temporarily take focus away from the browser.
  const expires = Math.min(start + 75000, Date.now() + 10000)
  while (Date.now() < expires) {
    const active = await current()
    if (active.url !== initial.url || Date.now() >= expires) return false
    if (active.focused) {
      const [done] = await api.scripting.executeScript({
        target:{tabId,documentIds:[probe.documentId]}, world:'ISOLATED', func:login,
        args:[initial.url,{origin,username:result.username,password:result.password}]
      })
      return done?.frameId === 0 && done.documentId === probe.documentId && done.result === true
    }
    await new Promise(resolve => setTimeout(resolve,200))
  }
  return false
}
