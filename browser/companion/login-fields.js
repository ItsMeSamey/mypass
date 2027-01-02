// One isolated-world structural classifier for explicit delivery and passive detection.
;(() => {
// Runs only in the isolated world of the main frame. Never return field values.
function login(url, credentials, bounds = null, watchPrevious = null, passive = false) {
  // Passive detection never reads either input value and cannot request delivery.
  if (typeof passive !== 'boolean' || (passive && (credentials !== null || bounds !== null || watchPrevious !== null))) return false
  function check() {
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
    function visible(field, empty = true) {
      if (field.matches(':disabled') || field.readOnly || field.closest('[inert],[hidden],[aria-hidden=true]') ||
          (empty && !passive && field.value.length) || !field.checkVisibility({checkOpacity:true, checkVisibilityCSS:true})) return false
      const box = field.getBoundingClientRect()
      return box.width > 8 && box.height > 8 &&
        document.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2) === field
    }
    if (!visible(name, false) || !visible(secret)) return false
    if (!credentials) return true
    if (!document.hasFocus() || location.origin !== credentials.origin ||
        (name.maxLength >= 0 && name.maxLength < credentials.username.length) ||
        (secret.maxLength >= 0 && secret.maxLength < credentials.password.length)) return false
    // This isolated renderer task may run long after executeScript was queued.
    // High Resolution Time timeOrigin + now translates the worker's monotonic
    // deadline across contexts. Require both current clocks and both bounds;
    // malformed or rolled-back/expired samples fail before touching either field.
    const {wallFloor,wallDeadline,monoFloor,monoDeadline} = bounds ?? {}
    const wall = Date.now(), mono = performance.timeOrigin + performance.now()
    if (![wallFloor,wallDeadline,monoFloor,monoDeadline,wall,mono].every(Number.isFinite) ||
        wallFloor < 0 || monoFloor < 0 || wall < wallFloor || wall >= wallDeadline ||
        mono < monoFloor || mono >= monoDeadline) return false
    // A known account may already occupy the username field. Compare only
    // after the explicit selected credential and all delivery fences; never
    // return that existing value or overwrite a different account.
    const previousName = name.value
    if (previousName && previousName !== credentials.username) return false
    if (!previousName) name.value = credentials.username
    secret.value = credentials.password
    if (!previousName) name.dispatchEvent(new Event('input', {bubbles:true}))
    secret.dispatchEvent(new Event('input', {bubbles:true}))
    return true
  }
  if (watchPrevious === null) return check()
  // Read-only watcher is used only by an open popup, on its exact document.
  // It returns a boolean, never a field value, and owns a bounded lifetime.
  if (credentials !== null || bounds !== null || typeof watchPrevious !== 'boolean') return false
  const safe = () => { try { return check() } catch { return false } }
  return new Promise(resolve => {
    let pending = null, deadline = null, finished = false
    const events = ['input','change','focusin','focusout','visibilitychange','scroll']
    const finish = result => {
      if (finished) return
      finished = true
      clearTimeout(pending); clearTimeout(deadline)
      observer.disconnect()
      for (const event of events) document.removeEventListener(event, schedule, true)
      window.removeEventListener('resize', schedule)
      window.removeEventListener('pagehide', retire)
      resolve(result)
    }
    const sample = () => {
      pending = null
      const result = safe()
      if (result !== watchPrevious) finish(result)
    }
    function schedule() { if (!finished && pending === null) pending = setTimeout(sample, 100) }
    function retire() { finish(false) }
    const observer = new MutationObserver(schedule)
    observer.observe(document, {subtree:true,childList:true,attributes:true,attributeFilter:[
      'type','autocomplete','method','target','action','disabled','readonly','hidden','aria-hidden','inert','style','class','form','formaction','formmethod','formtarget','value'
    ]})
    for (const event of events) document.addEventListener(event, schedule, true)
    window.addEventListener('resize', schedule)
    window.addEventListener('pagehide', retire, {once:true})
    deadline = setTimeout(() => finish(safe()), 1500)
    sample() // read after the observer is registered, closing the initial race
  })
}

globalThis.__mypassLoginFields = login
})()
