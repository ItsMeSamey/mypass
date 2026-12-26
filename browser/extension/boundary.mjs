export const site = 'https://login.example.invalid'
const extensionId = 'kleafgiamhpmmoejihnhfcplbombijjp'
const states = ['disabled', 'locked', 'denied', 'expired', 'pending']
function requireSafe(ok) {
  if (!ok) throw Error('Unavailable')
}
const validId = n => Number.isInteger(n) && n > 0 && n <= 2147483647
const bounded = value => new TextEncoder().encode(JSON.stringify(value)).length <= 1024

export async function target(api) {
  requireSafe(api.runtime.id === extensionId)
  const win = await api.windows.getCurrent()
  requireSafe(win.focused && win.type === 'normal' && win.incognito === false && validId(win.id))
  const tabs = await api.tabs.query({windowId: win.id, active: true})
  requireSafe(tabs.length === 1)
  const t = tabs[0]
  requireSafe(validId(t.id) && t.windowId === win.id && t.active && t.incognito === false &&
    !t.pendingUrl && t.status === 'complete' && typeof t.url === 'string')
  const url = new URL(t.url)
  requireSafe(url.protocol === 'https:' && url.origin === site && !url.username && !url.password)
  const f = await api.webNavigation.getFrame({tabId: t.id, frameId: 0})
  requireSafe(f && f.errorOccurred === false && f.parentFrameId === -1 && f.frameType === 'outermost_frame' &&
    f.documentLifecycle === 'active' && f.url === t.url && typeof f.documentId === 'string' &&
    /^[a-zA-Z0-9_-]{1,64}$/.test(f.documentId))
  return {origin: site, tab: t.id, window: win.id, frame: 0, document: f.documentId}
}

export function checkReply(reply, id) {
  requireSafe(reply && Object.keys(reply).sort().join('|') === 'id|state|v' &&
    reply.v === 1 && reply.id === id && states.includes(reply.state) && bounded(reply))
  return reply.state
}

export function once(api, initial, active) {
  let used = false
  return async (event, op) => {
    requireSafe(!used && event.isTrusted === true && event.type === 'click' &&
      active() && ['fill', 'reveal'].includes(op))
    used = true
    const issued = Date.now()
    async function recheck() {
      const current = await target(api)
      const elapsed = Date.now() - issued
      requireSafe(JSON.stringify(current) === JSON.stringify(initial) &&
        elapsed >= 0 && elapsed <= 5000 && active())
    }
    await recheck()
    const req = {v: 1, id: crypto.randomUUID(), op, ...initial, gesture: true, issued}
    requireSafe(bounded(req))
    const reply = await api.runtime.sendNativeMessage('org.mypass.local', req)
    await recheck()
    return checkReply(reply, req.id)
  }
}
