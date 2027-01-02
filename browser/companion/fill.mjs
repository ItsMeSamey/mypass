import './login-fields.js'
export const login = globalThis.__mypassLoginFields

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

function approve(api, query) {
  const port = api.runtime.connectNative('dev.itsmesamey.mypass')
  let timer
  return new Promise(resolve => {
    timer = setTimeout(() => resolve(false), 76000)
    port.onMessage.addListener(resolve)
    port.onDisconnect.addListener(() => {
      void api.runtime.lastError
      resolve(false)
    })
    port.postMessage(query)
  }).finally(() => {
    clearTimeout(timer)
    port.disconnect()
  })
}

// Both clocks matter: monotonic elapsed bounds scheduling delays while wall
// time also catches suspend and forward jumps on platforms where it does not.
// An observed rollback of either clock retires this one approval.
function clockNow() {
  const elapsed = performance.now()
  return {wall:Date.now(),elapsed,origin:performance.timeOrigin}
}
function validClock(value) {
  return Number.isFinite(value?.wall) && value.wall >= 0 &&
    Number.isFinite(value.elapsed) && value.elapsed >= 0 &&
    Number.isFinite(value.origin) && value.origin >= 0 &&
    Number.isFinite(value.origin+value.elapsed)
}
function remainingSince(start, now, limit) {
  if (!validClock(start) || !validClock(now) || now.wall < start.wall || now.elapsed < start.elapsed) return 0
  return Math.max(0,limit-Math.max(now.wall-start.wall,now.elapsed-start.elapsed))
}

export async function fill(api, target, readClock = clockNow) {
  const {tabId,windowId,origin,documentId,documentUrl} = target
  if (typeof documentId !== 'string' || !documentId || typeof documentUrl !== 'string') return false
  // Bound the action from worker entry, before any asynchronous tab or
  // document eligibility probe can be delayed behind unrelated work.
  const start = readClock()
  if (!validClock(start)) return false
  let previous = start
  function sampleClock() {
    const now = readClock()
    if (!validClock(now) || now.origin !== start.origin ||
        now.wall < previous.wall || now.elapsed < previous.elapsed) return null
    previous = now
    return now
  }
  async function current() {
    const tab = await api.tabs.get(tabId)
    if (!tab.active || tab.incognito || tab.discarded || tab.status !== 'complete' || tab.pendingUrl ||
        tab.windowId !== windowId || !origin || site(tab.url) !== origin) throw Error()
    const win = await api.windows.get(windowId)
    if (win.type !== 'normal' || win.incognito) throw Error()
    return {url:tab.url, focused:win.focused}
  }
  const initial = await current()
  if (initial.url !== documentUrl || !initial.focused || !remainingSince(start,sampleClock(),75000)) return false
  const [probe] = await api.scripting.executeScript({
    target:{tabId,frameIds:[0]}, world:'ISOLATED', func:login, args:[initial.url,null]
  })
  if (probe?.result !== true || probe.frameId !== 0 || probe.documentId !== documentId ||
      !remainingSince(start,sampleClock(),75000)) return false
  const query = {v:3,origin,documentUrl:initial.url,request:crypto.randomUUID()}
  const result = await approve(api,query)
  const receipt = sampleClock()
  if (!remainingSince(start,receipt,75000) || !result || Object.keys(result).length !== 5 ||
      result.v !== 3 || result.origin !== origin || result.request !== query.request ||
      typeof result.username !== 'string' || !result.username ||
      typeof result.password !== 'string' || !result.password) return false
  // Desktop approval can temporarily take focus away from the browser.
  // Bound both the original approval and the exact successful receipt.
  function remaining() {
    const now = sampleClock()
    return Math.min(remainingSince(start,now,75000),remainingSince(receipt,now,10000))
  }
  while (remaining() > 0) {
    const active = await current()
    const left = remaining()
    if (active.url !== initial.url || left <= 0) return false
    if (active.focused) {
      const bounds = {
        wallFloor:previous.wall,
        wallDeadline:Math.min(start.wall+75000,receipt.wall+10000),
        monoFloor:previous.origin+previous.elapsed,
        monoDeadline:Math.min(start.origin+start.elapsed+75000,receipt.origin+receipt.elapsed+10000)
      }
      const [done] = await api.scripting.executeScript({
        target:{tabId,documentIds:[probe.documentId]}, world:'ISOLATED', func:login,
        args:[initial.url,{origin,username:result.username,password:result.password},bounds]
      })
      return done?.frameId === 0 && done.documentId === probe.documentId && done.result === true
    }
    await new Promise(resolve => setTimeout(resolve,Math.min(200,left)))
  }
  return false
}
