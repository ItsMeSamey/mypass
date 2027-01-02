import {launchDesktop} from './launch.mjs'
import {generate} from './generate.mjs'
import {site,login} from './fill.mjs'

const el = id => document.getElementById(id)
const notice = document.querySelector('footer')
const types = [...document.querySelectorAll('fieldset input')]
const password = el('password')
const size = el('size')
const local = notice.textContent

// Buttons finish independently, but only the latest action owns the footer.
let noticeRevision = 0
let copyRevision = 0
function beginNotice(message = local) {
  const revision = ++noticeRevision
  notice.textContent = message
  return result => {
    if (revision === noticeRevision) notice.textContent = result
  }
}

function reveal(on) {
  password.type = on ? 'text' : 'password'
  el('show').ariaLabel = el('show').title = on ? 'Hide password' : 'Show password'
}
const feedback = new WeakMap()
const feedbackLabels = new Map([[el('open'), 'Open vault'], [el('copy'), 'Copy password']])
function clearFeedback(button) {
  clearTimeout(feedback.get(button))
  feedback.delete(button)
  button.classList.remove('done')
  button.ariaLabel = feedbackLabels.get(button)
}
function confirmAction(button, label) {
  clearFeedback(button)
  button.classList.add('done')
  button.ariaLabel = label
  feedback.set(button, setTimeout(() => clearFeedback(button), 1500))
}
function reset() {
  ++copyRevision
  clearFeedback(el('copy'))
  reveal(false)
  el('count').value = size.value
  el('lengthLabel').textContent = size.value + ' characters'
  password.value = generate(size.valueAsNumber, types.map(input => input.checked), el('simple').checked)
  beginNotice()
}
document.querySelector('main').oninput = event => {
  if (!types.some(input => input.checked)) {
    event.target.checked = true
    beginNotice('Keep at least one character type.')
    return
  }
  reset()
}
el('show').onclick = () => reveal(password.type === 'password')
el('again').onclick = reset
el('generatorToggle').onclick = () => {
  const panel = el('generatorPanel')
  panel.hidden = !panel.hidden
  panel.inert = panel.hidden
  el('generatorToggle').setAttribute('aria-expanded', String(!panel.hidden))
  if (panel.hidden) reveal(false)
}
el('options').onclick = () => {
  const panel = el('preferences')
  panel.hidden = !panel.hidden
  panel.inert = panel.hidden
  el('options').setAttribute('aria-expanded', String(!panel.hidden))
}
el('copy').onclick = async event => {
  if (!event.isTrusted || !password.value) return
  clearFeedback(el('copy'))
  const revision = ++copyRevision
  const report = beginNotice()
  try {
    await navigator.clipboard.writeText(password.value)
    if (revision === copyRevision) confirmAction(el('copy'), 'Copied')
  } catch {
    report('Copy blocked. Select the password and press Ctrl+C.')
  }
}
el('open').onclick = async event => {
  if (!event.isTrusted || !document.hasFocus() || !navigator.userActivation.isActive ||
      !chrome.extension?.getViews({type:'popup'}).includes(window)) return
  clearFeedback(el('open'))
  el('open').disabled = true
  const report = beginNotice()
  el('open').ariaBusy = 'true'
  try {
    const issue = await launchDesktop(chrome.runtime)
    if (issue) report(issue)
    else confirmAction(el('open'), 'Launch requested')
  } finally {
    el('open').ariaBusy = 'false'
    el('open').disabled = false
  }
}
window.addEventListener('blur', () => reveal(false))
let popupAlive = true
window.addEventListener('pagehide', () => { popupAlive = false; ++fillRevision; ++copyRevision; ++noticeRevision; password.value = '' })
reset()


let fillRevision = 0
let fillNotice = -1
let originalTab
let updatedDuringOpen = false
// Use only Chromium's local icon cache. Never fetch tab.favIconUrl or
// provide a login path, credentials or query to the favicon endpoint.
let iconRevision = 0
function showSiteIcon(origin, icon) {
  const mark = el('siteIcon')
  const stamp = ++iconRevision
  mark.textContent = origin.slice(8).replace(/^www\./,'')[0].toUpperCase()
  if (site(icon) !== origin || !chrome.runtime.getURL) return
  const url = new URL(chrome.runtime.getURL('/_favicon/'))
  url.searchParams.set('pageUrl', origin + '/')
  url.searchParams.set('size','32')
  url.searchParams.set('fallbackToHost','true')
  const image = new Image()
  image.alt = ''
  image.onload = () => {
    if (stamp === iconRevision && image.naturalWidth > 0) mark.replaceChildren(image)
  }
  image.src = url.href
}
function hideFill() {
  el('fill').hidden = true
  el('fill').onclick = null
  el('siteStatus').hidden = true
}
async function prepareFill() {
  ++iconRevision
  const revision = ++fillRevision
  if (fillNotice === noticeRevision) beginNotice()
  const button = el('fill')
  hideFill()
  const current = () => popupAlive && revision === fillRevision
  const [tab] = await chrome.tabs.query({currentWindow:true,active:true})
  if (!current() || !Number.isInteger(tab?.id) || tab.id < 0) return
  if (originalTab === undefined) {
    originalTab = tab.id
    if (updatedDuringOpen) return prepareFill()
  }
  const origin = site(tab.url)
  if (tab.id !== originalTab || !origin || tab.incognito || tab.discarded ||
      tab.pendingUrl || tab.status !== 'complete') return
  let eligible = null, documentId
  try {
    const [probe] = await chrome.scripting.executeScript({target:{tabId:tab.id,frameIds:[0]},
      world:'ISOLATED',func:login,args:[tab.url,null]})
    if (!current() || probe?.frameId !== 0 || typeof probe.documentId !== 'string' || !probe.documentId ||
        typeof probe.result !== 'boolean') return
    documentId = probe.documentId
    const render = value => {
      if (!current() || eligible === value) return
      eligible = value
      if (!value) {
        ++iconRevision
        button.hidden = true
        button.onclick = null
        el('siteStatus').textContent = 'No sign-in fields detected'
        el('siteStatus').hidden = false
        return
      }
      el('siteStatus').hidden = true
      el('site').textContent = origin.slice(8)
      showSiteIcon(origin,tab.favIconUrl)
      button.hidden = false
      button.onclick = async event => {
        if (!current() || !eligible || button.disabled || !event.isTrusted || !document.hasFocus() || !navigator.userActivation.isActive ||
            !chrome.extension.getViews({type:'popup'}).includes(window)) return
        button.disabled = true
        button.ariaBusy = 'true'
        const report = beginNotice('Confirm in MyPass.')
        fillNotice = noticeRevision
        try {
          const ok = await chrome.runtime.sendMessage({action:'fill',origin,tabId:tab.id,windowId:tab.windowId,documentId,documentUrl:tab.url})
          report(ok === true ? 'Login filled.' : 'Check the login form and approve in MyPass.')
        } catch {
          report('Could not reach MyPass.')
        } finally {
          button.ariaBusy = 'false'
          button.disabled = false
        }
      }
    }
    render(probe.result)
    // Every watch is event-driven, at most 1.5 seconds and exact-document
    // scoped. Closing the popup or changing tab retires the owner; the last
    // in-page watch has its own cleanup deadline even if the popup is gone.
    while (current()) {
      const [watched] = await chrome.scripting.executeScript({target:{tabId:tab.id,documentIds:[documentId]},
        world:'ISOLATED',func:login,args:[tab.url,null,null,eligible]})
      if (!current()) return
      if (watched?.frameId !== 0 || watched.documentId !== documentId || typeof watched.result !== 'boolean') {
        ++iconRevision; hideFill(); return
      }
      render(watched.result)
    }
  } catch {
    if (current()) { ++iconRevision; hideFill() }
  }
}
// A popup opened during navigation otherwise loses Fill until it is reopened.
// Only a fresh query may enable the action. The worker checks the document again.
chrome.tabs?.onUpdated?.addListener((id, change) => {
  if (id === originalTab && 'favIconUrl' in change && !el('fill').hidden) {
    showSiteIcon('https://' + el('site').textContent,change.favIconUrl)
  }
  if (!('status' in change || 'url' in change || 'discarded' in change || 'pendingUrl' in change)) return
  if (originalTab === undefined) {
    updatedDuringOpen = true
    return
  }
  if (id === originalTab) prepareFill().catch(() => {})
})
chrome.tabs?.onActivated?.addListener(({tabId}) => {
  if (originalTab !== undefined && tabId !== originalTab) {
    ++fillRevision; ++iconRevision
    if (fillNotice === noticeRevision) beginNotice()
    hideFill()
  }
})
prepareFill().catch(() => {})

const passkeyButton=el('passkeys')
const passkeyScripts=[
  {id:'mypass-passkey-isolated',js:['passkeys-isolated.js'],matches:['https://*/*'],runAt:'document_start',allFrames:false,world:'ISOLATED',persistAcrossSessions:true},
  {id:'mypass-passkey-main',js:['passkeys-main.js'],matches:['https://*/*'],runAt:'document_start',allFrames:false,world:'MAIN',persistAcrossSessions:true}
]
const hostAccess = {origins:['https://*/*']}
const scriptIds = {ids:passkeyScripts.map(s=>s.id)}
let passkeyAccessKnown = false
function pendingAccess(pending) {
  passkeyButton.disabled = pending
  passkeyButton.ariaBusy = String(pending)
}
async function clearPasskeyScripts() {
  const existing = await chrome.scripting.getRegisteredContentScripts(scriptIds)
  if (existing.length) await chrome.scripting.unregisterContentScripts({ids:existing.map(s=>s.id)})
}
async function refreshPasskeys() {
  pendingAccess(true)
  passkeyAccessKnown = false
  try {
    const granted = await chrome.permissions.contains(hostAccess)
    if (typeof granted !== 'boolean') throw Error()
    const scripts = granted
      ? await chrome.scripting.getRegisteredContentScripts(scriptIds).catch(() => [])
      : []
    // A leftover grant still needs an off switch even if registration failed.
    passkeyButton.setAttribute('aria-pressed', String(granted))
    const ready = passkeyScripts.every(expected => scripts.some(script =>
      script.id === expected.id && script.world === expected.world &&
      script.runAt === expected.runAt && script.js?.length === 1 && script.js[0] === expected.js[0] &&
      script.matches?.length === 1 && script.matches[0] === expected.matches[0] &&
      !script.allFrames && script.persistAcrossSessions !== false))
    el('passkeyState').textContent = !granted ? 'Off' : ready ? 'On' : 'Incomplete'
    passkeyButton.title = ''
    passkeyAccessKnown = true
  } catch {
    // Unknown permission status is not an Off state. Allow a fresh probe,
    // but never grant or revoke access based on the previous or absent value.
    passkeyButton.removeAttribute('aria-pressed')
    passkeyButton.title = 'Retry passkey status'
    el('passkeyState').textContent = 'Unavailable'
  } finally {
    pendingAccess(false)
  }
}
passkeyButton.onclick = async event => {
  if (passkeyButton.disabled || !event.isTrusted || !navigator.userActivation.isActive) return
  if (!passkeyAccessKnown) {
    await refreshPasskeys()
    return
  }
  pendingAccess(true)
  const report = beginNotice()
  try {
    if (passkeyButton.getAttribute('aria-pressed') === 'true') {
      // Revoke first so a script cleanup error cannot leave host access enabled.
      const removed = await chrome.permissions.remove(hostAccess)
      await clearPasskeyScripts()
      if (!removed && await chrome.permissions.contains(hostAccess)) throw Error()
    } else {
      if (!await chrome.permissions.request(hostAccess)) return
      try {
        await clearPasskeyScripts()
        await chrome.scripting.registerContentScripts(passkeyScripts)
      } catch (error) {
        await chrome.permissions.remove(hostAccess)
        throw error
      }
    }
    report('Reload open tabs to apply.')
  } catch {
    report('Could not change passkey access.')
  } finally {
    await refreshPasskeys()
  }
}
refreshPasskeys()
