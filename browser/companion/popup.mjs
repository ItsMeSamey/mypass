import {launchDesktop} from './launch.mjs'
import {generate} from './generate.mjs'
import {site} from './fill.mjs'

const el = id => document.getElementById(id)
const notice = document.querySelector('footer')
const types = [...document.querySelectorAll('fieldset input')]
const password = el('password')
const size = el('size')
const local = notice.textContent

function reveal(on) {
  password.type = on ? 'text' : 'password'
  el('show').ariaLabel = el('show').title = on ? 'Hide password' : 'Show password'
}
const feedback = new WeakMap()
function clearFeedback(button) {
  clearTimeout(feedback.get(button))
  feedback.delete(button)
  button.classList.remove('done')
  button.removeAttribute('aria-label')
}
function confirmAction(button, label) {
  clearFeedback(button)
  button.classList.add('done')
  button.ariaLabel = label
  feedback.set(button, setTimeout(() => clearFeedback(button), 1500))
}
function reset() {
  clearFeedback(el('copy'))
  reveal(false)
  el('count').value = size.value
  password.value = generate(size.valueAsNumber, types.map(input => input.checked), el('simple').checked)
  notice.textContent = local
}
document.querySelector('main').oninput = event => {
  if (!types.some(input => input.checked)) {
    event.target.checked = true
    notice.textContent = 'Keep at least one character type.'
    return
  }
  reset()
}
el('show').onclick = () => reveal(password.type === 'password')
el('again').onclick = reset
el('copy').onclick = async event => {
  if (!event.isTrusted || !password.value) return
  clearFeedback(el('copy'))
  const value = password.value
  try {
    await navigator.clipboard.writeText(value)
    if (value === password.value) confirmAction(el('copy'), 'Copied')
  } catch {
    notice.textContent = 'Copy blocked. Select the password and press Ctrl+C.'
  }
}
el('open').onclick = async event => {
  if (!event.isTrusted || !document.hasFocus() || !navigator.userActivation.isActive ||
      !chrome.extension?.getViews({type:'popup'}).includes(window)) return
  clearFeedback(el('open'))
  el('open').disabled = true
  notice.textContent = local
  el('open').ariaBusy = 'true'
  try {
    const issue = await launchDesktop(chrome.runtime)
    if (issue) notice.textContent = issue
    else confirmAction(el('open'), 'Launch requested')
  } finally {
    el('open').ariaBusy = 'false'
    el('open').disabled = false
  }
}
window.addEventListener('blur', () => reveal(false))
window.addEventListener('pagehide', () => { password.value = '' })
reset()


async function prepareFill() {
  const [tab] = await chrome.tabs.query({currentWindow:true,active:true})
  const origin = site(tab?.url)
  if (!origin || tab.incognito || tab.status !== 'complete') return
  const button = el('fill')
  el('site').textContent = origin.slice(8)
  button.hidden = false
  button.onclick = async event => {
    if (!event.isTrusted || !document.hasFocus() || !navigator.userActivation.isActive ||
        !chrome.extension.getViews({type:'popup'}).includes(window)) return
    button.disabled = true
    button.ariaBusy = 'true'
    notice.textContent = 'Confirm the site and login in MyPass.'
    try {
      const ok = await chrome.runtime.sendMessage({action:'fill',origin,tabId:tab.id,windowId:tab.windowId})
      notice.textContent = ok === true ? 'Login filled.' : 'No fill. Check the sign-in form and desktop approval.'
    } catch {
      notice.textContent = 'Could not reach MyPass.'
    } finally {
      button.ariaBusy = 'false'
      button.disabled = false
    }
  }
}
prepareFill().catch(() => {})

const passkeyButton=el('passkeys')
const passkeyScripts=[
  {id:'mypass-passkey-isolated',js:['passkeys-isolated.js'],matches:['https://*/*'],runAt:'document_start',allFrames:false,world:'ISOLATED',persistAcrossSessions:true},
  {id:'mypass-passkey-main',js:['passkeys-main.js'],matches:['https://*/*'],runAt:'document_start',allFrames:false,world:'MAIN',persistAcrossSessions:true}
]
async function passkeyEnabled(){
  const granted=await chrome.permissions.contains({origins:['https://*/*']})
  const scripts=await chrome.scripting.getRegisteredContentScripts({ids:passkeyScripts.map(s=>s.id)})
  return granted&&scripts.length===2
}
async function refreshPasskeys(){
  const enabled=await passkeyEnabled()
  passkeyButton.setAttribute('aria-pressed',String(enabled))
  el('passkeyState').textContent=enabled?'On':'Off'
}
passkeyButton.onclick=async event=>{
  if(!event.isTrusted||!navigator.userActivation.isActive)return
  try{
    if(passkeyButton.getAttribute('aria-pressed')==='true'){
      await chrome.scripting.unregisterContentScripts({ids:passkeyScripts.map(s=>s.id)})
      await chrome.permissions.remove({origins:['https://*/*']})
    }else{
      if(!await chrome.permissions.request({origins:['https://*/*']}))return
      const existing=await chrome.scripting.getRegisteredContentScripts({ids:passkeyScripts.map(s=>s.id)})
      if(existing.length)await chrome.scripting.unregisterContentScripts({ids:existing.map(s=>s.id)})
      await chrome.scripting.registerContentScripts(passkeyScripts)
    }
    await refreshPasskeys()
    notice.textContent='Reload open sites to apply the change.'
  }catch{notice.textContent='Could not change passkey access.'}
}
refreshPasskeys().catch(()=>{})
