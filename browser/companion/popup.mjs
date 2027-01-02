import {launchDesktop} from './launch.mjs'
import {generate} from './generate.mjs'
import {validSettings} from './generator-settings.mjs'
import {site,login} from './fill.mjs'

const el = id => document.getElementById(id)
const notice = document.querySelector('footer')
const types = [...document.querySelectorAll('fieldset input')]
const password = el('password')
const size = el('size')
const local = notice.textContent
let generated='',shown=true,wantsVisible=true,settingsRevision=0,activeTab='vault'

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
  shown=on;password.value=on?generated:'•'.repeat(generated.length)
  el('show').setAttribute('aria-pressed',String(on))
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
  ++copyRevision;clearFeedback(el('copy'))
  el('count').value=size.value
  generated=generate(size.valueAsNumber,types.map(input=>input.checked),el('simple').checked)
  reveal(shown);beginNotice()
}
function applySettings(value){
  const unchanged=size.valueAsNumber===value.length&&types.every((input,i)=>input.checked===!!(value.classes&(1<<i)))&&el("simple").checked===value.avoid
  size.value=String(value.length);types.forEach((input,i)=>input.checked=!!(value.classes&(1<<i)))
  el("simple").checked=value.avoid;if(!unchanged||!generated)reset()
}
async function sharedSettings(change={}){
  const revision=++settingsRevision;let value=null
  // Dispatch immediately; the worker owns ordering even when the popup closes.
  try{value=await chrome.runtime.sendMessage({action:"generator-settings",...change})}catch{}
  if(revision!==settingsRevision||activeTab!=="generator")return
  if(validSettings(value))applySettings(value)
  else beginNotice("Generator settings unavailable.")
}
size.oninput=()=>{++settingsRevision;reset()}
size.onchange=()=>sharedSettings({field:'length',value:size.valueAsNumber})
for(let i=0;i<types.length;++i)types[i].onchange=()=>{
  if(!types.some(input=>input.checked)){types[i].checked=true;beginNotice('Keep at least one character type.');return}
  reset();void sharedSettings({field:'class'+i,value:types[i].checked})
}
el('simple').onchange=()=>{reset();void sharedSettings({field:'avoid',value:el('simple').checked})}
el('show').onclick=()=>{wantsVisible=!shown;reveal(wantsVisible)}
el('again').onclick=()=>{reset();void sharedSettings()}
const names=['vault','generator','settings']
function selectTab(name,focus=false){
  if(!names.includes(name))return
  if(activeTab===name){if(focus)el(name+"Tab").focus();return}
  activeTab=name
  for(const key of names){const button=el(key+'Tab'),panel=el(key+'Panel'),selected=key===name
    button.setAttribute('aria-selected',String(selected));button.tabIndex=selected?0:-1;panel.hidden=!selected;panel.inert=!selected
  }
  if(name==='generator'){reveal(wantsVisible);if(!generated)reset();void sharedSettings()}else{++settingsRevision}
  if(focus)el(name+'Tab').focus()
}
for(const name of names){const button=el(name+'Tab');button.onclick=()=>selectTab(name);button.onkeydown=event=>{
  const i=names.indexOf(name),next=event.key==='ArrowRight'?names[(i+1)%3]:event.key==='ArrowLeft'?names[(i+2)%3]:event.key==='Home'?names[0]:event.key==='End'?names[2]:null
  if(next){event.preventDefault();selectTab(next,true)}
}}
el('copy').onclick = async event => {
  if (!event.isTrusted || !generated) return
  clearFeedback(el('copy'))
  const revision = ++copyRevision
  const report = beginNotice()
  try {
    await navigator.clipboard.writeText(generated)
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
window.addEventListener("focus",()=>{if(activeTab==="generator")reveal(wantsVisible)})
let popupAlive = true
window.addEventListener('pagehide', () => { popupAlive = false; ++fillRevision; ++copyRevision; ++noticeRevision; generated=password.value=''; ++settingsRevision })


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
        el('siteStatus').hidden = true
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

const controls={detect:el('detect')}
const states={detect:el('detectState')}
const hostAccess={origins:['https://*/*']}
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
let featureState=null
function pendingFeatures(pending){
  for(const button of [...Object.values(controls),el('siteAccess')]){button.disabled=pending;button.ariaBusy=String(pending)}
}
function featureStatus(value){
  if(!value||Object.keys(value).sort().join(',')!=='broad,detect,matches,passkeys,revision'||
    !['broad','detect','passkeys'].every(key=>typeof value[key]==='boolean')||
    !Number.isInteger(value.matches)||value.matches<0||typeof value.revision!=='string'||!uuid.test(value.revision))throw Error('Unknown feature ownership')
  featureState=value
  el('siteAccess').hidden=value.broad&&value.passkeys
  el("siteAccess").title="Allow site access"
  controls.detect.setAttribute('aria-pressed',String(value.detect))
  states.detect.textContent=''
  controls.detect.title=value.detect&&value.matches>0?'Automatically detect sign-in fields on granted sites':'Allow automatic detection on sites'
}
async function refreshFeatures(){
  pendingFeatures(true);featureState=null
  try{featureStatus(await chrome.runtime.sendMessage({action:'feature-status'}))}
  catch{
    el("siteAccess").hidden=false;el("siteAccess").title="Retry site access status"
    for(const [name,button] of Object.entries(controls)){
      button.removeAttribute('aria-pressed');button.title='Retry access status';states[name].textContent='Unavailable'
    }
  }finally{pendingFeatures(false)}
}
for(const [feature,button] of Object.entries(controls))button.onclick=async event=>{
  if(button.disabled||!event.isTrusted||!navigator.userActivation.isActive)return
  if(!featureState){await refreshFeatures();return}
  const previous=featureState,enabled=button.getAttribute('aria-pressed')!=='true'
  pendingFeatures(true)
  const report=beginNotice()
  try{
    // The actual browser permission prompt is called directly from this
    // explicit trusted gesture, never from background detection.
    if(enabled&&previous.matches===0){
      const granted=await chrome.permissions.request(hostAccess)
      if(!granted)return
    }
    featureStatus(await chrome.runtime.sendMessage({action:'feature-set',feature,enabled,
      revision:previous.revision}))
  }catch{report('Could not change site access.')}
  finally{await refreshFeatures()}
}
el('siteAccess').onclick=async event=>{
  if(el('siteAccess').disabled||!event.isTrusted||!navigator.userActivation.isActive)return
  if(!featureState||featureState.broad){await refreshFeatures();return}
  pendingFeatures(true)
  try{await chrome.permissions.request(hostAccess)}catch{beginNotice('Could not allow site access.')}finally{await refreshFeatures()}
}
void refreshFeatures()
