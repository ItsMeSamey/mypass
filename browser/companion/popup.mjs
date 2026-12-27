import {generate} from './generate.mjs'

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
function confirmAction(button, label) {
  button.classList.add('done')
  button.ariaLabel = label
  setTimeout(() => {
    button.classList.remove('done')
    button.removeAttribute('aria-label')
  }, 1500)
}
function reset() {
  el('copy').classList.remove('done')
  el('copy').removeAttribute('aria-label')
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
  el('open').disabled = true
  notice.textContent = local
  el('open').ariaBusy = 'true'
  try {
    const ok = await Promise.race([
      chrome.runtime.sendNativeMessage('dev.itsmesamey.mypass', 'open-desktop'),
      new Promise(resolve => setTimeout(() => resolve(false), 4000))
    ])
    if (ok !== true) throw Error()
    confirmAction(el('open'), 'Launch requested')
  } catch {
    notice.textContent = 'Check the MyPass desktop app and browser connector.'
  } finally {
    el('open').ariaBusy = 'false'
    el('open').disabled = false
  }
}
window.addEventListener('blur', () => reveal(false))
window.addEventListener('pagehide', () => { password.value = '' })
reset()
