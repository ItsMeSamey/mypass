import {once, target, site} from './boundary.mjs'
const notice = document.querySelector('#notice')
const buttons = document.querySelectorAll('button')
const active = () => document.visibilityState === 'visible' && document.hasFocus() &&
  navigator.userActivation.isActive && window === top &&
  chrome.extension.getViews({type:'popup'}).includes(window)

try {
  const initial = await target(chrome)
  const request = once(chrome, initial, active)
  notice.textContent = site
  for (const button of buttons) {
    button.disabled = false
    button.onclick = async event => {
      for (const b of buttons) b.disabled = true
      notice.textContent = 'Contacting MyPass…'
      try {
        const state = await Promise.race([request(event, button.id),
          new Promise((_, reject) => setTimeout(reject, 5000))])
        notice.textContent = 'Desktop request status — ' + state
      } catch {
        notice.textContent = 'Request unavailable. Reopen MyPass to retry.'
      }
    }
  }
} catch {
  notice.textContent = 'Preview restricted to ' + site
}
