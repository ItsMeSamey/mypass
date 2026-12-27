import {fill} from './fill.mjs'

// Browser popups close when desktop MyPass takes focus. Keep one request in memory.
let busy = false
chrome.runtime.onMessage.addListener((message,sender,reply) => {
  if (busy || sender.id !== chrome.runtime.id || sender.tab ||
      sender.url !== chrome.runtime.getURL('popup.html') || message?.action !== 'fill') return false
  busy = true
  fill(chrome,message).then(reply, () => reply(false)).finally(() => { busy = false })
  return true
})
