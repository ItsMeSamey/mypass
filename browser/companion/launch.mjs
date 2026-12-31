// Never display native errors verbatim. A slow reply can still open the app.
export async function launchDesktop(runtime) {
  let timer
  try {
    const reply = await Promise.race([
      runtime.sendNativeMessage('dev.itsmesamey.mypass', 'open-desktop'),
      new Promise(resolve => { timer = setTimeout(() => resolve(timeout), 4000) })
    ])
    if (reply === true) return ''
    if (reply === timeout) return 'MyPass is slow to respond. Check the desktop before retrying.'
    return 'Launch failed. Open MyPass from the desktop.'
  } catch (error) {
    if (error?.message === 'Specified native messaging host not found.')
      return 'Connector missing. Install the MyPass desktop package for this browser.'
    return 'Could not reach the connector. Open MyPass from the desktop.'
  } finally {
    clearTimeout(timer)
  }
}
const timeout = Symbol()
