// Automatic feature ownership under the actual browser-granted HTTPS scope.
// Only the extension worker initializes/writes this one durable setting.
export const policyKey='mypass.features.v1'
export const hostAccess=Object.freeze({origins:Object.freeze(['https://*/*'])})
export const passkeyIds=Object.freeze({ids:Object.freeze(['mypass-passkey-isolated','mypass-passkey-main'])})
export const detectorIds=Object.freeze({ids:Object.freeze(['mypass-login-detector'])})
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
export function passkeyScripts(matches=hostAccess.origins){
  return [
    {id:passkeyIds.ids[0],js:['passkeys-isolated.js'],matches:[...matches],runAt:'document_start',allFrames:false,world:'ISOLATED',persistAcrossSessions:true},
    {id:passkeyIds.ids[1],js:['passkeys-main.js'],matches:[...matches],runAt:'document_start',allFrames:false,world:'MAIN',persistAcrossSessions:true}
  ]
}
export function detectorScripts(matches){
  return matches.length?[{id:detectorIds.ids[0],js:['login-fields.js','login-detector.js'],matches:[...matches],runAt:'document_idle',allFrames:false,world:'ISOLATED',persistAcrossSessions:true}]:[]
}
const exactArray=(a,b)=>Array.isArray(a)&&a.length===b.length&&a.every((v,i)=>v===b[i])
const noArray=v=>v===undefined||(Array.isArray(v)&&v.length===0)
function exactScript(actual,expected){
  return !!actual&&actual.id===expected.id&&actual.world===expected.world&&actual.runAt===expected.runAt&&
    exactArray(actual.js,expected.js)&&exactArray(actual.matches,expected.matches)&&
    !actual.allFrames&&actual.persistAcrossSessions!==false&&!actual.matchOriginAsFallback&&
    noArray(actual.excludeMatches)&&noArray(actual.css)&&noArray(actual.includeGlobs)&&noArray(actual.excludeGlobs)
}
export function exactScripts(actual,expected){
  return Array.isArray(actual)&&actual.length===expected.length&&expected.every(e=>actual.some(a=>exactScript(a,e)))
}
function validPolicy(v){
  return !!v&&Object.keys(v).sort().join(',')==='detect,detectRevision,passkeyRevision,passkeys,revision'&&
    typeof v.detect==='boolean'&&typeof v.passkeys==='boolean'&&
    [v.revision,v.detectRevision,v.passkeyRevision].every(id=>typeof id==='string'&&uuid.test(id))
}
const samePolicy=(a,b)=>validPolicy(a)&&validPolicy(b)&&a.revision===b.revision&&a.detect===b.detect&&a.passkeys===b.passkeys&&
  a.detectRevision===b.detectRevision&&a.passkeyRevision===b.passkeyRevision
export async function readPolicy(api){
  const raw=(await api.storage.local.get(policyKey))[policyKey]
  if(!validPolicy(raw))throw Error('Unknown feature ownership')
  return raw
}
async function persist(api,value){
  await api.storage.local.set({[policyKey]:value})
  if(!samePolicy(await readPolicy(api),value))throw Error('Feature ownership changed')
  return value
}
// Single worker queue only. Preserve an existing explicit passkey grant only
// if the currently registered exact script pair AND current host grant agree.
// Detection defaults on for already-granted sites, not new host permissions.
export async function initializePolicy(api){
  const raw=(await api.storage.local.get(policyKey))[policyKey]
  if(raw!==undefined){
    if(!validPolicy(raw))throw Error('Unknown feature ownership')
    return raw
  }
  const granted=await api.permissions.contains(hostAccess)
  if(typeof granted!=='boolean')throw Error('Unknown host access')
  const scripts=await api.scripting.getRegisteredContentScripts(passkeyIds)
  if(!Array.isArray(scripts))throw Error('Unknown script registry')
  let present=false
  if(granted&&exactScripts(scripts,passkeyScripts())){
    const confirmed=await api.permissions.contains(hostAccess)
    if(typeof confirmed!=='boolean')throw Error('Unknown host access')
    present=confirmed
  }
  return persist(api,{detect:true,passkeys:present,revision:crypto.randomUUID(),
    detectRevision:crypto.randomUUID(),passkeyRevision:crypto.randomUUID()})
}
export async function changePolicy(api,before,feature,enabled){
  if(!samePolicy(await readPolicy(api),before)||!['detect','passkeys'].includes(feature)||
    typeof enabled!=='boolean')throw Error('Feature ownership changed')
  const next={...before}
  if(before[feature]!==enabled){next[feature]=enabled;next[feature==='detect'?'detectRevision':'passkeyRevision']=crypto.randomUUID()}
  if(next.detect===before.detect&&next.passkeys===before.passkeys)return before
  next.revision=crypto.randomUUID();return persist(api,next)
}
// No permission request or script mutation is hidden here. The worker must
// synchronously fence the returned revision against removal events and
// document retirement immediately before connecting/publishing.
export async function currentPasskeyOwner(api,origin){
  try{
    const before=await readPolicy(api),matches=await grantedDetectionMatches(api)
    if(!before.passkeys||!matches.length||typeof origin!=='string'||!origin.startsWith('https://'))return null
    const grant={origins:[origin+'/*']}
    if(await api.permissions.contains(grant)!==true)return null
    if(!exactScripts(await api.scripting.getRegisteredContentScripts(passkeyIds),passkeyScripts(matches)))return null
    if(await api.permissions.contains(grant)!==true)return null
    const after=await readPolicy(api)
    if(!after.passkeys||after.passkeyRevision!==before.passkeyRevision)return null
    return before.passkeyRevision
  }catch{return null}
}
// These patterns are granted by the actual browser, never a page or a guess.
// Reuse exact HTTPS patterns without widening them to all sites.
export async function grantedDetectionMatches(api){
  const broad=await api.permissions.contains(hostAccess)
  if(typeof broad!=='boolean')throw Error('Unknown host access')
  if(broad)return [...hostAccess.origins]
  const grants=await api.permissions.getAll()
  if(!Array.isArray(grants?.origins))throw Error('Unknown host access')
  const matches=new Set()
  for(const pattern of grants.origins){
    if(typeof pattern!=='string')continue
    const match=pattern.match(/^(?:https|\*):\/\/([^\s\/?#]+)\/\*$/)
    if(!match||match[1]==='*')continue
    const projected='https://'+match[1]+'/*'
    if(await api.permissions.contains({origins:[projected]})===true)matches.add(projected)
  }
  return [...matches].sort()
}
