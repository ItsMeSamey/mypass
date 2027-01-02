import {site} from './fill.mjs'
import {hostAccess,passkeyIds,passkeyScripts,detectorIds,detectorScripts,exactScripts,grantedDetectionMatches,initializePolicy,readPolicy,changePolicy,currentPasskeyOwner} from './feature-owner.mjs'
const broad='https://*/*'
async function registered(api,ids){
  const scripts=await api.scripting.getRegisteredContentScripts(ids)
  if(!Array.isArray(scripts)||scripts.some(s=>!ids.ids.includes(s?.id))||
    new Set(scripts.map(s=>s.id)).size!==scripts.length)throw Error('Unknown script ownership')
  return scripts
}
async function replaceScripts(api,ids,expected){
  const existing=await registered(api,ids)
  if(exactScripts(existing,expected))return
  if(existing.length)await api.scripting.unregisterContentScripts({ids:existing.map(s=>s.id)})
  if(expected.length)await api.scripting.registerContentScripts(expected)
  if(!exactScripts(await registered(api,ids),expected))throw Error('Script registration changed')
}
export function createFeatureController(api,{retireNative,invalidateDetectors,tabGeneration}){
  let tail=Promise.resolve(),permissionEpoch=0
  const serial=job=>{const work=tail.then(job);tail=work.catch(()=>{});return work}
  async function reconcile(){
    let state=await initializePolicy(api)
    const hasBroad=await api.permissions.contains(hostAccess)
    if(typeof hasBroad!=='boolean')throw Error('Unknown host access')
    if(hasBroad){
      if(!exactScripts(await registered(api,passkeyIds),passkeyScripts())){retireNative();await replaceScripts(api,passkeyIds,passkeyScripts())}
      if(await api.permissions.contains(hostAccess)!==true)throw Error('Passkey host permission changed')
      if(!state.passkeys)state=await changePolicy(api,state,'passkeys',true)
    }else if(state.passkeys){retireNative();state=await changePolicy(api,state,'passkeys',false)}
    // Browser permission events do not prove who initiated a grant.
    // Disable retires feature scripts and native owners, never site access.
    if(!hasBroad)await replaceScripts(api,passkeyIds,[])
    const matches=state.detect?await grantedDetectionMatches(api):[]
    await replaceScripts(api,detectorIds,detectorScripts(matches))
    return state
  }
  async function statusInner(){
    const state=await reconcile(),hasBroad=await api.permissions.contains(hostAccess)
    if(typeof hasBroad!=='boolean')throw Error('Unknown host access')
    return {revision:state.revision,detect:state.detect,passkeys:state.passkeys,broad:hasBroad,
      matches:(await grantedDetectionMatches(api)).length}
  }
  function status(){return serial(statusInner)}
  function set(feature,enabled,revision){
    // The message listener already authenticated the explicit popup sender.
    if(feature!=='detect')return Promise.reject(Error('Passkeys follow browser site access'))
    if(feature==='detect'&&!enabled)invalidateDetectors()
    return serial(async()=>{
      let state=await initializePolicy(api)
      if(state.revision!==revision)throw Error('Feature ownership changed')
      state=await changePolicy(api,state,feature,enabled)
      return statusInner()
    })
  }
  function permissionsChanged(added,event){
    ++permissionEpoch
    if(!added&&event?.origins?.includes(broad))retireNative()
    invalidateDetectors()
    return serial(reconcile)
  }
  async function passkeyOwner(){
    await tail.catch(()=>{})
    // Unrelated permission events may invalidate an in-flight lookup. Retry
    // once against the current owner; never use a stale permission result.
    for(let i=0;i<2;++i){
      const epoch=permissionEpoch,revision=await currentPasskeyOwner(api)
      if(epoch===permissionEpoch)return revision?{revision,epoch}:null
    }
    return null
  }
  async function wake(tabId){
    if(!Number.isInteger(tabId)||tabId<0)return false
    try{
      const state=await readPolicy(api),generation=tabGeneration(tabId),epoch=permissionEpoch
      if(!state.detect)return false
      const tab=await api.tabs.get(tabId),origin=site(tab?.url)
      if(!origin||!tab.active||tab.incognito||tab.discarded||tab.pendingUrl||!['loading','complete'].includes(tab.status))return false
      const grant={origins:[origin+'/*']}
      if(await api.permissions.contains(grant)!==true)return false
      const matches=await grantedDetectionMatches(api)
      if(!exactScripts(await registered(api,detectorIds),detectorScripts(matches)))return false
      const result=await api.scripting.executeScript({target:{tabId,frameIds:[0]},world:'ISOLATED',func:()=>location.href})
      if(!Array.isArray(result)||result.length!==1||result[0].frameId!==0||typeof result[0].documentId!=='string'||!result[0].documentId||
        result[0].result!==tab.url)return false
      const after=await api.tabs.get(tabId),owner=await readPolicy(api)
      if(after?.url!==tab.url||after.pendingUrl||after.incognito||after.discarded||!after.active||!owner.detect||
        owner.detectRevision!==state.detectRevision||await api.permissions.contains(grant)!==true||
        epoch!==permissionEpoch||generation!==tabGeneration(tabId))return false
      await api.scripting.executeScript({target:{tabId,documentIds:[result[0].documentId]},world:'ISOLATED',files:['login-fields.js','login-detector.js']})
      return true
    }catch{return false}
  }
  return {status,set,permissionsChanged,passkeyOwner,wake,epoch:()=>permissionEpoch,startup:()=>serial(reconcile)}
}
