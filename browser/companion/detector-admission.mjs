import {site} from './fill.mjs'
import {detectorIds,detectorScripts,exactScripts,grantedDetectionMatches,readPolicy} from './feature-owner.mjs'

// No caller-selected tab, URL, frame, or native request. The browser supplies
// all original content authority. Badge status is advisory only; explicit Fill
// performs the independent current-document credential delivery checks.
export async function currentDetectorOwner(api,sender,message){
  try{
    const keys=Object.keys(message??{}).sort().join(',')
    if(sender?.id!==api.runtime.id||sender.frameId!==0||sender.documentLifecycle!=='active'||
      typeof sender.documentId!=='string'||!sender.documentId||typeof sender.url!=='string'||
      !Number.isInteger(sender.tab?.id)||sender.tab.id<0||typeof message?.revision!=='string'||
      !(message.action==='detector-ready'&&keys==='action,revision'||
        message.action==='detector-state'&&keys==='action,eligible,revision'&&typeof message.eligible==='boolean'))return null
    const origin=site(sender.url)
    if(!origin||sender.origin!==origin||sender.tab.incognito)return null
    const before=await readPolicy(api)
    if(!before.detect||before.detectRevision!==message.revision)return null
    const grant={origins:[origin+'/*']}
    if(await api.permissions.contains(grant)!==true)return null
    const matches=await grantedDetectionMatches(api)
    if(!matches.length||!exactScripts(await api.scripting.getRegisteredContentScripts(detectorIds),detectorScripts(matches)))return null
    const tab=await api.tabs.get(sender.tab.id)
    if(tab?.id!==sender.tab.id||tab.incognito||tab.discarded||tab.pendingUrl||!['loading','complete'].includes(tab.status)||tab.url!==sender.url)return null
    if(await api.permissions.contains(grant)!==true)return null
    const after=await readPolicy(api)
    if(!after.detect||after.detectRevision!==before.detectRevision)return null
    // The worker also synchronously fences permission, tab navigation, and
    // registry-generation events immediately before using this return value.
    return {tabId:sender.tab.id,documentId:sender.documentId,revision:before.detectRevision}
  }catch{return null}
}
