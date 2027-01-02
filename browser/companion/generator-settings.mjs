import {nativeError} from './vault-list.mjs'
export function validSettings(v){
  return !!v&&Object.keys(v).sort().join(',')==='avoid,classes,length'&&
    Number.isInteger(v.length)&&v.length>=12&&v.length<=64&&Number.isInteger(v.classes)&&v.classes>=1&&v.classes<=15&&typeof v.avoid==='boolean'
}
export function settingsRequest(message){
  const keys=Object.keys(message??{}).sort().join(',')
  if(message?.action!=='generator-settings')return null
  if(keys==='action')return {v:4,action:message.action}
  if(keys!=='action,field,value')return null
  const {field,value}=message
  if(field==='length'?(!Number.isInteger(value)||value<12||value>64):
    !(['avoid','class0','class1','class2','class3'].includes(field)&&typeof value==='boolean'))return null
  return {v:4,action:message.action,field,value}
}
export function generatorController(api){
  let tail=Promise.resolve()
  return message=>{
    const request=settingsRequest(message)
    if(!request)return Promise.resolve(null)
    const work=tail.then(async()=>{
      try{const result=await api.runtime.sendNativeMessage('dev.itsmesamey.mypass',request);return validSettings(result)?result:result?.error==='settings-unavailable'?{error:'settings-unavailable'}:{error:'host-denied'}}catch(error){return {error:nativeError(error)}}
    })
    tail=work.catch(()=>{});return work
  }
}
