// Fixed metadata-only request/reply. Only worker's authenticated popup
// listener invokes this transport; page/content scripts cannot enumerate.
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
const opaque=(v,n)=>typeof v==='string'&&v.length===n&&/^[0-9a-f]+$/.test(v)&&!/^[0]+$/.test(v)
export function listRequest(m){
  if(Object.keys(m??{}).sort().join(',')!=='action,offset,request,token'||m.action!=='vault-list'||
     typeof m.request!=='string'||!uuid.test(m.request)||!Number.isInteger(m.offset)||m.offset<0||m.offset>12288||
     (m.offset===0?m.token!=='':!opaque(m.token,32)))return null
  return {v:5,...m}
}
export function validTheme(v){
  return !!v&&Object.keys(v).sort().join(',')==='accent,bg,dark,field,ink,line,on,panel,secondary'&&
    typeof v.dark==='boolean'&&['accent','bg','field','ink','line','on','panel','secondary'].every(k=>typeof v[k]==='string'&&/^#[0-9a-f]{6}$/.test(v[k]))
}
const utf8=new TextEncoder()
export function validList(v,q){
  if(!v||Object.keys(v).sort().join(',')!=='next,offset,request,rows,status,theme,token,v'||v.v!==5||v.request!==q.request||
     !validTheme(v.theme)||!Array.isArray(v.rows)||v.rows.length>64)return false
  if(v.status!=='ready')return ['locked','busy','unavailable'].includes(v.status)&&v.token===''&&v.offset===0&&v.next===null&&v.rows.length===0
  if(v.offset!==q.offset||!opaque(v.token,32)||(q.token&&v.token!==q.token)||
     !(v.next===null||Number.isInteger(v.next)&&v.rows.length>0&&v.next===q.offset+v.rows.length&&v.next<=12288))return false
  const refs=new Set()
  return v.rows.every(r=>{
    if(!r||Object.keys(r).sort().join(',')!=='domain,reference,title,username'||!opaque(r.reference,64)||refs.has(r.reference)||
       !['domain','title','username'].every(k=>typeof r[k]==='string')||utf8.encode(r.domain).length>253||
       utf8.encode(r.title).length>512||utf8.encode(r.username).length>1024||/[\/\?#@\0]/.test(r.domain))return false
    refs.add(r.reference);return true
  })
}
export function nativeError(error){
  // Chrome's known native transport failure class only. Never display or
  // forward raw browser/host messages containing paths or profile details.
  const msg=error?.message
  if(msg==='Specified native messaging host not found.')return 'host-missing'
  if(msg==='Access to the specified native messaging host is forbidden.')return 'host-denied'
  if(msg==='Native host has exited.'||msg==='Error when communicating with the native messaging host.')return 'host-exited'
  return 'connector-unavailable'
}
export const errorText=code=>({
  'host-missing':'MyPass connector missing.',
  'host-denied':'Browser blocked MyPass.',
  'host-exited':'MyPass connector stopped.',
  'settings-unavailable':'Could not save generator settings.',
  'connector-start-failed':'Could not start MyPass.',
  'connector-timeout':'MyPass took too long to start.',
  'connector-unavailable':'MyPass connector unavailable.'
})[code]??'MyPass connector unavailable.'
export async function requestList(api,message){
  const q=listRequest(message);if(!q)return null
  try{
    const v=await api.runtime.sendNativeMessage('dev.itsmesamey.mypass',q)
    if(v&&Object.keys(v).join(',')==='error'&&['connector-start-failed','connector-timeout'].includes(v.error))return {error:v.error}
    return validList(v,q)?v:{error:'connector-unavailable'}
  }catch(e){return {error:nativeError(e)}}
}
