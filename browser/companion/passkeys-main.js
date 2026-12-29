// Explicitly enabled extension ceremony shim. Unsupported or unavailable
// requests use the original browser API. Never attach a global proxy or
// intercept registration, conditional mediation, extensions or cross-frames.
(()=>{
  if(window!==top||location.protocol!=='https:'||!navigator.credentials?.get||
     !window.PublicKeyCredential||!window.AuthenticatorAssertionResponse)return
  const container=navigator.credentials
  const nativeGet=container.get.bind(container)
  const channel='mypass-browser-passkey-v2'
  let active=false
  const encode=bytes=>btoa(String.fromCharCode(...bytes)).replaceAll('+','-').replaceAll('/','_').replaceAll('=','')
  function bytes(value,low,high){
    try{
      const data=value instanceof ArrayBuffer?new Uint8Array(value):
        ArrayBuffer.isView(value)?new Uint8Array(value.buffer,value.byteOffset,value.byteLength):null
      return data&&data.length>=low&&data.length<=high?new Uint8Array(data):null
    }catch{return null}
  }
  function decode(value,low,high){
    if(typeof value!=='string'||value.length>high*2||!/^[A-Za-z0-9_-]+$/.test(value))throw Error()
    const result=Uint8Array.from(atob(value.replaceAll('-','+').replaceAll('_','/')),c=>c.charCodeAt(0))
    if(result.length<low||result.length>high||encode(result)!==value)throw Error()
    return result.buffer
  }
  function optionsFor(options){
    const p=options?.publicKey
    if(!p||options.mediation==='conditional'||options.mediation==='silent'||options.mediation==='required'&&options.password||
       options.password||options.federated||options.identity||document.prerendering||
       document.visibilityState!=='visible'||!navigator.userActivation.hasBeenActive||p.extensions&&Object.keys(p.extensions).length)return null
    const challenge=bytes(p.challenge,16,1024),rpId=p.rpId??location.hostname
    if(!challenge||typeof rpId!=='string'||!(rpId===location.hostname||location.hostname.endsWith('.'+rpId)))return null
    if(p.userVerification&&!['required','preferred','discouraged'].includes(p.userVerification))return null
    const allow=p.allowCredentials??[]
    if(!Array.isArray(allow)||allow.length>128)return null
    const seen=new Set(),ids=[]
    for(const entry of allow){
      const id=bytes(entry?.id,1,1023)
      if(!id||entry.type!=='public-key')return null
      const value=encode(id);if(seen.has(value))return null;seen.add(value);ids.push(value)
    }
    const timeout=p.timeout==null?65000:Math.floor(p.timeout)
    if(!Number.isFinite(timeout)||timeout<1000)return null
    return {request:crypto.randomUUID(),rpId,challenge:encode(challenge),allowCredentialIds:ids,timeout:Math.min(timeout,65000)}
  }
  function credential(a,request){
    const rawId=decode(a.credentialId,1,1023),
      response=Object.create(AuthenticatorAssertionResponse.prototype)
    const clientDataJSON=decode(a.clientDataJSON,1,4096)
    const client=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(clientDataJSON))
    if(client.origin!==location.origin||client.type!=='webauthn.get'||client.challenge!==request.challenge||
       client.crossOrigin!==false||(request.allowCredentialIds.length&&!request.allowCredentialIds.includes(a.credentialId)))throw Error()
    const fields={clientDataJSON,authenticatorData:decode(a.authenticatorData,37,37),
      signature:decode(a.signature,1,80),userHandle:decode(a.userHandle,1,64)}
    for(const [name,value] of Object.entries(fields))Object.defineProperty(response,name,{value,enumerable:true})
    Object.defineProperty(response,'toJSON',{value:()=>({clientDataJSON:a.clientDataJSON,authenticatorData:a.authenticatorData,
      signature:a.signature,userHandle:a.userHandle})})
    const result=Object.create(PublicKeyCredential.prototype)
    for(const [name,value] of Object.entries({id:a.credentialId,rawId,type:'public-key',authenticatorAttachment:'platform',response}))
      Object.defineProperty(result,name,{value,enumerable:true})
    Object.defineProperty(result,'getClientExtensionResults',{value:()=>({})})
    Object.defineProperty(result,'toJSON',{value:()=>({id:a.credentialId,rawId:a.credentialId,type:'public-key',
      authenticatorAttachment:'platform',response:response.toJSON(),clientExtensionResults:{}})})
    return result
  }
  const fallback=Symbol('native')
  async function get(options){
    let request
    try{request=optionsFor(options)}catch{return nativeGet(options)}
    if(!request)return nativeGet(options)
    if(active)throw new DOMException('Another passkey request is pending','NotAllowedError')
    if(options.signal?.aborted)throw new DOMException('Aborted','AbortError')
    active=true
    try{
      const answer=await new Promise((resolve,reject)=>{
        let done=false,accepted=false
        const sendCancel=()=>window.postMessage({channel,action:'cancel',request:request.request},location.origin)
        function finish(value,error){
          if(done)return;done=true
          clearTimeout(handshake);clearTimeout(timeout)
          window.removeEventListener('message',message);options.signal?.removeEventListener('abort',abort)
          if(error)reject(error);else resolve(value)
        }
        function abort(){sendCancel();finish(null,new DOMException('Aborted','AbortError'))}
        function message(event){
          if(event.source!==window||event.origin!==location.origin||event.data?.channel!==channel||
             event.data?.request!==request.request)return
          if(event.data.action==='accepted'){accepted=true;clearTimeout(handshake);return}
          if(event.data.action!=='result')return
          const result=event.data.result
          if(result?.status==='unavailable')finish(fallback)
          else if(result?.status==='ok')finish(result.assertion)
          else finish(null,new DOMException('Passkey request canceled','NotAllowedError'))
        }
        const handshake=setTimeout(()=>{if(!accepted){sendCancel();finish(fallback)}},500)
        const timeout=setTimeout(()=>{sendCancel();finish(null,new DOMException('Passkey request timed out','NotAllowedError'))},request.timeout)
        window.addEventListener('message',message);options.signal?.addEventListener('abort',abort,{once:true})
        window.postMessage({channel,action:'request',...request},location.origin)
      })
      return answer===fallback?nativeGet(options):credential(answer,request)
    }finally{active=false}
  }
  try{Object.defineProperty(container,'get',{value:get,writable:true,configurable:true})}catch{}
})()
