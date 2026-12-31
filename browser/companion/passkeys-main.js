// Explicitly enabled extension ceremony shim. Unsupported or unavailable
// requests use the original browser API. Never attach a global proxy or
// intercept conditional mediation, unsupported extensions or cross-frames.
(()=>{
  if(window!==top||location.protocol!=='https:'||!navigator.credentials?.get||
     !window.PublicKeyCredential||!window.AuthenticatorAssertionResponse)return
  const container=navigator.credentials
  const nativeGet=container.get.bind(container)
  const nativeCreate=window.AuthenticatorAttestationResponse&&typeof container.create==='function'?
    container.create.bind(container):null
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
  function optionsFor(options,create){
    const p=options?.publicKey
    if(!p||options.mediation==='conditional'||options.mediation==='silent'||options.mediation==='required'&&options.password||
       options.password||options.federated||options.identity||document.prerendering||
       document.visibilityState!=='visible'||!navigator.userActivation.hasBeenActive)return null
    const ext=p.extensions
    if(ext!=null&&(typeof ext!=='object'||Array.isArray(ext)||
       Object.keys(ext).some(k=>!create||k!=='credProps'||typeof ext.credProps!=='boolean')))return null
    const challenge=bytes(p.challenge,16,1024),rpId=(create?p.rp?.id:p.rpId)??location.hostname
    if(!challenge||typeof rpId!=='string'||!(rpId===location.hostname||location.hostname.endsWith('.'+rpId)))return null
    const selection=create?(p.authenticatorSelection??{}):p
    if(selection.userVerification!==undefined&&!['required','preferred','discouraged'].includes(selection.userVerification))return null
    const list=(create?p.excludeCredentials:p.allowCredentials)??[]
    if(!Array.isArray(list)||list.length>128)return null
    const seen=new Set(),ids=[]
    for(const entry of list){
      const id=bytes(entry?.id,1,1023)
      if(!id||entry.type!=='public-key')return null
      const value=encode(id);if(seen.has(value))return null;seen.add(value);ids.push(value)
    }
    const timeout=p.timeout==null?65000:Math.floor(p.timeout)
    if(!Number.isFinite(timeout)||timeout<1000)return null
    const common={request:crypto.randomUUID(),rpId,challenge:encode(challenge),timeout:Math.min(timeout,65000)}
    if(!create)return {...common,allowCredentialIds:ids}
    const user=bytes(p.user?.id,1,64),username=p.user?.name
    if(!user||typeof username!=='string'||!username.trim()||username.length>1024||
       /[\p{Cc}\p{Cs}]/u.test(username)||new TextEncoder().encode(username).length>1024||
       typeof p.user.displayName!=='string'||typeof p.rp?.name!=='string'||
       !Array.isArray(p.pubKeyCredParams)||!p.pubKeyCredParams.some(q=>q?.type==='public-key'&&q.alg===-7)||
       (p.attestation??'none')!=='none'||p.attestationFormats?.length||
       (selection.authenticatorAttachment??'platform')!=='platform'||
       selection.residentKey!==undefined&&!['preferred','required','discouraged'].includes(selection.residentKey)||
       p.hints?.length&&!p.hints.includes('client-device'))return null
    return {...common,excludeCredentialIds:ids,userHandle:encode(user),username,credProps:ext?.credProps===true}
  }
  function credential(a,request,create,credProps){
    const rawId=create?decode(a.credentialId,32,32):decode(a.credentialId,1,1023)
    const clientDataJSON=decode(a.clientDataJSON,1,4096)
    const client=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(clientDataJSON))
    if(client.origin!==location.origin||client.type!==(create?'webauthn.create':'webauthn.get')||
       client.challenge!==request.challenge||client.crossOrigin!==false)throw Error()
    const response=Object.create(create?AuthenticatorAttestationResponse.prototype:AuthenticatorAssertionResponse.prototype)
    function field(name,value){Object.defineProperty(response,name,{value,enumerable:true})}
    field('clientDataJSON',clientDataJSON)
    if(create){
      if(request.excludeCredentialIds.includes(a.credentialId))throw Error()
      const auth=decode(a.authenticatorData,164,164),key=decode(a.publicKey,91,91)
      field('attestationObject',decode(a.attestationObject,1,512))
      field('getAuthenticatorData',()=>auth.slice(0))
      field('getPublicKey',()=>key.slice(0))
      field('getPublicKeyAlgorithm',()=>-7)
      field('getTransports',()=>['internal'])
      field('toJSON',()=>({clientDataJSON:a.clientDataJSON,authenticatorData:a.authenticatorData,
        attestationObject:a.attestationObject,transports:['internal'],publicKey:a.publicKey,publicKeyAlgorithm:-7}))
    }else{
      if(request.allowCredentialIds.length&&!request.allowCredentialIds.includes(a.credentialId))throw Error()
      field('authenticatorData',decode(a.authenticatorData,37,37))
      field('signature',decode(a.signature,1,80))
      field('userHandle',a.userHandle===null&&request.allowCredentialIds.includes(a.credentialId)?null:decode(a.userHandle,1,64))
      field('toJSON',()=>({clientDataJSON:a.clientDataJSON,authenticatorData:a.authenticatorData,
        signature:a.signature,userHandle:a.userHandle}))
    }
    const result=Object.create(PublicKeyCredential.prototype)
    for(const [name,value] of Object.entries({id:a.credentialId,rawId,type:'public-key',authenticatorAttachment:'platform',response}))
      Object.defineProperty(result,name,{value,enumerable:true})
    // The vault always registers a discoverable credential. This client-only
    // extension is requested by many RPs and adds nothing to the signed data.
    const extensions=()=>credProps?{credProps:{rk:true}}:{}
    Object.defineProperty(result,'getClientExtensionResults',{value:extensions})
    Object.defineProperty(result,'toJSON',{value:()=>({id:a.credentialId,rawId:a.credentialId,type:'public-key',
      authenticatorAttachment:'platform',response:response.toJSON(),clientExtensionResults:extensions()})})
    return result
  }
  const fallback=Symbol('native')
  async function ceremony(options,create){
    const original=create?nativeCreate:nativeGet
    let parsed
    try{parsed=optionsFor(options,create)}catch{return original(options)}
    if(!parsed)return original(options)
    const {credProps,...request}=parsed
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
          else if(result?.status==='ok')finish(create?result.registration:result.assertion)
          else finish(null,new DOMException('Passkey request canceled','NotAllowedError'))
        }
        const handshake=setTimeout(()=>{if(!accepted){sendCancel();finish(fallback)}},500)
        const timeout=setTimeout(()=>{sendCancel();finish(null,new DOMException('Passkey request timed out','NotAllowedError'))},request.timeout)
        window.addEventListener('message',message);options.signal?.addEventListener('abort',abort,{once:true})
        window.postMessage({channel,action:'request',...request},location.origin)
      })
      return answer===fallback?original(options):credential(answer,request,create,credProps)
    }finally{active=false}
  }
  try{
    Object.defineProperty(container,'get',{value:options=>ceremony(options,false),writable:true,configurable:true})
    if(nativeCreate)Object.defineProperty(container,'create',{value:options=>ceremony(options,true),writable:true,configurable:true})
  }catch{}
})()
