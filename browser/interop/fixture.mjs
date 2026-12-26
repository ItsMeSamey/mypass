// Synthetic only. Independent Node verifier (SSH) and ES256 assertion source.
import {createHash, generateKeyPairSync, verify, sign} from 'node:crypto'
import {createInterface} from 'node:readline'
import assert from 'node:assert/strict'
const input = createInterface({input:process.stdin})
if (process.argv[2] === 'ssh') {
  for await (const line of input) {
    const [key, data, reply] = JSON.parse(line).map(hex=>Buffer.from(hex,'hex'))
    const prefix = '000000580e000000530000000b7373682d6564323535313900000040'
    assert.equal(reply.length,92)
    assert.equal(reply.subarray(0,28).toString('hex'),prefix)
    const pub = {format:'jwk',key:{kty:'OKP',crv:'Ed25519',x:key.toString('base64url')}}
    assert.ok(verify(null,data,pub,reply.subarray(28)))
    assert.ok(!verify(null,Buffer.concat([data,Buffer.of(0)]),pub,reply.subarray(28)))
  }
} else {
  const {privateKey,publicKey} = generateKeyPairSync('ec',{namedCurve:'prime256v1'})
  const hash = b=>createHash('sha256').update(b).digest()
  console.log(publicKey.export({format:'der',type:'spki'}).toString('hex'))
  for await (const line of input) {
    const {rp, origin, challenge, uv, change} = JSON.parse(line)
    assert.equal(uv,'required')
    const client = Buffer.from(JSON.stringify({type:'webauthn.get',
      challenge:change==='challenge'?'YWJj':challenge,
      origin:change==='origin'?'https://other.invalid':origin,
      crossOrigin:change==='cross'}))
    const flags = change==='noUV'?1:change==='noUP'?4:5
    const auth = Buffer.concat([hash(change==='rp'?'other.invalid':rp),Buffer.of(flags,0,0,0,0)])
    const sig = sign('sha256',Buffer.concat([auth,hash(client)]),privateKey)
    if(change==='signature') sig[0]^=1
    console.log(JSON.stringify([client,auth,sig].map(x=>x.toString('hex'))))
  }
}
