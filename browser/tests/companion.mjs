import {test} from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {createHash} from 'node:crypto'
import {groups,generate} from '../companion/generate.mjs'

test('generator enforces every selected class and the exact alphabet', () => {
  for (let mask=1; mask<16; mask++) for (const simple of [false,true]) {
    const enabled = groups.map((_,i) => Boolean(mask & 1<<i))
    for (const length of [12,24,64]) {
      const value = generate(length, enabled, simple)
      assert.equal(value.length, length)
      groups.forEach((set,i) => assert.equal([...value].some(c => set.includes(c)),enabled[i]))
      if (simple) assert.doesNotMatch(value,/[01IlO]/)
    }
  }
  for (const length of [11,65,24.5,NaN]) assert.throws(()=>generate(length,[true]),RangeError)
  assert.throws(()=>generate(24,[]),RangeError)
})

test('only native messaging and one allowed development ID', () => {
  const manifest = JSON.parse(readFileSync('companion/manifest.json'))
  const host = JSON.parse(readFileSync('native/dev.itsmesamey.mypass.json'))
  const id = createHash('sha256').update(Buffer.from(manifest.key,'base64')).digest('hex')
    .slice(0,32).replace(/./g,c=>String.fromCharCode(97+parseInt(c,16)))
  assert.deepEqual(manifest.permissions,['nativeMessaging'])
  for(const prop of ['host_permissions','content_scripts','optional_permissions','externally_connectable'])
    assert.equal(manifest[prop],undefined)
  assert.deepEqual(host.allowed_origins,['chrome-extension://'+id+'/'])
  assert.equal(host.path,'/usr/lib/mypass/open-desktop')
})
