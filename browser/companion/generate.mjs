export const groups = ['abcdefghijklmnopqrstuvwxyz', 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', '0123456789', '!@#$%^&*()-_=+?']

export function generate(length, selection, simple) {
  if (!Number.isInteger(length) || length < 12 || length > 64) throw RangeError('Length')
  const sets = groups.filter((_, i) => selection[i]).map(s => simple ? s.replace(/[01IlO]/g, '') : s)
  if (!sets.length) throw RangeError('Choose a character type')
  const alphabet = sets.join('')
  // Sample whole strings, retrying when an enabled class is missing.
  const limit = 256 - 256 % alphabet.length
  const random = new Uint8Array(128)
  for (;;) {
    crypto.getRandomValues(random)
    let result = ''
    for (const n of random) {
      if (n < limit) result += alphabet[n % alphabet.length]
      if (result.length === length) break
    }
    if (result.length === length && sets.every(set => [...result].some(c => set.includes(c)))) return result
  }
}
