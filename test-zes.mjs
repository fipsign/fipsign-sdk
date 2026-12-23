#!/usr/bin/env node
/**
 * zes.sign() / zes.verify() - what gets hashed, the salt, and tokens signed before the salt existed.
 *
 * Offline: no API key, no network, no tokens. A stub FIPSign on localhost signs nothing: it puts the claims
 * it receives in a token and gives them back on /verify.
 *
 * Usage:  npm run build && node test-zes.mjs
 * (it imports 'fipsign-sdk', which inside this repo is the build in dist/)
 *
 * test-zes-fixtures.json holds expected values computed independently of the SDK; the Python SDK checks the same ones.
 */
import { createServer } from 'node:http'
import { readFileSync } from 'node:fs'
import { runInNewContext } from 'node:vm'
import assert from 'node:assert/strict'
import { PQAuth, PQAuthError } from 'fipsign-sdk'

const GREEN = '\x1b[32m', RED = '\x1b[31m', BOLD = '\x1b[1m', RESET = '\x1b[0m'
let passed = 0, failed = 0
async function test(name, run) {
  try { await run(); passed++; console.log(GREEN + 'PASS' + RESET + '  ' + name) }
  catch (err) { failed++; console.log(RED + 'FAIL' + RESET + '  ' + name + '\n        ' + (err.stack ?? err)) }
}

// ─── The stub FIPSign ────────────────────────────────────────────────────────

// The claims of either form of token: the object of sign() or a JWT.
const claimsOf = t => JSON.parse(typeof t === 'string'
  ? Buffer.from(t.split('.')[1], 'base64url').toString('utf8')
  : Buffer.from(t.payload, 'base64').toString('utf8'))

let requests = []
const stub = createServer((req, res) => {
  const chunks = []
  req.on('data', c => chunks.push(c))
  req.on('end', () => {
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8'))
    requests.push({ path: req.url, raw: JSON.stringify(body) })
    const reply = req.url === '/sign'
      ? {
          success: true,
          token: { payload: Buffer.from(JSON.stringify(body)).toString('base64'), signature: 'AAAA', algorithm: 'ML-DSA-65', issuedAt: 1 },
          meta: {}, usage: {},
        }
      : { success: true, valid: true, payload: claimsOf(body.token) }
    res.writeHead(200, { 'Content-Type': 'application/json' })
    res.end(JSON.stringify(reply))
  })
})
await new Promise(resolve => stub.listen(0, resolve))
const pq = new PQAuth({ apiKey: 'pqa_' + 'a'.repeat(64), baseUrl: 'http://localhost:' + stub.address().port })

const claims = token => JSON.parse(Buffer.from(token.payload, 'base64').toString('utf8'))
const token  = payload => ({ payload: Buffer.from(JSON.stringify(payload)).toString('base64'), signature: 'AAAA', algorithm: 'ML-DSA-65', issuedAt: 1 })
const matches = async (t, data, salt) => (await pq.zes.verify(t, data, salt)).dataMatches
const record = { patient: 'Jane Doe', diagnosis: 'confidential' }
const { cases } = JSON.parse(readFileSync(new URL('./test-zes-fixtures.json', import.meta.url), 'utf8'))

console.log(BOLD + '\nzes' + RESET)

await test('signs a salted hash, and the salt stays with the caller', async () => {
  requests = []
  const r = await pq.zes.sign(record, { expiresInSeconds: 120 })
  assert.match(r.salt, /^[0-9a-f]{64}$/)
  assert.match(r.hash, /^[0-9a-f]{64}$/)
  assert.deepEqual(claims(r.token), { sub: 'zes:' + r.hash, zes: true, zesAlg: 'HMAC-SHA256', expiresInSeconds: 120 })
  assert.equal(await matches(r.token, record, r.salt), true)
  assert.equal(await matches(r.token, { diagnosis: 'confidential', patient: 'Jane Doe' }, r.salt), true, 'key order')
  assert.equal(await matches(r.token, { ...record, diagnosis: 'other' }, r.salt), false)
  for (const sent of requests) assert.ok(!sent.raw.includes(r.salt), 'the salt was sent to ' + sent.path)
})

await test('the same data never gets the same hash twice', async () => {
  const [a, b] = [await pq.zes.sign(record), await pq.zes.sign(record)]
  assert.notEqual(a.salt, b.salt)
  assert.notEqual(a.hash, b.hash)
})

await test('a salted token without its salt says so; a wrong salt is a mismatch', async () => {
  const r = await pq.zes.sign(record)
  for (const salt of [undefined, null, '']) {
    await assert.rejects(pq.zes.verify(r.token, record, salt), e => e instanceof PQAuthError && e.code === 'MISSING_SALT')
  }
  for (const salt of ['0'.repeat(64), 'zz', r.salt.toUpperCase(), r.salt + '00', 42]) {
    const v = await pq.zes.verify(r.token, record, salt)
    assert.deepEqual([v.valid, v.dataMatches], [true, false], String(salt))
  }
})

await test('a refused token needs no salt and matches nothing', async () => {
  const refused = new PQAuth({ apiKey: 'pqa_' + 'a'.repeat(64), baseUrl: 'http://localhost:1' })
  const v = await refused.zes.verify(token({ sub: 'zes:' + '0'.repeat(64), zesAlg: 'HMAC-SHA256' }), record)
  assert.deepEqual([v.valid, v.dataMatches, v.failure], [false, false, 'unavailable'])
})

await test('an unsalted token (salted: false, or 0.21.0 and older) verifies without a salt', async () => {
  const r = await pq.zes.sign(record, { salted: false })
  assert.equal('salt' in r, false)
  assert.equal('zesAlg' in claims(r.token), false)
  assert.equal(await matches(r.token, record), true)
  assert.equal(await matches(r.token, record, '0'.repeat(64)), true, 'a stored salt that does not apply is ignored')
})

await test('gives the values of test-zes-fixtures.json', async () => {
  for (const c of cases) {
    const data = JSON.parse(c.json)
    assert.equal((await pq.zes.sign(data, { salted: false })).hash, c.sha256, c.name)
    assert.equal(await matches(token({ sub: 'zes:' + c.sha256, zes: true }), data), true, c.name + ' (unsalted)')
    const salted = token({ sub: 'zes:' + c.hmacSha256, zes: true, zesAlg: 'HMAC-SHA256' })
    assert.equal(await matches(salted, data, c.salt), true, c.name + ' (salted)')
  }
})

await test('an unknown algorithm matches nothing and says why', async () => {
  const v = await pq.zes.verify(token({ sub: 'zes:' + '0'.repeat(64), zesAlg: 'SHA-999' }), record)
  assert.deepEqual([v.valid, v.dataMatches], [true, false])
  assert.match(v.error, /SHA-999/)
})

await test('refuses data JSON cannot carry, before spending a call', async () => {
  class Hidden { #secret; constructor(v) { this.#secret = v } }
  const bytes = new TextEncoder().encode('pay 10')
  const values = {
    ArrayBuffer: bytes.buffer, DataView: new DataView(bytes.buffer), Blob: new Blob(['pay 10']),
    Map: new Map([['a', 1]]), Set: new Set([1]), 'a private-field object': new Hidden(1),
    Promise: Promise.resolve(1), 'a Blob inside a record': { doc: new Blob(['x']) }, 'a Set inside a list': [new Set([1])],
    undefined: undefined, 'a function': () => 1,
  }
  requests = []
  for (const [name, value] of Object.entries(values)) {
    const unhashable = e => e instanceof PQAuthError && e.code === 'UNHASHABLE_DATA'
    await assert.rejects(pq.zes.sign(value), unhashable, 'sign ' + name)
    await assert.rejects(pq.zes.verify(token({ sub: 'zes:x' }), value), unhashable, 'verify ' + name)
  }
  assert.equal(requests.length, 0)
})

await test('tells apart records that differ only in a Date or in file bytes', async () => {
  const hash = async data => (await pq.zes.sign(data, { salted: false })).hash
  assert.notEqual(await hash({ due: new Date('2026-01-01') }), await hash({ due: new Date('2030-01-01') }))
  assert.equal(await hash({ due: new Date('2026-01-01') }), await hash({ due: '2026-01-01T00:00:00.000Z' }))
  assert.notEqual(await hash(new TextEncoder().encode('pay 10')), await hash(new TextEncoder().encode('pay 99')))
})

await test('byte arrays hash as they did in 0.21.0, and plain objects of another context are accepted', async () => {
  const hash = async data => (await pq.zes.sign(data, { salted: false })).hash
  const indexed = await hash({ 0: 1, 1: 2, 2: 3 })
  assert.equal(await hash(new Uint8Array([1, 2, 3])), indexed)
  assert.equal(await hash(Buffer.from([1, 2, 3])), indexed)
  assert.equal(await hash(new Uint8Array(0)), await hash({}))
  assert.equal(await hash(runInNewContext('({})')), await hash({}))
  assert.equal(await hash(Object.create(null)), await hash({}))
})

// ─── middleware() ────────────────────────────────────────────────────────────

const bearer = t => typeof t === 'string' ? t : Buffer.from(JSON.stringify(t)).toString('base64')
const jwt    = payload => 'eyJhbGciOiJNTC1EU0EtNjUifQ.' + Buffer.from(JSON.stringify(payload)).toString('base64url') + '.AAAA'

// What middleware() does with a Bearer token: the status and body it answers, or the user it lets in.
async function logIn(t) {
  const req = { headers: { authorization: 'Bearer ' + bearer(t) } }
  const out = { status: 200, body: undefined, user: undefined }
  const res = { status: code => (out.status = code, res), json: body => { out.body = body; return res }, setHeader() {} }
  await pq.middleware()(req, res, () => { out.user = req.user })
  return out
}

await test('middleware() does not take a zes token as a login', async () => {
  const tokens = {
    'from zes.sign()':                (await pq.zes.sign(record)).token,
    'unsalted':                       (await pq.zes.sign(record, { salted: false })).token,
    'signed by hand, without zes':    token({ sub: 'zes:abc' }),
    'with zes: true and another sub': token({ sub: 'user_123', zes: true }),
    'as a JWT':                       jwt({ sub: 'zes:abc', zes: true }),
  }
  for (const [name, t] of Object.entries(tokens)) {
    const r = await logIn(t)
    const error = 'This is a zes token, not a login token. Check it with zes.verify()'
    assert.deepEqual([r.status, r.user, r.body], [401, undefined, { error }], name)
  }
})

await test('middleware() still lets login tokens in', async () => {
  for (const payload of [{ sub: 'user_123' }, { sub: 'amazes:7' }, { sub: 'user_123', zes: false }, { role: 'admin' }]) {
    for (const t of [token(payload), jwt(payload)]) {
      const r = await logIn(t)
      assert.deepEqual([r.status, r.user], [200, payload])
    }
  }
})

stub.close()
console.log(`\n${passed} passed, ${failed} failed`)
process.exit(failed ? 1 : 0)
