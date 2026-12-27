#!/usr/bin/env node
/**
 * Document seals - what the SDK sends, what it makes of each answer, and checking a seal without FIPSign.
 *
 * Offline: no API key, no network, no tokens. A stub FIPSign on localhost answers the calls and records what the SDK sent.
 * The seals in test-seal-fixtures.json were made by the FIPSign server code, one before and one after a key rotation.
 *
 * Usage:  npm run build && node test-seal.mjs
 */
import { createServer } from 'node:http'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { PQAuth, PQAuthError, verifySeal, verifySealOffline, publicKeyFingerprint } from 'fipsign-sdk'

const GREEN = '\x1b[32m', RED = '\x1b[31m', BOLD = '\x1b[1m', RESET = '\x1b[0m'
let passed = 0, failed = 0
const check = (name, cond, why = '') => {
  if (cond) { passed++; console.log(GREEN + 'PASS' + RESET + '  ' + name) }
  else { failed++; console.log(RED + 'FAIL' + RESET + '  ' + name + '\n        ' + String(why).slice(0, 700)) }
}
const section = title => console.log('\n' + BOLD + title + RESET)
const thrown = async fn => { try { await fn(); return null } catch (err) { return err } }

const FX     = JSON.parse(readFileSync(new URL('./test-seal-fixtures.json', import.meta.url), 'utf8'))
const docA   = Buffer.from(FX.documentA, 'base64'), docB = Buffer.from(FX.documentB, 'base64')
const sha512 = bytes => createHash('sha512').update(bytes).digest('hex')
const pinA   = await publicKeyFingerprint(FX.sealA.publicKey)
const pinB   = await publicKeyFingerprint(FX.sealB.publicKey)

// ── A stub FIPSign ───────────────────────────────────────────────────────────
let seen = [], answer = { status: 200, body: {} }
const server = createServer((req, res) => {
  let raw = ''
  req.on('data', c => { raw += c })
  req.on('end', () => {
    seen.push({ method: req.method, url: req.url, key: req.headers['x-api-key'], body: raw ? JSON.parse(raw) : undefined })
    res.writeHead(answer.status, { 'Content-Type': 'application/json', ...(answer.headers ?? {}) })
    res.end(typeof answer.body === 'string' ? answer.body : JSON.stringify(answer.body))
  })
})
await new Promise(r => server.listen(0, '127.0.0.1', r))
const baseUrl = `http://127.0.0.1:${server.address().port}`
const apiKey  = 'pqa_' + 'a'.repeat(64)
const pq      = new PQAuth({ apiKey, baseUrl })
const reply   = (body, status = 200, headers) => { seen = []; answer = { status, body, headers } }

// ── What is sent ─────────────────────────────────────────────────────────────
section('seal.create')
reply({ success: true, seal: FX.sealA, sealId: 'seal_1' }, 201)
await pq.seal.create(docA, { reference: 'r' })
check('sends the SHA-512 of the bytes and the reference, nothing else',
  seen[0].method === 'POST' && seen[0].url === '/seal' && JSON.stringify(seen[0].body) === JSON.stringify({ hash: sha512(docA), reference: 'r' }),
  JSON.stringify(seen[0]))
reply({ success: true, seal: FX.sealA, sealId: 'seal_1' }, 201)
await pq.seal.create(new Uint8Array(docA).buffer)
check('takes an ArrayBuffer', seen[0].body.hash === sha512(docA) && !('reference' in seen[0].body), JSON.stringify(seen[0]))
reply({ success: true, seal: FX.sealA, sealId: 'seal_1' }, 201)
await pq.seal.create({ sha512: sha512(docA).toUpperCase() })
check('takes a SHA-512 the caller computed', seen[0].body.hash === sha512(docA), JSON.stringify(seen[0]))
for (const [what, document] of [['a text (a file path)', 'contract.pdf'], ['nothing', undefined], ['a short hash', { sha512: 'abcd' }], ['an object', { a: 1 }]]) {
  reply({ success: true })
  const err = await thrown(() => pq.seal.create(document))
  check(`refuses ${what}, without calling`, err instanceof PQAuthError && err.code === 'INVALID_DOCUMENT' && seen.length === 0, err)
}
reply({ success: true })
let err = await thrown(() => pq.seal.create(docA))
check('a success without the seal is an error', err instanceof PQAuthError && err.code === 'API_ERROR', err)
reply({ success: false, error: 'Token limit reached', code: 'token_quota_exhausted' }, 429)
err = await thrown(() => pq.seal.create(docA))
check('no tokens left: the error says so', err?.serverCode === 'token_quota_exhausted' && err.status === 429, err)

section('seal.list, get, annul')
reply({ success: true, seals: [], nextCursor: null })
await pq.seal.list()
await pq.seal.list({ document: docA, limit: 5, cursor: '1.seal_x' })
check('list: no parameters unless asked', seen[0].url === '/seal', seen[0].url)
check('list: by document, page size and cursor', seen[1].url === `/seal?hash=${sha512(docA)}&limit=5&cursor=1.seal_x`, seen[1].url)
reply({ success: true, sealId: 'seal_a/b', annulledAt: 7 })
await pq.seal.get('seal_a/b')
await pq.seal.annul('seal_a/b')
check('get and annul escape the id', seen[0].url === '/seal/seal_a%2Fb' && seen[1].url === '/seal/seal_a%2Fb/annul' && seen[1].method === 'POST',
  JSON.stringify(seen.map(s => s.url)))

// ── Asking FIPSign ───────────────────────────────────────────────────────────
section('verifySeal')
reply({ success: true, valid: true, sealId: 'seal_1', projectId: 'proj_1', sealedAt: 5, keyFingerprint: pinA, reference: null })
let result = await verifySeal(FX.sealA, docA, { baseUrl })
check('sends the seal and the hash, without any API key',
  seen[0].url === '/seal/verify' && seen[0].key === undefined && seen[0].body.hash === sha512(docA) && seen[0].body.seal.signature === FX.sealA.signature,
  JSON.stringify(seen[0].url))
check('a good seal', result.valid === true && result.sealedAt === 5 && !('failure' in result) && !('success' in result), JSON.stringify(result))
reply({ success: true, valid: true, sealId: 'seal_1' })
result = await pq.seal.verify(FX.sealA, docA)
check('the client asks its own server', result.valid && seen.length === 1, JSON.stringify(result))
for (const reason of ['document_changed', 'annulled', 'not_on_record', 'bad_signature']) {
  reply({ success: true, valid: false, reason })
  result = await verifySeal(FX.sealA, docA, { baseUrl })
  check(`not good: ${reason}`, !result.valid && result.reason === reason && result.failure === 'rejected', JSON.stringify(result))
}
reply({ success: false, error: 'slow down', code: 'rate_limited' }, 429, { 'Retry-After': '12' })
result = await verifySeal(FX.sealA, docA, { baseUrl })
check('rate limited is not a bad seal', !result.valid && result.failure === 'rate_limited' && result.retryAfter === 12 && !result.reason, JSON.stringify(result))
for (const [what, body, status] of [['a server error', { success: false, error: 'x' }, 503], ['not JSON', '<html>', 200], ['a success without an answer', { success: true }, 200]]) {
  reply(body, status)
  result = await verifySeal(FX.sealA, docA, { baseUrl })
  check(`${what}: could not be checked`, !result.valid && result.failure === 'unavailable' && !result.reason, JSON.stringify(result))
}
result = await verifySeal(FX.sealA, docA, { baseUrl: 'http://127.0.0.1:1' })
check('no connection: could not be checked', !result.valid && result.failure === 'unavailable', JSON.stringify(result))
reply({ success: true, valid: true })
result = await verifySeal({ hello: 1 }, docA, { baseUrl })
check('what is not a seal is not sent', !result.valid && result.reason === 'not_a_seal' && seen.length === 0, JSON.stringify(result))

// ── Without FIPSign ──────────────────────────────────────────────────────────
section('verifySealOffline')
const offline = (seal, document, pinFingerprint) => verifySealOffline(seal, document, { pinFingerprint })
result = await offline(FX.sealA, docA, pinA)
const statement = JSON.parse(FX.sealA.signed)
check('a real seal', result.valid && result.sealId === statement.sealId && result.projectId === statement.projectId && result.sealedAt === statement.at, JSON.stringify(result))
check('its reference, with accents and an emoji', result.reference === statement.reference && result.reference.length > 0, result.reference)
check('several pins: seals from before and after a rotation',
  pinA !== pinB && (await offline(FX.sealA, docA, [pinA, pinB])).valid && (await offline(FX.sealB, docB, [pinA, pinB])).valid)
result = await offline(FX.sealA, docB, pinA)
check('another document', !result.valid && result.reason === 'document_changed', JSON.stringify(result))
result = await offline(FX.sealB, docB, pinA)
check('a key that is not pinned', !result.valid && result.reason === 'untrusted_key', JSON.stringify(result))
result = await offline({ ...FX.sealA, publicKey: FX.sealB.publicKey }, docA, [pinA, pinB])
check('a public key that is not the one that signed', !result.valid && result.reason === 'untrusted_key', JSON.stringify(result))
for (const [what, seal, reason] of [
  ['a changed statement', { ...FX.sealA, signed: FX.sealA.signed.replace(/"at":\d+/, '"at":1') }, 'bad_signature'],
  ['a changed signature', { ...FX.sealA, signature: (FX.sealA.signature[0] === 'A' ? 'B' : 'A') + FX.sealA.signature.slice(1) }, 'bad_signature'],
  ['a signature that is not base64', { ...FX.sealA, signature: '!!' }, 'bad_signature'],
  ['an unknown algorithm', { ...FX.sealA, algorithm: 'none' }, 'bad_signature'],
  ['a statement that is not JSON', { ...FX.sealA, signed: 'x' }, 'not_a_seal'],
  ['a token passed off as a seal', { ...FX.sealA, signed: '{"sub":"a"}' }, 'not_a_seal'],
  ['not a seal', {}, 'not_a_seal'],
]) {
  result = await offline(seal, docA, pinA)
  check(what, !result.valid && result.reason === reason, JSON.stringify(result))
}
for (const [what, pin] of [['no pin', undefined], ['an empty list', []], ['a pin that is not a fingerprint', 'abc']]) {
  err = await thrown(() => verifySealOffline(FX.sealA, docA, { pinFingerprint: pin }))
  check(`refuses ${what}`, err instanceof PQAuthError && err.code === 'INVALID_OPTIONS', err)
}

server.close()
console.log(`\n${passed} passed, ${failed} failed`)
process.exit(failed ? 1 : 0)
