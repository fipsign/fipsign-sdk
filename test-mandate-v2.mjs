#!/usr/bin/env node
/**
 * Mandate budgets, retries, void and revokeAll: what the SDK sends and signs, and checking a revocation offline.
 *
 * Offline: no API key, no network, no tokens. A stub FIPSign on localhost answers the calls and records what the SDK sent.
 *
 * Usage:  npm run build && node test-mandate-v2.mjs
 * (it imports 'fipsign-sdk', which inside this repo is the build in dist/)
 */
import { createServer } from 'node:http'
import { PQAuth, PQAuthError, generateAgentKeyPair, generateKeyPair, signAgentCall, verifyMandateRevocation, publicKeyFingerprint } from 'fipsign-sdk'
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js'

const GREEN = '\x1b[32m', RED = '\x1b[31m', BOLD = '\x1b[1m', RESET = '\x1b[0m'
let passed = 0, failed = 0
const check = (name, cond, why = '') => {
  if (cond) { passed++; console.log(GREEN + 'PASS' + RESET + '  ' + name) }
  else { failed++; console.log(RED + 'FAIL' + RESET + '  ' + name + '\n        ' + String(why).slice(0, 500)) }
}
const same = (name, got, expected) => check(name, JSON.stringify(got) === JSON.stringify(expected), 'got ' + JSON.stringify(got))

let sent = []
let reply = () => [200, { success: true }]
const stub = createServer((req, res) => {
  const chunks = []
  req.on('data', c => chunks.push(c))
  req.on('end', () => {
    const text = Buffer.concat(chunks).toString('utf8')
    sent.push({ method: req.method, url: req.url, body: text ? JSON.parse(text) : undefined })
    const [status, body] = reply()
    res.writeHead(status, { 'Content-Type': 'application/json' })
    res.end(JSON.stringify(body))
  })
})
await new Promise(resolve => stub.listen(0, resolve))
const pq    = new PQAuth({ apiKey: 'pqa_' + 'a'.repeat(64), baseUrl: 'http://localhost:' + stub.address().port })
const TOKEN = { payload: Buffer.from('{"sub":"mdt_1"}').toString('base64'), signature: 'AAAA', algorithm: 'ML-DSA-65', issuedAt: 1 }
const last  = () => sent[sent.length - 1]

console.log('\n' + BOLD + 'What is sent' + RESET)
reply = () => [200, { success: true, result: 'granted', replayed: true, authorizationSeq: 3, budgetRemaining: '7.5' }]
const granted = await pq.mandate.verify(TOKEN, 'pay', '12.50', { resource: 'invoice-1', idempotencyKey: 'k-1' })
same('verify sends the decimal cost, resource and idempotencyKey', last().body,
  { token: TOKEN, action: 'pay', cost: '12.50', resource: 'invoice-1', idempotencyKey: 'k-1' })
same('and gives back replayed, authorizationSeq and budgetRemaining', [granted.replayed, granted.authorizationSeq, granted.budgetRemaining], [true, 3, '7.5'])
reply = () => [403, { success: false, result: 'denied', reason: 'budget_exhausted', mandateId: 'mdt_1', agentId: 'payer', issuedBy: 'finance@acme.com' }]
const about = await pq.mandate.verify(TOKEN, 'pay', 2)
same('and which mandate, agent and issuer it was', [about.mandateId, about.agentId, about.issuedBy], ['mdt_1', 'payer', 'finance@acme.com'])
reply = () => [200, { success: true, result: 'granted' }]
await pq.mandate.verify(TOKEN, 'pay', 1)
same('a verify without them sends what it always sent', last().body, { token: TOKEN, action: 'pay', cost: 1 })

const before = sent.length
const unsendable = await pq.mandate.verify(TOKEN, 'pay', 10n)
same('a cost that cannot be sent is "rejected", not unknown, and nothing is sent', [unsendable.result, unsendable.failure, sent.length - before], ['denied', 'rejected', 0])

reply = () => [409, { success: false, error: 'used', code: 'idempotency_key_reused' }]
const reused = await pq.mandate.verify(TOKEN, 'pay', 2, { idempotencyKey: 'k-1' })
same('a reused key is "rejected", with its code', [reused.result, reused.failure, reused.code], ['denied', 'rejected', 'idempotency_key_reused'])
reply = () => [409, { success: false, error: 'wait', code: 'idempotency_in_progress' }]
const waiting = await pq.mandate.verify(TOKEN, 'pay', 2, { idempotencyKey: 'k-1' })
same('a key still in progress is "unavailable", with its code', [waiting.failure, waiting.code], ['unavailable', 'idempotency_in_progress'])

// With what the server sends back for each of these changes: the SDK refuses a success without it.
reply = () => [200, { success: true, status: 'active', authorizationSeq: 3, revokedAt: 1 }]
await pq.mandate.narrow('mdt_1', ['read'])
same('narrow with a list of actions', [last().method, last().url, last().body], ['PATCH', '/mandate/mdt_1', { action: 'narrow', scope: ['read'] }])
await pq.mandate.narrow('mdt_1', { budgetTotal: '5', limits: { pay: { maxPerCall: '1' } } }, { correlationId: 'c' })
same('narrow with budget and limits', last().body, { action: 'narrow', budgetTotal: '5', limits: { pay: { maxPerCall: '1' } }, correlationId: 'c' })

await pq.mandate.void('mdt_1', { authorizationSeq: 3 })
same('void by authorizationSeq', [last().method, last().url, last().body], ['POST', '/mandate/void', { mandateId: 'mdt_1', authorizationSeq: 3 }])
await pq.mandate.void('mdt_1', { idempotencyKey: 'k-1' }, { correlationId: 'c' })
same('void by idempotencyKey', last().body, { mandateId: 'mdt_1', idempotencyKey: 'k-1', correlationId: 'c' })

await pq.mandate.revokeAll({ agentId: 'bot' }, { reason: 'leak' })
same('revokeAll by agent', [last().method, last().url, last().body], ['POST', '/mandate/revoke-all', { agentId: 'bot', reason: 'leak' }])
await pq.mandate.revokeAll({ issuedBy: 'alice' })
same('revokeAll by issuer', last().body, { issuedBy: 'alice' })

reply = () => [404, { success: false, error: 'no such authorization', code: 'authorization_not_found' }]
const missing = await pq.mandate.void('mdt_1', { authorizationSeq: 9 }).then(() => null, e => e)
check('void throws with the server code', missing instanceof PQAuthError && missing.serverCode === 'authorization_not_found' && missing.status === 404, missing)

reply = () => [200, { success: true, mandates: [], count: 0, nextCursor: null }]
await pq.mandate.list({ agentId: 'a b', issuedBy: 'x', limit: 2 })
same('list filters', last().url, '/mandate?agentId=a+b&issuedBy=x&limit=2')
for await (const _ of pq.mandate.listAll({ agentId: 'bot' })) { /* none */ }
same('listAll filters', last().url, '/mandate?agentId=bot')
await pq.mandate.list({ status: 'suspended', agentId: 'bot' })
same('list by status', last().url, '/mandate?agentId=bot&status=suspended')
for await (const _ of pq.mandate.listAll({ status: 'active' })) { /* none */ }
same('listAll by status', last().url, '/mandate?status=active')
reply = () => [200, { success: true, events: [], count: 0, nextCursor: null }]
await pq.mandate.queryEvents({ resource: 'file 1' })
same('queryEvents by resource', last().url, '/mandate/events?resource=file+1')

console.log('\n' + BOLD + 'The agent signature' + RESET)
const agent   = await generateAgentKeyPair()
const signed  = async (extra) => JSON.parse(Buffer.from((await signAgentCall({ mandate: 'mdt_1', action: 'pay', secretKey: agent.secretKey, algorithm: agent.algorithm, ...extra })).payload, 'base64').toString())
const decimal = await signed({ cost: '12.50', resource: ' invoice-1 ' })
same('covers a decimal cost as written, and the resource', [decimal.cost, decimal.resource], ['12.50', 'invoice-1'])
const whole = await signed({ cost: 3 })
check('has no resource when the call names none', whole.cost === 3 && !('resource' in whole), JSON.stringify(whole))
for (const bad of [{ cost: -1 }, { cost: 1.5 }, { cost: '-1' }, { cost: '1e3' }, { cost: '.5' }, { cost: '05' }, { cost: 1, resource: ' ' }]) {
  const error = await signed(bad).then(() => null, e => e)
  check('refuses ' + JSON.stringify(bad), error instanceof PQAuthError && error.code === 'INVALID_ARGUMENT', error)
}

console.log('\n' + BOLD + 'The private key of an agent' + RESET)
const bytes = value => Uint8Array.from(Buffer.from(value, 'base64'))
const call  = { mandate: 'mdt_1', action: 'pay', cost: 1 }
const code  = options => signAgentCall({ ...call, ...options }).then(() => 'signed', e => e.code)
// As FIPSign checks it: the signature covers the payload text as it travels.
const holds = (dsa, signature, publicKey) => dsa.verify(bytes(signature.signature), new TextEncoder().encode(signature.payload), bytes(publicKey))
check('generateKeyPair() hands out a 32-byte seed too', bytes((await generateKeyPair()).secretKey).length === 32)
for (const [algorithm, dsa] of [['ML-DSA-44', ml_dsa44], ['ML-DSA-65', ml_dsa65], ['ML-DSA-87', ml_dsa87]]) {
  const pair  = await generateAgentKeyPair({ algorithm })
  const keys  = dsa.keygen(bytes(pair.secretKey))
  check(algorithm + ': the secretKey is the seed of the public key', bytes(pair.secretKey).length === 32 && Buffer.from(keys.publicKey).toString('base64') === pair.publicKey)
  const fromSeed = await signAgentCall({ ...call, secretKey: pair.secretKey, algorithm })
  check(algorithm + ': signs from the seed', fromSeed.algorithm === algorithm && holds(dsa, fromSeed, pair.publicKey))
  const whole = Buffer.from(keys.secretKey).toString('base64')
  const old   = await signAgentCall({ ...call, secretKey: whole })
  check(algorithm + ': a key made before 0.39.0 still signs, without saying its variant', old.algorithm === algorithm && holds(dsa, old, pair.publicKey))
  same(algorithm + ': the seed needs its algorithm', await code({ secretKey: pair.secretKey }), 'INVALID_ARGUMENT')
}
const old87 = Buffer.from(ml_dsa87.keygen(new Uint8Array(32)).secretKey).toString('base64')
same('an old key with another algorithm is refused', await code({ secretKey: old87, algorithm: 'ML-DSA-65' }), 'INVALID_SECRET_KEY')
same('a key of no known size is refused', await code({ secretKey: Buffer.alloc(48).toString('base64'), algorithm: 'ML-DSA-65' }), 'INVALID_SECRET_KEY')

// The mandate token says which variant the key of its agent is.
const tokenSaying = claims => ({ payload: Buffer.from(JSON.stringify({ sub: 'mdt_1', _mandate: true, ...claims })).toString('base64'), signature: 'AA==', algorithm: 'ML-DSA-65', issuedAt: 1 })
for (const [algorithm, dsa] of [['ML-DSA-44', ml_dsa44], ['ML-DSA-65', ml_dsa65], ['ML-DSA-87', ml_dsa87]]) {
  const pair    = await generateAgentKeyPair({ algorithm })
  const mandate = tokenSaying({ agentKeyAlgorithm: algorithm })
  const signed_ = await signAgentCall({ ...call, mandate, secretKey: pair.secretKey })
  check(algorithm + ': signs with the token and the seed alone', signed_.algorithm === algorithm && holds(dsa, signed_, pair.publicKey))
  same(algorithm + ': repeating the variant of the token is fine', await code({ mandate, secretKey: pair.secretKey, algorithm }), 'signed')
  const another = algorithm === 'ML-DSA-44' ? 'ML-DSA-65' : 'ML-DSA-44'
  same(algorithm + ': a variant that is not the one of the token is refused', await code({ mandate, secretKey: pair.secretKey, algorithm: another }), 'INVALID_ARGUMENT')
}
const seed87 = (await generateAgentKeyPair({ algorithm: 'ML-DSA-87' })).secretKey
same('a token that does not say it needs the algorithm', await code({ mandate: tokenSaying({}), secretKey: seed87 }), 'INVALID_ARGUMENT')
same('and takes it', await code({ mandate: tokenSaying({}), secretKey: seed87, algorithm: 'ML-DSA-87' }), 'signed')
same('a whole key of another variant than the token is refused', await code({ mandate: tokenSaying({ agentKeyAlgorithm: 'ML-DSA-65' }), secretKey: old87 }), 'INVALID_SECRET_KEY')

console.log('\n' + BOLD + 'The receipt of a revocation' + RESET)
const b64    = u8 => Buffer.from(u8).toString('base64')
const project = ml_dsa65.keygen(new Uint8Array(32).fill(7))
const other   = ml_dsa65.keygen(new Uint8Array(32).fill(8))
const publicKey = b64(project.publicKey)
const fingerprint = await publicKeyFingerprint(publicKey)
const statement = JSON.stringify({ at: 100, by: 'agentId', kind: 'mandate.revocation', projectId: 'proj_1', revokedBeforeMs: 100500, v: 1, value: 'bot' })
const receipt = {
  signed: statement,
  signature: b64(ml_dsa65.sign(new TextEncoder().encode('FIPSIGN-MANDATE-v1\n' + statement), project.secretKey)),
  algorithm: 'ML-DSA-65', keyFingerprint: fingerprint,
}
const good = await verifyMandateRevocation(receipt, { publicKey, expect: { agentId: 'bot', projectId: 'proj_1' } })
same('is valid with the project key', [good.valid, good.by, good.value, good.revokedAt, good.keyTrust], [true, 'agentId', 'bot', 100, 'pinned'])
check('and from the whole answer', (await verifyMandateRevocation({ success: true, receipt }, { pinFingerprint: fingerprint, keys: [publicKey] })).valid)
for (const [name, input, options] of [
  ['an altered statement', { ...receipt, signed: statement.replace('bot', 'cat') }, { publicKey }],
  ['another key', receipt, { publicKey: b64(other.publicKey) }],
  ['no key at all', receipt, {}],
  ['another agent expected', receipt, { publicKey, expect: { agentId: 'cat' } }],
  ['an issuer expected', receipt, { publicKey, expect: { issuedBy: 'bot' } }],
  ['not a receipt', 'x', { publicKey }],
]) {
  const result = await verifyMandateRevocation(input, options)
  check('is not valid: ' + name, result.valid === false && result.problems.length > 0, JSON.stringify(result))
}
reply = () => [200, { success: true, keys: [{ publicKey }], projectId: 'proj_1', count: 1 }]
const listed = await pq.mandate.verifyRevocation(receipt)
same('mandate.verifyRevocation() takes the keys FIPSign lists, and says so', [listed.valid, listed.keyTrust, last().url], [true, 'fipsign', '/public-keys'])

stub.close()
console.log('\n' + BOLD + passed + ' passed, ' + failed + ' failed' + RESET)
process.exit(failed ? 1 : 0)
