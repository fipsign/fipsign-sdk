#!/usr/bin/env node
/**
 * verify() with localVerify: true - which keys it trusts, when it asks FIPSign for them, and what it answers.
 *
 * Offline: no API key, no network, no tokens. A stub on localhost plays GET /public-key and the clock is moved by hand.
 *
 * Usage:  npm run build && node test-local-verify.mjs
 * (it imports 'fipsign-sdk', which inside this repo is the build in dist/)
 */
import { createServer } from 'node:http'
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import { PQAuth } from 'fipsign-sdk'

const GREEN = '\x1b[32m', RED = '\x1b[31m', BOLD = '\x1b[1m', RESET = '\x1b[0m'
let passed = 0, failed = 0
function check(name, actual, expected) {
  const a = JSON.stringify(actual), e = JSON.stringify(expected)
  if (a === e) { passed++; console.log(GREEN + 'PASS' + RESET + '  ' + name) }
  else         { failed++; console.log(RED + 'FAIL' + RESET + '  ' + name + `\n        expected ${e}, got ${a}`) }
}

// ─── A clock that can be moved forward ───────────────────────────────────────

const realNow = Date.now.bind(Date)
let skew = 0
Date.now = () => realNow() + skew
const advance = seconds => { skew += seconds * 1000 }
const nowSec  = () => Math.floor(Date.now() / 1000)

// ─── The stub FIPSign ────────────────────────────────────────────────────────

const b64  = bytes => Buffer.from(bytes).toString('base64')
const keys = [ml_dsa65.keygen(), ml_dsa65.keygen()]
const [A, B] = keys

let hits, current, retired, mode, oldServer
const reset = () => { hits = 0; current = A; retired = []; mode = 'ok'; oldServer = false }

const stub = createServer((req, res) => {
  hits++
  const send = (status, body, headers = {}) => { res.writeHead(status, { 'Content-Type': 'application/json', ...headers }); res.end(JSON.stringify(body)) }
  if (mode === 'down')         return send(500, { success: false, error: 'Internal server error' })
  if (mode === 'rate_limited') return send(429, { success: false, error: 'Rate limit exceeded.' }, { 'Retry-After': '7' })
  if (mode === 'no_key')       return send(200, { success: true })
  send(200, { success: true, publicKey: b64(current.publicKey), algorithm: 'ML-DSA-65', ...(oldServer ? {} : { retiredKeys: retired }) })
})
await new Promise(resolve => stub.listen(0, resolve))

const client = () => new PQAuth({
  apiKey: 'pqa_' + 'a'.repeat(64), baseUrl: 'http://localhost:' + stub.address().port,
  localVerify: true, projectId: 'proj_1', timeout: 2000,
})
const rotate = () => { retired = [{ publicKey: b64(A.publicKey), expiresAt: nowSec() + 3600 }]; current = B }

function token(key, claims = {}) {
  const payload = b64(Buffer.from(JSON.stringify({ sub: 'user_1', _iss: 'proj_1', iat: nowSec(), exp: nowSec() + 86_400, ...claims })))
  return { payload, signature: b64(ml_dsa65.sign(new TextEncoder().encode(payload), key.secretKey)), algorithm: 'ML-DSA-65', issuedAt: nowSec() }
}
const forged = t => ({ ...t, signature: b64(new Uint8Array(3309).fill(7)) })
const outcome = async (pq, t) => { const r = await pq.verify(t); return r.valid ? 'valid' : r.failure }
const outcomes = async (pq, list) => { const seen = new Set(); for (const t of list) seen.add(await outcome(pq, t)); return [...seen] }

// ─── Bad signatures cannot take the client down ──────────────────────────────

console.log(BOLD + '\nForged tokens' + RESET)
reset()
let pq = client()
const real = token(A)
check('a real token is valid', await outcome(pq, real), 'valid')
check('500 forged tokens are all rejected', await outcomes(pq, Array(500).fill(forged(real))), ['rejected'])
check('...with at most one more request for the keys', hits <= 2, true)
check('...and the real token is still valid', await outcome(pq, real), 'valid')
advance(31)
hits = 0
await outcomes(pq, Array(100).fill(forged(real)))
check('30 seconds later a bad signature asks once more, not once per token', hits, 1)

// ─── Rotation ────────────────────────────────────────────────────────────────

console.log(BOLD + '\nKey rotation' + RESET)
reset()
pq = client()
const before = token(A)
await pq.verify(before)
advance(31)
rotate()
const after = token(B)
check('a token signed with the new key is valid', await outcome(pq, after), 'valid')
check('a token issued before the rotation is still valid', await outcome(pq, before), 'valid')
check('mixing old and new tokens', await outcomes(pq, Array(50).fill([before, after]).flat()), ['valid'])
check('...without asking for the keys again', hits, 2)
advance(3601)
check('after the grace period the old key is refused, even if the server still listed it', await outcome(pq, before), 'rejected')
check('...and the new one still works', await outcome(pq, after), 'valid')

reset()
pq = client()
await pq.verify(token(A))
rotate()
const justRotated = token(B)
check('less than 30 s after the last request, a new key is not asked for yet', [await outcome(pq, justRotated), hits], ['rejected', 1])
advance(31)
check('...30 s later it is', [await outcome(pq, justRotated), hits], ['valid', 2])

// ─── Renewal and FIPSign not answering ───────────────────────────────────────

console.log(BOLD + '\nRenewal and outages' + RESET)
reset()
pq = client()
const t = token(A)
await pq.verify(t)
advance(299)
await pq.verify(t)
check('within 5 minutes the keys are not asked for again', hits, 1)
advance(2)
await pq.verify(t)
check('after 5 minutes they are renewed', hits, 2)

mode = 'down'
advance(301)
hits = 0
check('a failed renewal keeps the keys it has', await outcomes(pq, Array(100).fill(t)), ['valid'])
check('...and does not retry on every token', hits, 1)
advance(31)
check('a signature that cannot be checked against fresh keys is "unavailable", not "rejected"', await outcome(pq, forged(t)), 'unavailable')
advance(3600)
check('keys older than 1 hour are not used', await outcome(pq, t), 'unavailable')
mode = 'ok'
check('...and it recovers when FIPSign answers again', await outcome(pq, t), 'valid')

reset()
mode = 'rate_limited'
pq = client()
let r = await pq.verify(t)
check('no keys and rate limited: failure and Retry-After', [r.valid, r.failure, r.retryAfter], [false, 'rate_limited', 7])
mode = 'no_key'
check('an answer without a key is "unavailable"', await outcome(pq, t), 'unavailable')
mode = 'ok'
check('the next call tries again', await outcome(pq, token(A)), 'valid')

reset()
pq = client()
const many = token(A)
const results = await Promise.all(Array.from({ length: 50 }, () => outcome(pq, many)))
check('50 verifications at once share one request', [[...new Set(results)], hits], [['valid'], 1])

reset()
pq = client()
await pq.preloadPublicKey()
await pq.verify(token(A))
check('preloadPublicKey() leaves nothing to ask at the first verify', hits, 1)

reset()
oldServer = true
pq = client()
check('a server that sends no retiredKeys works', await outcome(pq, token(A)), 'valid')

// ─── Same rules as POST /verify ──────────────────────────────────────────────

console.log(BOLD + '\nWhat is refused' + RESET)
reset()
pq = client()
const good = token(A)
await pq.verify(good)
advance(31)
hits = 0
const sig = good.signature
const rewritten = [`${sig}\n`, ` ${sig}`, `${sig.slice(0, 100)}\n${sig.slice(100)}`].map(signature => ({ ...good, signature }))
check('a signature written in another way', await outcomes(pq, rewritten), ['rejected'])
check('payload or signature that is not text', await outcomes(pq, [{ ...good, payload: [good.payload] }, { ...good, signature: [sig] }]), ['rejected'])
check('a Mandate token', await outcome(pq, token(A, { _mandate: true })), 'rejected')
check("another project's token", await outcome(pq, token(A, { _iss: 'proj_2' })), 'rejected')
check('an expired token', await outcome(pq, token(A, { exp: nowSec() - 5 })), 'rejected')
check('none of these asks for the keys again', hits, 0)

stub.close()
console.log(BOLD + `\nResults: ${passed}/${passed + failed} passed` + RESET)
process.exit(failed ? 1 : 0)
