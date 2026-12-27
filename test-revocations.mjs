#!/usr/bin/env node
/**
 * verify() with localVerify and checkRevocations: what it refuses, when it asks for the revocation list and what it
 * answers when it cannot. Plus requireAgentSignature and the options of the constructor.
 *
 * Offline: no API key, no network, no tokens. A stub on localhost plays FIPSign and the clock is moved by hand.
 *
 * Usage:  npm run build && node test-revocations.mjs
 */
import { createServer } from 'node:http'
import { createHash } from 'node:crypto'
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import { PQAuth, tokenHash } from 'fipsign-sdk'

const GREEN = '\x1b[32m', RED = '\x1b[31m', BOLD = '\x1b[1m', RESET = '\x1b[0m'
let passed = 0, failed = 0
function check(name, actual, expected) {
  const a = JSON.stringify(actual), e = JSON.stringify(expected)
  if (a === e) { passed++; console.log(GREEN + 'PASS' + RESET + '  ' + name) }
  else         { failed++; console.log(RED + 'FAIL' + RESET + '  ' + name + `\n        expected ${e}, got ${a}`) }
}

const realNow = Date.now.bind(Date)
let skew = 0
Date.now = () => realNow() + skew
const advance = seconds => { skew += seconds * 1000 }
const nowSec  = () => Math.floor(Date.now() / 1000)
const sha256  = text => createHash('sha256').update(text).digest('hex')
const b64     = bytes => Buffer.from(bytes).toString('base64')
const key     = ml_dsa65.keygen()

// ─── The stub FIPSign ────────────────────────────────────────────────────────

let tokens, subjects, pageSize, mode, asked, bodies, grant
const reset = () => { tokens = []; subjects = []; pageSize = 100; mode = 'ok'; asked = []; bodies = []; grant = {} }

const stub = createServer((req, res) => {
  const url  = new URL(req.url, 'http://x')
  const send = (status, body, headers = {}) => { res.writeHead(status, { 'Content-Type': 'application/json', ...headers }); res.end(JSON.stringify(body)) }
  let body = ''
  req.on('data', d => { body += d })
  req.on('end', () => {
    if (body) bodies.push(JSON.parse(body))
    if (url.pathname === '/public-key') return send(200, { success: true, publicKey: b64(key.publicKey), algorithm: 'ML-DSA-65', issuer: 'http://x/projects/proj_1' })
    if (url.pathname === '/revoke' || url.pathname === '/revoke-subject') return send(200, { success: true, message: 'ok', revokedAt: nowSec() })
    if (url.pathname === '/mandate/verify') return send(200, { success: true, result: 'granted', ...grant })
    asked.push(url.search)
    if (mode === 'down')         return send(500, { success: false, error: 'Internal server error' })
    if (mode === 'rate_limited') return send(429, { success: false, error: 'Rate limit exceeded.' }, { 'Retry-After': '30' })
    if (mode === 'empty')        return send(200, { success: true })
    if (mode === 'second_page_fails' && url.searchParams.get('cursor')) return send(500, {})
    // Since the "asOf" of an earlier answer: only what came after it. The cursor is just how many were already given.
    const since = Number(url.searchParams.get('since') ?? 0)
    const all   = [...tokens.filter(t => t.at >= since).map(t => ['t', t]), ...subjects.filter(s => s.at >= since).map(s => ['s', s])]
    const from  = Number(url.searchParams.get('cursor') ?? 0)
    const page  = all.slice(from, from + pageSize)
    send(200, {
      success: true, asOf: Date.now(),
      tokens:   page.filter(e => e[0] === 't').map(([, t]) => ({ tokenHash: t.hash, expiresAt: t.expiresAt })),
      subjects: page.filter(e => e[0] === 's').map(([, s]) => ({ subHash: s.hash, revokedBeforeMs: s.before, expiresAt: s.expiresAt })),
      nextCursor: from + pageSize < all.length ? String(from + pageSize) : null,
    })
  })
})
await new Promise(resolve => stub.listen(0, resolve))

const options = (extra = {}) => ({
  apiKey: 'pqa_' + 'a'.repeat(64), baseUrl: 'http://localhost:' + stub.address().port,
  localVerify: true, projectId: 'proj_1', timeout: 2000, ...extra,
})
const client = (extra) => new PQAuth(options({ checkRevocations: true, ...extra }))

function token(claims = {}) {
  const payload = b64(Buffer.from(JSON.stringify({ sub: 'user_1', _iss: 'proj_1', iat: nowSec(), _iatms: Date.now(), exp: nowSec() + 86_000, ...claims })))
  return { payload, signature: b64(ml_dsa65.sign(new TextEncoder().encode(payload), key.secretKey)), algorithm: 'ML-DSA-65', issuedAt: nowSec() }
}
function jwt(claims = {}) {
  const enc  = o => Buffer.from(JSON.stringify(o)).toString('base64url')
  const head = `${enc({ alg: 'ML-DSA-65', typ: 'JWT' })}.${enc({ iss: 'http://x/projects/proj_1', sub: 'user_1', iat: nowSec(), _iatms: Date.now(), exp: nowSec() + 86_000, ...claims })}`
  return `${head}.${Buffer.from(ml_dsa65.sign(new TextEncoder().encode(head), key.secretKey)).toString('base64url')}`
}
const revoke        = async (t, expiresAt = nowSec() + 3600) => tokens.push({ hash: await tokenHash(t), expiresAt, at: Date.now() })
const revokeSubject = (sub, before = Date.now(), expiresAt = nowSec() + 90_000) => subjects.push({ hash: sha256(sub), before, expiresAt, at: Date.now() })
const outcome       = async (pq, t) => { const r = await pq.verify(t); return r.valid ? 'valid' : r.failure }

// ─── What is refused ─────────────────────────────────────────────────────────

console.log(BOLD + '\nRevoked tokens' + RESET)
reset()
const one = token(), two = token(), third = jwt()
await revoke(one)
await revoke(third)
let pq = client()
check('a revoked token is refused', await pq.verify(one), { valid: false, payload: null, error: 'Token has been revoked', local: true, failure: 'rejected' })
check('a revoked JWT is refused', await outcome(pq, third), 'rejected')
check('one that was not revoked is valid', await outcome(pq, two), 'valid')
check('the list is asked for once for all of them', asked.length, 1)
check('without checkRevocations a revoked token passes, and no list is asked for', [await outcome(new PQAuth(options()), one), asked.length], ['valid', 1])

reset()
const before = token({ sub: 'ana' }), beforeJwt = jwt({ sub: 'ana' }), bystander = token({ sub: 'bo' })
advance(1)
revokeSubject('ana')
advance(1)
const afterwards = token({ sub: 'ana' })
pq = client()
check('every token of a subject issued before is refused', [await outcome(pq, before), await outcome(pq, beforeJwt)], ['rejected', 'rejected'])
check('one signed afterwards and one of another subject are valid', [await outcome(pq, afterwards), await outcome(pq, bystander)], ['valid', 'valid'])
check('a token from before "_iatms" is taken by the second it says', await outcome(pq, token({ sub: 'ana', _iatms: undefined, iat: nowSec() - 2 })), 'rejected')

// ─── When it is asked for ────────────────────────────────────────────────────

console.log(BOLD + '\nRenewal' + RESET)
reset()
pq = client()
const t = token()
await pq.verify(t)
await revoke(t)
advance(59)
check('within a minute the list is not asked for again', [await outcome(pq, t), asked.length], ['valid', 1])
advance(2)
check('after a minute it is, and the revocation is seen', [await outcome(pq, t), asked.length], ['rejected', 2])
check('...asking only for what is new', /^\?since=\d+$/.test(asked[1]), true)
advance(61)
check('a later answer without it does not bring it back', await outcome(pq, t), 'rejected')

reset()
pq = client()
const mine = token()
await pq.verify(mine)
await revoke(mine)
await pq.revoke(mine)
check('what this client revokes is refused at once', [await outcome(pq, mine), asked.length], ['rejected', 2])
const everywhere = token({ sub: 'cy' })
await pq.verify(everywhere)
revokeSubject('cy')
await pq.revokeSubject('cy')
check('...also a subject', await outcome(pq, everywhere), 'rejected')

reset()
pageSize = 2
const many = [token({ sub: 'p1' }), token({ sub: 'p2' }), token({ sub: 'p3' })]
for (const m of many) await revoke(m)
advance(1)
const beforeRevoking = Date.now() - 1     // read before revoking: however slow the machine, the token below is older
revokeSubject('p4'); revokeSubject('p5')
pq = client()
check('a list of several pages is read whole', [await outcome(pq, many[2]), asked.length], ['rejected', 3])
check('...with its subjects', await outcome(pq, token({ sub: 'p5', _iatms: beforeRevoking })), 'rejected')

reset()
pq = client()
const all = await Promise.all(Array.from({ length: 50 }, () => outcome(pq, token())))
check('50 verifications at once share one request', [[...new Set(all)], asked.length], [['valid'], 1])

reset()
pq = client()
await pq.preloadPublicKey()
await pq.verify(token())
check('preloadPublicKey() loads the list too', asked.length, 1)

// ─── When it cannot be had ───────────────────────────────────────────────────

console.log(BOLD + '\nOutages' + RESET)
for (const broken of ['down', 'empty']) {
  reset(); mode = broken
  pq = client()
  check(`no list (${broken}): nothing is accepted, and nothing is called "rejected"`, await outcome(pq, token()), 'unavailable')
  mode = 'ok'
  check('...and it recovers', await outcome(pq, token()), 'valid')
}
reset(); mode = 'rate_limited'
pq = client()
let r = await pq.verify(token())
check('no list and rate limited: failure and Retry-After', [r.failure, r.retryAfter], ['rate_limited', 30])

reset(); pageSize = 1; mode = 'second_page_fails'
const paged = [token(), token()]
for (const m of paged) await revoke(m)
pq = client()
check('a first list that stops halfway is not used', await outcome(pq, token()), 'unavailable')

reset()
pq = client()
const bad = token(), good = token()
await revoke(bad)
await pq.verify(good)
mode = 'down'
advance(61)
asked = []
check('a failed renewal keeps the list it has', [await outcome(pq, good), await outcome(pq, bad)], ['valid', 'rejected'])
for (let i = 0; i < 20; i++) await pq.verify(good)
check('...without a request per token', asked.length, 1)
advance(3600)
check('a list older than 1 hour is not used', await outcome(pq, good), 'unavailable')

reset()
pq = client({ maxRevocationAgeSeconds: 120 })
const fresh = token()
await pq.verify(fresh)
mode = 'down'
advance(121)
check('the oldest list accepted can be set', await outcome(pq, fresh), 'unavailable')

// ─── requireAgentSignature ───────────────────────────────────────────────────

console.log(BOLD + '\nrequireAgentSignature' + RESET)
reset()
pq = client()
const mandate = token()
grant = { agentSignatureVerified: false }
check('it is not sent unless asked for', [(await pq.mandate.verify(mandate, 'a', 1)).result, 'requireAgentSignature' in bodies.at(-1)], ['granted', false])
await pq.mandate.verify(mandate, 'a', 1, { requireAgentSignature: false })
check('...nor when false', 'requireAgentSignature' in bodies.at(-1), false)
grant = { agentSignatureVerified: true }
check('asked for, sent and confirmed: granted', [(await pq.mandate.verify(mandate, 'a', 1, { requireAgentSignature: true })).result, bodies.at(-1).requireAgentSignature], ['granted', true])
for (const unconfirmed of [{}, { agentSignatureVerified: false }]) {
  grant = unconfirmed
  const answer = await pq.mandate.verify(mandate, 'a', 1, { requireAgentSignature: true })
  check(`granted without confirming it (${JSON.stringify(unconfirmed)}): not acted on`, [answer.result, answer.failure], ['denied', 'outcome_unknown'])
}
await pq.mandate.verify(mandate, 'a', 1, { requireAgentSignature: 'false' })
check('a value that is not a boolean reaches FIPSign, which refuses it', bodies.at(-1).requireAgentSignature, 'false')

// ─── Options that are not read ───────────────────────────────────────────────

console.log(BOLD + '\nConstructor' + RESET)
const code = fn => { try { fn(); return 'accepted' } catch (err) { return err.code } }
const apiKey = 'pqa_' + 'a'.repeat(64)
check('a second argument', code(() => new PQAuth(apiKey, { baseUrl: 'http://localhost:1' })), 'INVALID_OPTIONS')
check('a misspelled option', code(() => new PQAuth({ apiKey, baseURL: 'http://localhost:1' })), 'INVALID_OPTIONS')
check('checkRevocations that is not a boolean', code(() => new PQAuth(options({ checkRevocations: 'yes' }))), 'INVALID_OPTIONS')
check('a maximum age under a minute', code(() => new PQAuth(options({ maxRevocationAgeSeconds: 30 }))), 'INVALID_OPTIONS')
check('the key alone, and every option', [code(() => new PQAuth(apiKey)), code(() => new PQAuth(options({ checkRevocations: true, maxRevocationAgeSeconds: 600 })))], ['accepted', 'accepted'])
check('an option given as undefined', code(() => new PQAuth({ apiKey, baseUrl: undefined, localVerify: undefined, checkRevocations: undefined })), 'accepted')

stub.close()
console.log(BOLD + `\nResults: ${passed}/${passed + failed} passed` + RESET)
process.exit(failed ? 1 : 0)
