#!/usr/bin/env node
/**
 * Tokens as JWTs: signJwt(), verify() and revoke() with a string, local verification and the middleware.
 *
 * Offline: no API key, no network, no tokens. A stub on localhost plays the API. The JWTs in test-jwt-fixtures.json were
 * written by the server's own code (fipsign-core, src/jwt.ts), so this also says that the two agree on the format.
 *
 * Usage:  npm run build && node test-jwt.mjs
 * (it imports 'fipsign-sdk', which inside this repo is the build in dist/)
 */
import { createServer } from 'node:http'
import { readFileSync } from 'node:fs'
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js'
import { PQAuth } from 'fipsign-sdk'

const GREEN = '\x1b[32m', RED = '\x1b[31m', BOLD = '\x1b[1m', RESET = '\x1b[0m'
let passed = 0, failed = 0
function check(name, actual, expected) {
  const a = JSON.stringify(actual), e = JSON.stringify(expected)
  if (a === e) { passed++; console.log(GREEN + 'PASS' + RESET + '  ' + name) }
  else         { failed++; console.log(RED + 'FAIL' + RESET + '  ' + name + `\n        expected ${e}, got ${a}`) }
}

const FIXTURES = JSON.parse(readFileSync(new URL('./test-jwt-fixtures.json', import.meta.url), 'utf8'))
const ALGORITHMS = { 'ML-DSA-44': ml_dsa44, 'ML-DSA-65': ml_dsa65, 'ML-DSA-87': ml_dsa87 }

const b64    = bytes => Buffer.from(bytes).toString('base64')
const b64url = bytes => Buffer.from(bytes).toString('base64url')
const encode = value => b64url(Buffer.from(JSON.stringify(value)))
const nowSec = () => Math.floor(Date.now() / 1000)

// ─── The stub FIPSign ────────────────────────────────────────────────────────

let publicKeyAnswer, requests
const stub = createServer((req, res) => {
  let body = ''
  req.on('data', chunk => { body += chunk })
  req.on('end', () => {
    requests.push({ method: req.method, url: req.url, body: body ? JSON.parse(body) : null })
    const send = (status, data) => { res.writeHead(status, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(data)) }
    if (req.url === '/public-key') return send(200, publicKeyAnswer)
    if (req.url === '/sign?format=jwt') return send(200, { success: true, token: 'a.b.c', meta: { format: 'jwt' }, usage: {} })
    if (req.url === '/verify') return send(200, { success: true, valid: true, payload: { sub: 'from_server' } })
    if (req.url === '/revoke') return send(200, { success: true, message: 'Token revoked successfully' })
    send(404, { success: false, error: 'Not found' })
  })
})
await new Promise(resolve => stub.listen(0, resolve))
const baseUrl = 'http://localhost:' + stub.address().port
const apiKey  = 'pqa_' + 'a'.repeat(64)

const client = (options = {}) => new PQAuth({ apiKey, baseUrl, localVerify: true, projectId: FIXTURES.projectId, timeout: 2000, ...options })
const answer = (token, extra = {}) => ({
  success: true, publicKey: token.publicKey, algorithm: token.algorithm, issuer: token.issuer, retiredKeys: [], ...extra,
})
const outcome = async (pq, token) => { const r = await pq.verify(token); return r.valid ? 'valid' : r.failure }

// ─── JWTs written by the server ──────────────────────────────────────────────

console.log(BOLD + '\nJWTs written by the server, verified locally' + RESET)
for (const token of FIXTURES.tokens) {
  requests = []
  publicKeyAnswer = answer(token)
  const result = await client().verify(token.jwt)
  check(`${token.algorithm}: valid`, [result.valid, result.local, result.error], [true, true, undefined])
  const { sub, role, note, aud, iss } = result.payload ?? {}
  check(`${token.algorithm}: the claims are the ones signed`, { sub, role, note, aud, iss }, { ...token.claims, iss: token.issuer })
  check(`${token.algorithm}: only the keys were asked for`, requests.map(r => r.url), ['/public-key'])
}

// ─── What must be refused ────────────────────────────────────────────────────

console.log(BOLD + '\nRefused locally' + RESET)
const [, fixture] = FIXTURES.tokens   // ML-DSA-65
const [header, claims, signature] = fixture.jwt.split('.')
const head    = JSON.parse(Buffer.from(header, 'base64url'))
const body    = JSON.parse(Buffer.from(claims, 'base64url'))
const altered = encode({ ...body, sub: 'admin' })
requests = []
publicKeyAnswer = answer(fixture)
const pq = client()
for (const [name, token] of Object.entries({
  'other claims':        `${header}.${altered}.${signature}`,
  'other header':        `${encode({ ...head, kid: 'x' })}.${claims}.${signature}`,
  'no algorithm':        `${encode({ alg: 'none' })}.${altered}.`,
  'no signature':        `${header}.${claims}.`,
  'another algorithm':   `${encode({ ...head, alg: 'ML-DSA-44' })}.${claims}.${signature}`,
  'an HMAC':             `${encode({ ...head, alg: 'HS256' })}.${claims}.${signature.slice(0, 43)}`,
  'two parts':           `${header}.${claims}`,
  'four parts':          `${fixture.jwt}.${signature}`,
  'padding':             `${fixture.jwt}==`,
  'trailing newline':    `${fixture.jwt}\n`,
  'standard base64':     `${header}.${claims}.${signature.replace(/-/g, '+').replace(/_/g, '/')}`,
  'claims not JSON':     `${header}.${b64url(Buffer.from('hello'))}.${signature}`,
  'claims a list':       `${header}.${encode([1])}.${signature}`,
  'an empty string':     '',
  'as the other form':   { payload: `${header}.${claims}`, signature: b64(Buffer.from(signature, 'base64url')), algorithm: fixture.algorithm, issuedAt: 1 },
})) check(name, await outcome(pq, token), 'rejected')
check('...and the real one is still valid', await outcome(pq, fixture.jwt), 'valid')
check('another project is configured', await outcome(client({ projectId: 'proj_other' }), fixture.jwt), 'rejected')
publicKeyAnswer = answer(fixture, { issuer: 'https://api.fipsign.dev/projects/proj_other' })
check('issued by someone else', await outcome(client(), fixture.jwt), 'rejected')

// ─── Signed here: what the server would sign, with keys of our own ───────────

console.log(BOLD + '\nExpiry, rotation and Mandate' + RESET)
const [A, B] = [ml_dsa65.keygen(), ml_dsa65.keygen()]
const issuer = 'https://api.fipsign.dev/projects/proj_fixture'
function jwt(key, extra = {}, headerExtra = {}) {
  const input = `${encode({ alg: 'ML-DSA-65', typ: 'JWT', ...headerExtra })}.${encode({ iss: issuer, sub: 'user_1', iat: nowSec(), exp: nowSec() + 600, ...extra })}`
  return `${input}.${b64url(ALGORITHMS['ML-DSA-65'].sign(new TextEncoder().encode(input), key.secretKey))}`
}
const keysOfA = { success: true, publicKey: b64(A.publicKey), algorithm: 'ML-DSA-65', issuer, retiredKeys: [] }
publicKeyAnswer = keysOfA
const local = client()
const expired = await local.verify(jwt(A, { exp: nowSec() - 30 }))
check('expired', [expired.failure, /^Token expired \d+ seconds ago$/.test(expired.error)], ['rejected', true])
check('without an expiry', await outcome(local, jwt(A, { exp: undefined })), 'rejected')
check('with "crit", correctly signed', await outcome(local, jwt(A, {}, { crit: ['x'], x: 1 })), 'rejected')
check('a Mandate', await outcome(local, jwt(A, { _mandate: true })), 'rejected')

const old = jwt(A)
publicKeyAnswer = { ...keysOfA, publicKey: b64(B.publicKey), retiredKeys: [{ publicKey: b64(A.publicKey), expiresAt: nowSec() + 3600 }] }
const realNow = Date.now.bind(Date)
Date.now = () => realNow() + 31_000   // past the gap between two requests for the keys
check('after a rotation, a token of the new key brings the new keys', await outcome(local, jwt(B)), 'valid')
check('...and one of the old key still verifies', await outcome(local, old), 'valid')
Date.now = realNow

publicKeyAnswer = { success: true, publicKey: b64(A.publicKey), retiredKeys: [] }
check('keys without algorithm or issuer: not checked, not refused', await outcome(client(), old), 'unavailable')

// ─── Calls to the API ────────────────────────────────────────────────────────

console.log(BOLD + '\nCalls to the API' + RESET)
requests = []
const remote = new PQAuth({ apiKey, baseUrl })
const signed = await remote.signJwt({ sub: 'user_1', aud: 'x' })
check('signJwt() returns the string', signed.token, 'a.b.c')
check('...asked in the address, with every field as a claim', [requests[0].url, requests[0].body], ['/sign?format=jwt', { sub: 'user_1', aud: 'x' }])
check('signJwt() without sub', await remote.signJwt({}).catch(e => e.code), 'MISSING_SUB')
requests = []
check('verify(string)', (await remote.verify('a.b.c')).valid, true)
await remote.revoke('a.b.c', 'bye')
check('verify() and revoke() send the string', requests.map(r => r.body), [{ token: 'a.b.c' }, { token: 'a.b.c', reason: 'bye' }])

// ─── Middleware ──────────────────────────────────────────────────────────────

console.log(BOLD + '\nMiddleware' + RESET)
async function through(authorization) {
  requests = []
  let status, passedOn = false
  const req = { headers: { authorization } }
  const res = { status: s => { status = s; return res }, json: () => {} }
  await remote.middleware()(req, res, () => { passedOn = true })
  return { status, passedOn, user: req.user?.sub, sent: requests[0]?.body?.token }
}
const object = { payload: 'e30=', signature: 'AA==', algorithm: 'ML-DSA-65', issuedAt: 1 }
check('Bearer JWT', await through('Bearer a.b.c'), { passedOn: true, user: 'from_server', sent: 'a.b.c' })
check('Bearer base64 of the object, as before', await through('Bearer ' + btoa(JSON.stringify(object))), { passedOn: true, user: 'from_server', sent: object })
for (const [name, value] of Object.entries({ 'not base64': '!!!', 'base64 of a string': btoa('"a.b.c"'), 'base64 of null': btoa('null') })) {
  check(`Bearer ${name}`, await through('Bearer ' + value), { status: 401, passedOn: false })
}
check('no header', await through(undefined), { status: 401, passedOn: false })

stub.close()
console.log(`\n${passed} passed, ${failed} failed`)
process.exit(failed ? 1 : 0)
