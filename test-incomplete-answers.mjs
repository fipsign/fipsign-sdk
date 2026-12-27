#!/usr/bin/env node
/**
 * An answer that says success but does not carry what was asked for is never taken for a result.
 *
 * Offline: no API key, no network, no tokens. A stub on localhost plays a wrong baseUrl or something in between that
 * answers {"success": true} on its own.
 *
 * Usage:  npm run build && node test-incomplete-answers.mjs
 */
import { createServer } from 'node:http'
import { PQAuth, PQAuthError } from 'fipsign-sdk'

const GREEN = '\x1b[32m', RED = '\x1b[31m', BOLD = '\x1b[1m', RESET = '\x1b[0m'
let passed = 0, failed = 0
const check = (name, ok, got) => {
  if (ok) { passed++; console.log(GREEN + 'PASS' + RESET + '  ' + name) }
  else    { failed++; console.log(RED + 'FAIL' + RESET + '  ' + name + '\n        ' + JSON.stringify(got)) }
}

let answer = {}
const stub = createServer((req, res) => {
  req.resume()
  req.on('end', () => {
    res.writeHead(200, { 'Content-Type': 'application/json' })
    res.end(JSON.stringify(answer))
  })
})
await new Promise(resolve => stub.listen(0, resolve))

const pq    = new PQAuth({ apiKey: 'pqa_' + 'a'.repeat(64), baseUrl: 'http://localhost:' + stub.address().port })
const TOKEN = { payload: 'eyJ4IjoxfQ==', signature: 'AAAA', algorithm: 'ML-DSA-65', issuedAt: 1 }
const PAYLOAD = { sub: 'user_123', iat: 1, exp: 2 }

// ─── verify() ────────────────────────────────────────────────────────────────

console.log(BOLD + '\nverify(): success without the token\'s data is "not checked"' + RESET)
const incomplete = {
  'only success':           { success: true },
  'no payload':             { success: true, valid: true },
  'a null payload':         { success: true, valid: true, payload: null },
  'a payload that is text': { success: true, valid: true, payload: 'user_123' },
  'a payload that is a list': { success: true, valid: true, payload: [PAYLOAD] },
  'no "valid"':             { success: true, payload: PAYLOAD },
  '"valid": false':         { success: true, valid: false, payload: PAYLOAD },
  '"valid" as text':        { success: true, valid: 'true', payload: PAYLOAD },
}
for (const [name, body] of Object.entries(incomplete)) {
  answer = body
  const r = await pq.verify(TOKEN)
  check(name, r.valid === false && r.payload === null && r.failure === 'unavailable' && /baseUrl/.test(r.error), r)
}

answer = { success: true, valid: true, payload: PAYLOAD }
const good = await pq.verify(TOKEN)
check('a complete answer is valid', good.valid === true && good.payload.sub === 'user_123', good)

answer = { success: true }
const zes = await pq.zes.verify(TOKEN, { a: 1 })
check('zes.verify() does not take it either', zes.valid === false && zes.dataMatches === false, zes)

let status = 0, entered = false
await new Promise(resolve => {
  const res = { status(code) { status = code; return this }, json: resolve, setHeader() {} }
  pq.middleware()({ headers: { authorization: 'Bearer ' + btoa(JSON.stringify(TOKEN)) } }, res, () => { entered = true; resolve() })
})
check('middleware() lets nobody in: 503, not 401', !entered && status === 503, { entered, status })

// ─── Calls that hand something over ──────────────────────────────────────────

console.log(BOLD + '\nsign(), signJwt(), mandate.emit(), ca.issue(): an error, not an empty result' + RESET)
const calls = {
  'sign()':         [() => pq.sign({ sub: 'u' }),    'token'],
  'signJwt()':      [() => pq.signJwt({ sub: 'u' }), 'token'],
  'mandate.emit()': [() => pq.mandate.emit({ agentId: 'a', issuedBy: 'b', scope: ['c'], budgetTotal: 1, expiresInSeconds: 60 }), 'mandate'],
  'ca.issue()':     [() => pq.ca.issue({ subject: 's', publicKey: 'AAAA', expiresInSeconds: 60 }), 'certificate'],
}
for (const [name, [call, field]] of Object.entries(calls)) {
  answer = { success: true }
  const err = await call().then(() => null, e => e)
  check(`${name} without "${field}"`,
    err instanceof PQAuthError && err.code === 'API_ERROR' && err.status === 200 && err.message.includes(`"${field}"`),
    err && { code: err.code, message: err.message })
}

// ─── Calls that cut something off ────────────────────────────────────────────

console.log(BOLD + '\nrevocations and mandate changes: never reported as done without the confirmation' + RESET)
const cuts = {
  'revoke()':            [() => pq.revoke(TOKEN),                  'message'],
  'revokeSubject()':     [() => pq.revokeSubject('u'),             'revokedAt'],
  'ca.revokeCert()':     [() => pq.ca.revokeCert('cert_1'),        'revokedAt'],
  'mandate.suspend()':   [() => pq.mandate.suspend('m_1'),         'status'],
  'mandate.resume()':    [() => pq.mandate.resume('m_1'),          'status'],
  'mandate.revoke()':    [() => pq.mandate.revoke('m_1'),          'status'],
  'mandate.narrow()':    [() => pq.mandate.narrow('m_1', ['a']),   'status'],
  'mandate.void()':      [() => pq.mandate.void('m_1', { authorizationSeq: 2 }), 'authorizationSeq'],
  'mandate.revokeAll()': [() => pq.mandate.revokeAll({ agentId: 'a' }),          'revokedAt'],
}
for (const [name, [call, field]] of Object.entries(cuts)) {
  answer = { success: true }
  const err = await call().then(r => ({ resolved: r }), e => e)
  check(`${name} without "${field}"`, err instanceof PQAuthError && err.message.includes(`"${field}"`), err.resolved ?? err.message)
}
// What the server answers when the token had already been revoked has no "revokedAt": still a success
answer = { success: true, message: 'Token was already revoked' }
check('revoke() of a token that was already revoked', (await pq.revoke(TOKEN)).message === answer.message, answer)

stub.close()
console.log(BOLD + `\n${passed} passed, ${failed} failed` + RESET)
process.exit(failed ? 1 : 0)
