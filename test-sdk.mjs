/**
 * FIPSign SDK — Integration test
 * Runs against the live backend using the published fipsign-sdk
 *
 * Optional: FIPSIGN_BASE_URL (default https://api.fipsign.dev) runs the suite against another
 *   deployment, for example a local "wrangler dev" at http://localhost:8787.
 *
 * Usage:
 *   FIPSIGN_API_KEY=pqa_... \
 *   node test-sdk.mjs
 *
 * Optional:
 *   FIPSIGN_ROOT_CERT_JSON="$(cat root-cert.json)"  — enables offline verifyCert() and verifyCrl() tests (PQCert CA)
 *   FIPSIGN_ROOT_CERT_PEM="$(cat root-cert.pem)"   — enables offline verifyX509Cert() and verifyCrl() tests (X.509 CA)
 *
 * Token cost: ~29 tokens per run.
 *   Includes 2 expiry tests that sign a token with expiresInSeconds:60 and wait 62 seconds each.
 *   All other tests use standard 1-hour tokens. Total runtime: ~3-4 minutes.
 *   Mandate section (18), on top of the ~29 above: 4 emits + 6 granted verify() calls. Emit and verify
 *   are priced by the platform (2 tokens each today, see the guide), so 20 tokens; PATCH/GET/LIST and
 *   denied verify() calls are free. Section 19: 1 sign() = 1 token.
 *   Section 20: 1 sign() + 2 verify() + 1 mandate.emit() = 5 tokens; the rest runs against a stub server on localhost.
 *
 * Prerequisites:
 *   1. Create a free account at https://app.fipsign.dev
 *   2. Create a project and an API key inside that project
 *   3. Create a CA for that project from the dashboard (PQCert or X.509)
 *   4. npm install fipsign-sdk @noble/post-quantum
 */

import { createHmac } from 'crypto'
import { createServer } from 'node:http'
import { PQAuth, PQAuthError, generateKeyPair, generateAgentKeyPair, signAgentCall } from 'fipsign-sdk'
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js'

// ─── Required environment variables ───────────────────────────────────────────

const API_KEY            = process.env.FIPSIGN_API_KEY
const BASE_URL           = process.env.FIPSIGN_BASE_URL   // optional, default https://api.fipsign.dev

if (!API_KEY) {
  console.error('\x1b[31mError: FIPSIGN_API_KEY is required.\x1b[0m')
  console.error('Get your API key at https://app.fipsign.dev')
  process.exit(1)
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

const GREEN  = '\x1b[32m'
const RED    = '\x1b[31m'
const CYAN   = '\x1b[36m'
const DIM    = '\x1b[2m'
const RESET  = '\x1b[0m'
const BOLD   = '\x1b[1m'

let passed = 0
let failed = 0

function log(label, msg) {
  console.log('  ' + DIM + label.padEnd(32) + RESET + ' ' + msg)
}

function pass(name) {
  passed++
  console.log(GREEN + '  ✓' + RESET + ' ' + name)
}

function fail(name, err) {
  failed++
  console.log(RED + '  ✗' + RESET + ' ' + name)
  console.log('    ' + DIM + '→ ' + (err?.message ?? err) + RESET)
}

function section(title) {
  console.log('\n' + CYAN + BOLD + '── ' + title + RESET)
}

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms))

// Options shared by every PQAuth instance of this run (API key + optional base URL).
function clientOptions(extra = {}) {
  return { apiKey: API_KEY, ...(BASE_URL ? { baseUrl: BASE_URL } : {}), ...extra }
}
const API_BASE = BASE_URL ? BASE_URL.replace(/\/+$/, '') : 'https://api.fipsign.dev'

function fromBase64(b64) {
  const binary = atob(b64)
  const bytes  = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i)
  return bytes
}

// ─── Run ──────────────────────────────────────────────────────────────────────

async function run() {
  console.log('\n' + BOLD + 'FIPSign SDK — Integration Test' + RESET)
  console.log(DIM + 'fipsign-sdk · ' + new Date().toISOString() + RESET + '\n')

  const pq = new PQAuth(clientOptions())

  // ─── 01 Health check ────────────────────────────────────────────────────────
  section('01 · Health check')
  try {
    const h = await pq.health()
    if (h.status !== 'ok')           throw new Error('status is "' + h.status + '", expected "ok"')
    const validAlgorithms = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', 'ML-DSA-44/65/87']
    if (!validAlgorithms.some(a => h.algorithm.includes(a.split('/')[0]))) throw new Error('unexpected algorithm: ' + h.algorithm)
    if (!h.quantumResistant)         throw new Error('quantumResistant is false')
    if (!h.version)                  throw new Error('missing version field')
    if (h.standard !== 'NIST FIPS 204') throw new Error('standard is "' + h.standard + '", expected "NIST FIPS 204"')
    log('status',           h.status)
    log('algorithm',        h.algorithm)
    log('standard',         h.standard)
    log('quantumResistant', String(h.quantumResistant))
    log('version',          h.version)
    pass('health() returns correct fields')
  } catch (err) { fail('health()', err) }

  // ─── 02 Invalid API key rejection ───────────────────────────────────────────
  section('02 · Invalid API key rejection')

  // Original case — wrong prefix
  try {
    new PQAuth('bad_key')
    fail('constructor rejects wrong prefix', new Error('should have thrown'))
  } catch (err) {
    if (err instanceof PQAuthError && err.code === 'INVALID_API_KEY') {
      pass('constructor throws INVALID_API_KEY for wrong prefix')
    } else {
      fail('constructor rejects wrong prefix', err)
    }
  }

  // Post-fix 3.3 — pqa_ prefix only, no content
  try {
    new PQAuth('pqa_')
    fail('constructor rejects pqa_ with no content', new Error('should have thrown'))
  } catch (err) {
    if (err instanceof PQAuthError && err.code === 'INVALID_API_KEY') {
      pass('constructor throws INVALID_API_KEY for pqa_ with no content')
    } else {
      fail('constructor rejects pqa_ with no content', err)
    }
  }

  // Post-fix 3.3 — pqa_ + too short
  try {
    new PQAuth('pqa_abc123')
    fail('constructor rejects pqa_ + too short', new Error('should have thrown'))
  } catch (err) {
    if (err instanceof PQAuthError && err.code === 'INVALID_API_KEY') {
      pass('constructor throws INVALID_API_KEY for pqa_ + too short')
    } else {
      fail('constructor rejects pqa_ + too short', err)
    }
  }

  // Post-fix 3.3 — pqa_ + 64 non-hex chars
  try {
    new PQAuth('pqa_' + 'Z'.repeat(64))
    fail('constructor rejects pqa_ + non-hex chars', new Error('should have thrown'))
  } catch (err) {
    if (err instanceof PQAuthError && err.code === 'INVALID_API_KEY') {
      pass('constructor throws INVALID_API_KEY for pqa_ + non-hex chars')
    } else {
      fail('constructor rejects pqa_ + non-hex chars', err)
    }
  }

  // ─── 03 sign() ──────────────────────────────────────────────────────────────
  section('03 · sign()')
  let userToken, orderToken, docToken, userProjectId

  try {
    const r = await pq.sign({ sub: 'user_test', email: 'test@example.com', role: 'admin', expiresInSeconds: 3600 })
    if (!r.token?.payload)   throw new Error('missing token.payload')
    if (!r.token?.signature) throw new Error('missing token.signature')
    if (!['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'].includes(r.token.algorithm)) throw new Error('wrong algorithm: ' + r.token.algorithm)
    if (r.meta.tokenCost !== 2) throw new Error('tokenCost is ' + r.meta.tokenCost + ', expected 2')
    if (!['free', 'pack', 'free+pack'].includes(r.meta.source)) throw new Error('unexpected source: ' + r.meta.source)
    if (!r.meta.projectId)  throw new Error('missing meta.projectId')
    if (!r.meta.issuedFor)  throw new Error('missing meta.issuedFor')
    if (r.meta.expiresIn !== 3600) throw new Error('meta.expiresIn is ' + r.meta.expiresIn + ', expected 3600')
    if (typeof r.usage.freeRemaining !== 'number') throw new Error('missing usage.freeRemaining')
    if (typeof r.usage.packRemaining !== 'number') throw new Error('missing usage.packRemaining')
    if (typeof r.usage.totalRemaining !== 'number') throw new Error('missing usage.totalRemaining')
    if (!r.usage.month) throw new Error('missing usage.month')
    log('algorithm',     r.token.algorithm)
    log('tokenCost',     String(r.meta.tokenCost))
    log('source',        r.meta.source)
    log('expiresIn',     String(r.meta.expiresIn))
    log('usage.month',   r.usage.month)
    log('freeRemaining', String(r.usage.freeRemaining))
    userToken = r.token
    userProjectId = r.meta.projectId
    pass('sign() user session — correct shape and all fields present')
  } catch (err) { fail('sign() user session', err) }

  try {
    const r = await pq.sign({ sub: 'order_456', amount: 1500.00, currency: 'USD', expiresInSeconds: 300 })
    log('sub',      'order_456')
    log('amount',   '1500')
    log('currency', 'USD')
    orderToken = r.token
    pass('sign() payment order — custom fields accepted')
  } catch (err) { fail('sign() payment order', err) }

  try {
    const r = await pq.sign({ sub: 'doc_789', hash: 'sha256:abc123', signedBy: 'alice' })
    log('sub',      'doc_789')
    log('hash',     'sha256:abc123')
    log('signedBy', 'alice')
    docToken = r.token
    pass('sign() document — custom fields accepted')
  } catch (err) { fail('sign() document', err) }

  // sub missing or empty
  try {
    await pq.sign({ sub: '' })
    fail('sign() rejects empty sub', new Error('should have thrown'))
  } catch (err) {
    if (err instanceof PQAuthError && err.code === 'MISSING_SUB') {
      pass('sign() throws PQAuthError(MISSING_SUB) when sub is empty')
    } else {
      fail('sign() rejects empty sub', err)
    }
  }

  try {
    await pq.sign({})
    fail('sign() rejects missing sub', new Error('should have thrown'))
  } catch (err) {
    if (err instanceof PQAuthError && err.code === 'MISSING_SUB') {
      pass('sign() throws PQAuthError(MISSING_SUB) when sub is missing')
    } else {
      fail('sign() rejects missing sub', err)
    }
  }

  // >10 custom fields
  try {
    await pq.sign({
      sub: 'test_fields',
      f1: 'a', f2: 'b', f3: 'c', f4: 'd', f5: 'e',
      f6: 'f', f7: 'g', f8: 'h', f9: 'i', f10: 'j', f11: 'k',
    })
    fail('sign() rejects >10 custom fields', new Error('should have thrown'))
  } catch (err) {
    if (err instanceof PQAuthError && err.code === 'API_ERROR' && err.status === 400) {
      pass('sign() throws API_ERROR(400) when >10 custom fields')
    } else {
      fail('sign() rejects >10 custom fields', err)
    }
  }

  // sub too long (>128 chars)
  try {
    await pq.sign({ sub: 'x'.repeat(129) })
    fail('sign() rejects sub > 128 chars', new Error('should have thrown'))
  } catch (err) {
    if (err instanceof PQAuthError && err.code === 'API_ERROR' && err.status === 400) {
      pass('sign() throws API_ERROR(400) when sub > 128 chars')
    } else {
      fail('sign() rejects sub > 128 chars', err)
    }
  }

  // ─── 04 verify() remote ─────────────────────────────────────────────────────
  section('04 · verify() — remote')

  if (userToken) {
    try {
      const r = await pq.verify(userToken)
      if (!r.valid)            throw new Error('valid is false')
      if (!r.payload?.sub)     throw new Error('missing payload.sub')
      if (r.payload.sub !== 'user_test') throw new Error('sub is "' + r.payload.sub + '", expected "user_test"')
      if (r.payload.role !== 'admin')    throw new Error('role is "' + r.payload.role + '", expected "admin"')
      if (typeof r.payload.iat !== 'number') throw new Error('missing payload.iat')
      if (typeof r.payload.exp !== 'number') throw new Error('missing payload.exp')
      if (r.local !== false)   throw new Error('local should be false for remote verify')
      log('valid', String(r.valid))
      log('sub',   r.payload.sub)
      log('role',  String(r.payload.role))
      log('iat',   String(r.payload.iat))
      log('exp',   String(r.payload.exp))
      log('local', String(r.local))
      pass('verify() valid token — correct payload returned')
    } catch (err) { fail('verify() valid token', err) }

    try {
      const tampered = { ...userToken, payload: 'TAMPERED_PAYLOAD' }
      const r = await pq.verify(tampered)
      if (r.valid)  throw new Error('valid should be false for tampered token')
      if (!r.error) throw new Error('missing error message')
      log('valid', String(r.valid))
      log('error', r.error)
      pass('verify() tampered token — returns valid:false without throwing')
    } catch (err) { fail('verify() tampered token', err) }
  }

  if (orderToken) {
    try {
      const r = await pq.verify(orderToken)
      if (!r.valid) throw new Error('valid is false')
      if (r.payload.sub !== 'order_456') throw new Error('sub is "' + r.payload.sub + '"')
      if (r.payload.amount !== 1500)     throw new Error('amount is ' + r.payload.amount)
      log('sub',    r.payload.sub)
      log('amount', String(r.payload.amount))
      pass('verify() order token — custom fields preserved in payload')
    } catch (err) { fail('verify() order token', err) }
  }

  // ─── 05 verify() local ──────────────────────────────────────────────────────
  section('05 · verify() — local (offline)')

  const pqLocal = new PQAuth(clientOptions({ localVerify: true, projectId: userProjectId }))

  try {
    await pqLocal.preloadPublicKey()
    pass('preloadPublicKey() — fetches and caches public key')
  } catch (err) { fail('preloadPublicKey()', err) }

  if (userToken) {
    try {
      const r = await pqLocal.verify(userToken)
      if (!r.valid)         throw new Error('valid is false')
      if (r.local !== true) throw new Error('local should be true')
      if (r.payload.sub !== 'user_test') throw new Error('sub is "' + r.payload.sub + '"')
      log('valid', String(r.valid))
      log('local', String(r.local))
      log('sub',   r.payload.sub)
      pass('verify() local — valid token verified in-memory without API call')
    } catch (err) { fail('verify() local — valid token', err) }

    try {
      const tampered = { ...userToken, payload: 'TAMPERED' }
      const r = await pqLocal.verify(tampered)
      if (r.valid)          throw new Error('valid should be false')
      if (r.local !== true) throw new Error('local should be true')
      log('valid', String(r.valid))
      log('local', String(r.local))
      pass('verify() local — tampered token rejected in-memory')
    } catch (err) { fail('verify() local — tampered token', err) }
    try {
      const wrongProjectClient = new PQAuth(clientOptions({ localVerify: true, projectId: 'proj_wrong_for_test' }))
      const r = await wrongProjectClient.verify(userToken)
      if (r.valid) throw new Error('expected valid:false for token from a different project')
      // No verificamos el mensaje exacto — debe ser indistinguible de INVALID_SIGNATURE
      // para no revelar al caller si el token es de otro proyecto o está alterado.
      pass('verify() local — token from a different project rejected (ISSUER_MISMATCH, indistinguishable message)')
    } catch (err) { fail('verify() local — issuer mismatch', err) }
  }

  // ─── 06 revoke() ────────────────────────────────────────────────────────────
  section('06 · revoke()')
  let revokedToken

  if (docToken) {
    try {
      const r = await pq.revoke(docToken, 'integration test')
      if (!r.success)   throw new Error('success is false')
      if (!r.message)   throw new Error('missing message')
      if (r.sub !== 'doc_789') throw new Error('sub is "' + r.sub + '", expected "doc_789"')
      if (typeof r.revokedAt !== 'number') throw new Error('missing revokedAt')
      if (typeof r.expiresAt !== 'number') throw new Error('missing expiresAt')
      if (!r.note)      throw new Error('missing note')
      log('success',   String(r.success))
      log('message',   r.message)
      log('sub',       r.sub)
      log('revokedAt', String(r.revokedAt))
      log('expiresAt', String(r.expiresAt))
      revokedToken = docToken
      pass('revoke() — token revoked, all fields present')
    } catch (err) { fail('revoke()', err) }
  }

  if (revokedToken) {
    try {
      const r = await pq.verify(revokedToken)
      if (r.valid)  throw new Error('valid should be false for revoked token')
      if (!r.error) throw new Error('missing error message')
      if (r.error !== 'Token has been revoked') throw new Error('unexpected error: ' + r.error)
      log('valid', String(r.valid))
      log('error', r.error)
      pass('verify() revoked token — returns valid:false with correct error')
    } catch (err) { fail('verify() after revoke', err) }

    try {
      const r = await pq.revoke(revokedToken, 'second revoke attempt')
      if (!r.success) throw new Error('success should be true')
      if (!r.message) throw new Error('missing message')
      log('message', r.message)
      pass('revoke() idempotent — revoking already-revoked token returns success')
    } catch (err) { fail('revoke() idempotent', err) }
  }

  try {
    const r = await pq.sign({ sub: 'expire_revoke_test', expiresInSeconds: 60 })
    console.log('  ' + DIM + 'Waiting 62 seconds for token to expire...' + RESET)
    await sleep(62_000)
    await pq.revoke(r.token, 'revoke after expiry')
    fail('revoke() expired token returns 400', new Error('should have thrown'))
  } catch (err) {
    if (err instanceof PQAuthError && err.code === 'API_ERROR' && err.status === 400) {
      pass('revoke() expired token — throws API_ERROR(400)')
    } else {
      fail('revoke() expired token returns 400', err)
    }
  }

  // ─── 07 Expired token ───────────────────────────────────────────────────────
  section('07 · Expired token')
  try {
    const r = await pq.sign({ sub: 'expiry_test', expiresInSeconds: 60 })
    pass('sign() with expiresInSeconds:60 — token created')
    console.log('  ' + DIM + 'Waiting 62 seconds for token to expire...' + RESET)
    await sleep(62_000)
    const v = await pq.verify(r.token)
    if (v.valid)  throw new Error('valid should be false for expired token')
    if (!v.error) throw new Error('missing error message')
    log('valid', String(v.valid))
    log('error', v.error)
    pass('verify() expired token — returns valid:false')
  } catch (err) { fail('expired token test', err) }

  // ─── 08 usage() ─────────────────────────────────────────────────────────────
  section('08 · usage()')
  try {
    const r = await pq.usage()
    if (!r.current?.month)                            throw new Error('missing current.month')
    if (typeof r.current.freeUsed !== 'number')       throw new Error('missing current.freeUsed')
    if (typeof r.current.freeRemaining !== 'number')  throw new Error('missing current.freeRemaining')
    if (typeof r.current.freeLimit !== 'number')      throw new Error('missing current.freeLimit')
    if (typeof r.current.packRemaining !== 'number')  throw new Error('missing current.packRemaining')
    if (typeof r.current.totalRemaining !== 'number') throw new Error('missing current.totalRemaining')
    if (!Array.isArray(r.monthlyHistory))             throw new Error('monthlyHistory is not an array')
    if (r.monthlyHistory.length !== 6)                throw new Error('monthlyHistory has ' + r.monthlyHistory.length + ' entries, expected 6')
    if (!r.monthlyHistory.every(m => typeof m.operations === 'number')) throw new Error('missing monthlyHistory.operations')
    if (!Array.isArray(r.packs))                      throw new Error('packs is not an array')
    if (!r.developer?.email)                          throw new Error('missing developer.email')
    log('month',          r.current.month)
    log('freeUsed',       String(r.current.freeUsed))
    log('freeRemaining',  String(r.current.freeRemaining))
    log('freeLimit',      String(r.current.freeLimit))
    log('packRemaining',  String(r.current.packRemaining))
    log('totalRemaining', String(r.current.totalRemaining))
    log('historyMonths',  String(r.monthlyHistory.length))
    pass('usage() — correct shape, all fields present, 6-month history')
  } catch (err) { fail('usage()', err) }

  // ─── 09 Local verify — revoked token passes (expected behavior) ─────────────
  section('09 · Local verify — revoked token passes (expected behavior)')
  try {
    const r = await pq.sign({ sub: 'revoke_local_test', expiresInSeconds: 3600 })
    const token = r.token
    await pq.revoke(token, 'test revocation for local verify')

    const remote = await pq.verify(token)
    if (remote.valid) throw new Error('remote verify should reject revoked token')
    pass('revoke() — remote verify rejects revoked token')

    const localResult = await pqLocal.verify(token)
    if (!localResult.valid)         throw new Error('local verify should NOT check revocation — expected valid:true')
    if (localResult.local !== true) throw new Error('local should be true')
    log('valid (local)', String(localResult.valid))
    log('local',         String(localResult.local))
    pass('verify() local — revoked token passes (does not check revocation list — use remote for sensitive ops)')
  } catch (err) { fail('local verify revoked token test', err) }

  // ─── 10 Default expiry ──────────────────────────────────────────────────────
  section('10 · sign() — default expiry (no expiresInSeconds)')
  try {
    const r = await pq.sign({ sub: 'default_expiry_test' })
    const payload = JSON.parse(atob(r.token.payload))
    const expectedExp = payload.iat + 3600
    const diff = Math.abs(payload.exp - expectedExp)
    if (diff > 5) throw new Error('exp is ' + payload.exp + ', expected ~' + expectedExp + ' (1 hour from iat)')
    log('iat',          String(payload.iat))
    log('exp',          String(payload.exp))
    log('diff from 1h', String(diff) + 's')
    pass('sign() — default expiresInSeconds is 3600 (1 hour)')
  } catch (err) { fail('sign() default expiry', err) }

  // ─── 11 Malformed tokens ────────────────────────────────────────────────────
  section('11 · verify() — malformed token shapes')
  try {
    const r = await pq.verify({ payload: '', signature: '', algorithm: 'ML-DSA-65', issuedAt: 0 })
    if (r.valid)  throw new Error('should be invalid')
    if (!r.error) throw new Error('missing error message')
    log('valid', String(r.valid))
    log('error', r.error)
    pass('verify() empty payload/signature — returns valid:false without throwing')
  } catch (err) { fail('verify() empty payload/signature', err) }

  try {
    const r = await pq.verify({ payload: 'abc', signature: 'xyz', algorithm: 'UNKNOWN-ALG', issuedAt: 0 })
    if (r.valid)  throw new Error('should be invalid')
    if (!r.error) throw new Error('missing error message')
    log('valid', String(r.valid))
    log('error', r.error)
    pass('verify() unknown algorithm — returns valid:false without throwing')
  } catch (err) { fail('verify() unknown algorithm', err) }

  try {
    const r = await pq.verify({})
    if (r.valid) throw new Error('should be invalid')
    log('valid', String(r.valid))
    pass('verify() empty object — returns valid:false without throwing')
  } catch (err) { fail('verify() empty object', err) }

  // ─── 12 Webhooks ────────────────────────────────────────────────────────────
  section('12 · webhooks — skipped (dashboard-only)')
  console.log('  ' + DIM + 'ℹ Webhook management is dashboard-only. Configure at app.fipsign.dev' + RESET)
  console.log('  ' + DIM + '  Webhooks report revocations, key rotations, mandate and balance events.' + RESET)

  // ─── 13 Independent ML-DSA signature verification ───────────────────────────
  section('13 · Independent ML-DSA signature verification (44/65/87)')
  try {
    const pkResp = await fetch(API_BASE + '/public-key', {
      headers: { 'X-API-Key': API_KEY }
    })
    const pkData = await pkResp.json()
    if (!pkData.publicKey) throw new Error('could not fetch public key')

    const { token } = await pq.sign({ sub: 'crypto_verify_test', expiresInSeconds: 3600 })

    const mlDsaMap = { 'ML-DSA-44': ml_dsa44, 'ML-DSA-65': ml_dsa65, 'ML-DSA-87': ml_dsa87 }
    const mlDsa    = mlDsaMap[token.algorithm]
    if (!mlDsa) throw new Error('Unsupported algorithm: ' + token.algorithm)

    const publicKey = fromBase64(pkData.publicKey)
    const signature = fromBase64(token.signature)
    const message   = new TextEncoder().encode(token.payload)

    const isValid = mlDsa.verify(signature, message, publicKey)
    if (!isValid) throw new Error('ML-DSA signature is mathematically invalid')

    log('algorithm', token.algorithm)
    log('verified',  'via @noble/post-quantum directly (no SDK verify())')
    log('result',    'valid ✓')
    pass('ML-DSA signature verified independently — cryptography is correct')
  } catch (err) { fail('independent ML-DSA verification', err) }

  // ─── 14 Distinct signatures for identical payloads ───────────────────────────
  section('14 · Distinct signatures for identical payloads')
  try {
    const payload = { sub: 'replay_test', role: 'admin', expiresInSeconds: 3600 }
    const r1 = await pq.sign(payload)
    await sleep(1100) // ensure iat differs — backend uses Unix seconds
    const r2 = await pq.sign(payload)

    if (r1.token.signature === r2.token.signature) {
      throw new Error('signatures are identical — possible replay attack vulnerability')
    }
    if (r1.token.payload === r2.token.payload) {
      throw new Error('payloads are identical — iat should differ between calls')
    }

    log('signature1', r1.token.signature.slice(0, 24) + '...')
    log('signature2', r2.token.signature.slice(0, 24) + '...')
    log('distinct',   'yes ✓')
    pass('signing same payload twice produces distinct signatures — no replay vulnerability')
  } catch (err) { fail('distinct signatures test', err) }

  // ─── 15 Webhook delivery + HMAC signature verification ──────────────────────
  section('15 · Webhook delivery + HMAC — skipped (dashboard-only)')
  console.log('  ' + DIM + 'ℹ Webhooks are configured from the dashboard, not via SDK.' + RESET)
  console.log('  ' + DIM + '  Verify them with verifyWebhook() (see test-webhooks.mjs).' + RESET)

  // ─── 16 Certificate Authority ───────────────────────────────────────────────
  section('16 · Certificate Authority')

  const ROOT_CERT_JSON = process.env.FIPSIGN_ROOT_CERT_JSON
    ? JSON.parse(process.env.FIPSIGN_ROOT_CERT_JSON)
    : null

  const ROOT_CERT_PEM = process.env.FIPSIGN_ROOT_CERT_PEM ?? null

  if (!ROOT_CERT_JSON && !ROOT_CERT_PEM) {
    console.log('  ' + DIM + 'ℹ FIPSIGN_ROOT_CERT_JSON / FIPSIGN_ROOT_CERT_PEM not set — offline verifyCert() tests will be skipped.' + RESET)
    console.log('  ' + DIM + '  PQCert:  FIPSIGN_ROOT_CERT_JSON=\'$(cat root-cert.json)\' node test-sdk.mjs' + RESET)
    console.log('  ' + DIM + '  X.509:   FIPSIGN_ROOT_CERT_PEM=\'$(cat root-cert.pem)\' node test-sdk.mjs' + RESET)
  }

  // 16.1 generateKeyPair
  let devicePublicKey, deviceSecretKey
  try {
    const { generateKeyPair } = await import('fipsign-sdk')
    const kp = await generateKeyPair()
    if (!kp.publicKey)  throw new Error('missing publicKey')
    if (!kp.secretKey)  throw new Error('missing secretKey')
    if (typeof kp.publicKey !== 'string') throw new Error('publicKey must be a string')
    if (typeof kp.secretKey !== 'string') throw new Error('secretKey must be a string')
    const pkBytes = atob(kp.publicKey)
    if (pkBytes.length === 0) throw new Error('publicKey decoded to empty bytes')
    // ML-DSA-65: public key = 1952 bytes; the secret key is its 32-byte seed
    if (pkBytes.length !== 1952) throw new Error('publicKey is ' + pkBytes.length + ' bytes, expected 1952')
    if (atob(kp.secretKey).length !== 32) throw new Error('secretKey is not a 32-byte seed')
    log('publicKey length', String(pkBytes.length) + ' bytes')
    log('secretKey length', String(atob(kp.secretKey).length) + ' bytes')
    devicePublicKey = kp.publicKey
    deviceSecretKey = kp.secretKey
    pass('generateKeyPair() — ML-DSA-65 key pair generated with correct sizes')
  } catch (err) { fail('generateKeyPair()', err) }

  // 16.2 ca.issue()
  // Strategy: attempt with meta first.
  //   - If OK → PQCert CA (meta supported)
  //   - If 400 → X.509 CA (meta not supported, post-fix 1.2) → retry without meta
  // This also exercises the X.509 meta rejection as expected behavior.
  let issuedCert, issuedCertId, caFormat
  try {
    if (!devicePublicKey) throw new Error('skipped — generateKeyPair() failed')

    const subject = 'device-test-' + Date.now()
    let r

    try {
      // Attempt with meta — works for PQCert, rejected for X.509
      r = await pq.ca.issue({
        subject,
        publicKey:        devicePublicKey,
        expiresInSeconds: 86400,
        meta:             { env: 'test', sdk: 'fipsign-sdk' },
      })
      caFormat = 'pqcert'
      log('meta', 'accepted → PQCert CA detected')
    } catch (metaErr) {
      if (metaErr instanceof PQAuthError && metaErr.status === 400 && metaErr.message.includes('meta')) {
        // X.509 CA — expected behavior post-fix 1.2
        log('meta', 'rejected with 400 → X.509 CA detected (expected)')
        pass('ca.issue() — X.509 CA correctly rejects meta with 400')
        r = await pq.ca.issue({
          subject,
          publicKey:        devicePublicKey,
          expiresInSeconds: 86400,
        })
        caFormat = 'x509'
      } else {
        throw metaErr
      }
    }

    if (!r.certificate)           throw new Error('missing certificate')
    if (!r.meta.certId)           throw new Error('missing meta.certId')
    if (!r.meta.caId)             throw new Error('missing meta.caId')
    if (!r.meta.subject)          throw new Error('missing meta.subject')
    if (!r.meta.format)           throw new Error('missing meta.format')
    if (!r.meta.issuedAt)         throw new Error('missing meta.issuedAt')
    if (!r.meta.expiresAt)        throw new Error('missing meta.expiresAt')
    if (!r.meta.algorithm)        throw new Error('missing meta.algorithm')
    if (!r.meta.standard)         throw new Error('missing meta.standard')
    if (typeof r.usage.freeRemaining !== 'number') throw new Error('missing usage.freeRemaining')

    if (caFormat === 'x509') {
      if (typeof r.certificate !== 'string') throw new Error('X.509 certificate must be a PEM string')
      if (!r.certificate.includes('BEGIN CERTIFICATE')) throw new Error('not a valid PEM string')
      log('format',     'x509')
      log('certId',     r.meta.certId)
      log('caId',       r.meta.caId)
      log('issuedAt',   new Date(r.meta.issuedAt * 1000).toISOString())
      log('expiresAt',  new Date(r.meta.expiresAt * 1000).toISOString())
      log('pem length', String(r.certificate.length) + ' chars')
    } else {
      if (r.certificate.type !== 'CA_CERT') throw new Error('expected CA_CERT, got ' + r.certificate.type)
      if (!r.certificate.id)        throw new Error('missing certificate.id')
      if (!r.certificate.signature) throw new Error('missing certificate.signature')
      if (!r.certificate.caId)      throw new Error('missing certificate.caId')
      if (!r.certificate.expiresAt) throw new Error('missing certificate.expiresAt')
      if (r.meta.format !== 'pqcert') throw new Error('meta.format should be "pqcert", got "' + r.meta.format + '"')
      log('format',    'pqcert')
      log('certId',    r.meta.certId)
      log('caId',      r.certificate.caId)
      log('subject',   r.certificate.subject)
      log('expiresAt', new Date(r.certificate.expiresAt * 1000).toISOString())
      log('algorithm', r.certificate.algorithm)
    }

    issuedCert   = r.certificate
    issuedCertId = r.meta.certId
    pass('ca.issue() — certificate issued with correct shape and all meta fields present')
  } catch (err) { fail('ca.issue()', err) }

  // 16.3 ca.issue() — expiresInSeconds below minimum (< 60)
  try {
    if (!devicePublicKey) throw new Error('skipped — generateKeyPair() failed')
    await pq.ca.issue({
      subject:          'device-expire-min-test',
      publicKey:        devicePublicKey,
      expiresInSeconds: 30,
    })
    fail('ca.issue() rejects expiresInSeconds < 60', new Error('should have thrown'))
  } catch (err) {
    if (err instanceof PQAuthError && err.code === 'API_ERROR' && err.status === 400) {
      log('expiresInSeconds', '30 → rejected')
      pass('ca.issue() — throws API_ERROR(400) when expiresInSeconds < 60')
    } else {
      fail('ca.issue() rejects expiresInSeconds < 60', err)
    }
  }

  // 16.4 ca.issue() — expiresInSeconds above maximum (> 5 years)
  try {
    if (!devicePublicKey) throw new Error('skipped — generateKeyPair() failed')
    await pq.ca.issue({
      subject:          'device-expire-max-test',
      publicKey:        devicePublicKey,
      expiresInSeconds: 400_000_000,
    })
    fail('ca.issue() rejects expiresInSeconds > 10 years', new Error('should have thrown'))
  } catch (err) {
    if (err instanceof PQAuthError && err.code === 'API_ERROR' && err.status === 400) {
      log('expiresInSeconds', '400_000_000 → rejected')
      pass('ca.issue() — throws API_ERROR(400) when expiresInSeconds > 10 years')
    } else {
      fail('ca.issue() rejects expiresInSeconds > 10 years', err)
    }
  }

  // 16.5 ca.verifyCert() offline — optional (requires FIPSIGN_ROOT_CERT_JSON)
  if (ROOT_CERT_JSON) {
    try {
      if (!issuedCert) throw new Error('skipped — ca.issue() failed')
      if (caFormat !== 'pqcert') throw new Error('skipped — CA is not PQCert format')
      const result = pq.ca.verifyCert(issuedCert, ROOT_CERT_JSON)
      if (!result.valid) throw new Error('verifyCert returned invalid: ' + result.error)
      log('valid',   String(result.valid))
      log('subject', result.cert?.subject)
      pass('ca.verifyCert() offline — certificate signature valid against root cert')
    } catch (err) { fail('ca.verifyCert() offline', err) }

    // 16.5b tampered cert should fail
    try {
      if (!issuedCert || caFormat !== 'pqcert') throw new Error('skipped — not PQCert')
      const tampered = { ...issuedCert, subject: 'tampered-subject' }
      const result   = pq.ca.verifyCert(tampered, ROOT_CERT_JSON)
      if (result.valid) throw new Error('should have been invalid — cert was tampered')
      log('valid', String(result.valid))
      log('error', result.error)
      pass('ca.verifyCert() — tampered certificate correctly rejected')
    } catch (err) { fail('ca.verifyCert() tampered cert', err) }

    // 16.5c wrong CA should fail
    try {
      if (!issuedCert || caFormat !== 'pqcert') throw new Error('skipped — not PQCert')
      const wrongRoot = { ...ROOT_CERT_JSON, id: 'ca_wrong_id_000' }
      const result    = pq.ca.verifyCert(issuedCert, wrongRoot)
      if (result.valid) throw new Error('should have been invalid — wrong CA')
      log('valid', String(result.valid))
      log('error', result.error)
      pass('ca.verifyCert() — wrong CA root correctly rejected')
    } catch (err) { fail('ca.verifyCert() wrong CA', err) }

    // 16.5d expired cert should fail verifyCert()
    try {
      if (!devicePublicKey || caFormat !== 'pqcert') throw new Error('skipped — not PQCert')
      const r = await pq.ca.issue({
        subject:          'device-expire-verify-test',
        publicKey:        devicePublicKey,
        expiresInSeconds: 60,
      })
      const expiredCert = r.certificate
      log('issued cert expiresAt', new Date(expiredCert.expiresAt * 1000).toISOString())
      console.log('  ' + DIM + 'Waiting 62 seconds for certificate to expire...' + RESET)
      await sleep(62_000)
      const result = pq.ca.verifyCert(expiredCert, ROOT_CERT_JSON)
      if (result.valid) throw new Error('expired cert should fail verifyCert()')
      if (!result.error) throw new Error('missing error message')
      log('valid', String(result.valid))
      log('error', result.error)
      pass('ca.verifyCert() — expired certificate correctly rejected with CERT_EXPIRED')
      await pq.ca.revokeCert(expiredCert.id, 'expired test cert cleanup').catch(() => {})
    } catch (err) { fail('ca.verifyCert() expired cert', err) }
  } else {
    console.log('  ' + DIM + '  → ca.verifyCert() offline tests skipped (no FIPSIGN_ROOT_CERT_JSON)' + RESET)
  }

  // 16.5e ca.verifyX509Cert() offline — optional (requires FIPSIGN_ROOT_CERT_PEM)
  if (ROOT_CERT_PEM) {
    try {
      if (!issuedCert) throw new Error('skipped — ca.issue() failed')
      if (caFormat !== 'x509') throw new Error('skipped — CA is not X.509 format')
      const result = await pq.ca.verifyX509Cert(issuedCert, ROOT_CERT_PEM)
      if (!result.valid) throw new Error('verifyX509Cert returned invalid: ' + result.error)
      log('valid', String(result.valid))
      log('cert',  result.cert?.slice(0, 27) + '...')
      pass('ca.verifyX509Cert() offline — X.509 cert signature valid against root PEM')
    } catch (err) { fail('ca.verifyX509Cert() offline', err) }

    // tampered PEM should fail
    try {
      if (!issuedCert || caFormat !== 'x509') throw new Error('skipped — not X.509')
      const lines = issuedCert.split('\n')
      const contentLines = lines.filter(l => l && !l.startsWith('-----'))
      const midIdx = Math.floor(contentLines.length / 2)
      const origChar = contentLines[midIdx][4]
      const newChar  = origChar === 'A' ? 'B' : 'A'
      const tamperedLine = contentLines[midIdx].slice(0, 4) + newChar + contentLines[midIdx].slice(5)
      const tampered = issuedCert.replace(contentLines[midIdx], tamperedLine)
      const result   = await pq.ca.verifyX509Cert(tampered, ROOT_CERT_PEM)
      if (result.valid) throw new Error('should have been invalid — cert was tampered')
      log('valid', String(result.valid))
      log('error', result.error)
      pass('ca.verifyX509Cert() — tampered X.509 certificate correctly rejected')
    } catch (err) { fail('ca.verifyX509Cert() tampered cert', err) }

    // wrong root PEM should fail
    try {
      if (!issuedCert || caFormat !== 'x509') throw new Error('skipped — not X.509')
      const result = await pq.ca.verifyX509Cert(issuedCert, issuedCert)
      if (result.valid) throw new Error('should have been invalid — wrong root')
      log('valid', String(result.valid))
      log('error', result.error)
      pass('ca.verifyX509Cert() — wrong root CA correctly rejected')
    } catch (err) { fail('ca.verifyX509Cert() wrong root', err) }
  } else {
    console.log('  ' + DIM + '  → ca.verifyX509Cert() offline tests skipped (no FIPSIGN_ROOT_CERT_PEM)' + RESET)
  }

  // 16.6 ca.getCrl() — before revocation
  // The SDK normalizes getCrl() response — r.crl is always a flat CrlEntry[].
  // r.raw is the full signed list (both CA formats); its `format` says which kind of CA this is.
  let crlBefore
  try {
    const r = await pq.ca.getCrl()
    if (typeof r.generatedAt !== 'number') throw new Error('missing generatedAt')
    if (!r.caId)                           throw new Error('missing caId')
    if (!r.subject)                        throw new Error('missing subject')
    if (!Array.isArray(r.crl))             throw new Error('crl is not an array')

    if (!r.raw || !r.raw.signature) throw new Error('the signed list is missing from raw')

    log('caId',        r.caId)
    log('subject',     r.subject)
    log('crl entries', String(r.crl.length))
    log('format',      r.raw.format + ' (signed list)')
    log('signature',   r.raw.signature.slice(0, 16) + '...')

    crlBefore = r.crl
    pass('ca.getCrl() — CRL returned with correct normalized shape')
  } catch (err) { fail('ca.getCrl()', err) }

  // 16.7 ca.isCertRevoked() — before revocation
  try {
    if (!issuedCertId || !crlBefore) throw new Error('skipped — previous steps failed')
    const revoked = pq.ca.isCertRevoked(issuedCertId, crlBefore)
    if (revoked) throw new Error('cert should NOT be revoked yet')
    log('revoked', String(revoked))
    pass('ca.isCertRevoked() — cert correctly not in CRL before revocation')
  } catch (err) { fail('ca.isCertRevoked() before revocation', err) }

  // 16.8 ca.getCert() — existing cert
  try {
    if (!issuedCertId) throw new Error('skipped — ca.issue() failed')
    const r = await pq.ca.getCert(issuedCertId)
    if (!r.certificate)              throw new Error('missing certificate')
    if (!r.status)                   throw new Error('missing status')
    if (r.status.revoked)            throw new Error('cert should not be revoked yet')
    if (r.status.expired)            throw new Error('cert should not be expired')
    if (r.status.revokedAt !== null) throw new Error('revokedAt should be null')
    if (typeof r.status.expiresAt !== 'number') throw new Error('missing status.expiresAt')
    const certLabel = typeof r.certificate === 'string'
      ? r.certificate.slice(0, 27) + '...'
      : r.certificate.id
    log('certId',    certLabel)
    log('revoked',   String(r.status.revoked))
    log('expired',   String(r.status.expired))
    log('expiresAt', new Date(r.status.expiresAt * 1000).toISOString())
    pass('ca.getCert() — certificate retrieved with correct status')
  } catch (err) { fail('ca.getCert()', err) }

  // 16.9 ca.getCert() — non-existent certId returns 404
  try {
    await pq.ca.getCert('cert_nonexistent_000000000000000000000000')
    fail('ca.getCert() non-existent certId — should have thrown', new Error('did not throw'))
  } catch (err) {
    if (err instanceof PQAuthError && err.code === 'API_ERROR' && err.status === 404) {
      log('certId', 'cert_nonexistent_... → 404')
      pass('ca.getCert() — throws API_ERROR(404) for non-existent certId')
    } else {
      fail('ca.getCert() non-existent certId', err)
    }
  }

  // 16.10 ca.revokeCert()
  try {
    if (!issuedCertId) throw new Error('skipped — ca.issue() failed')
    const r = await pq.ca.revokeCert(issuedCertId, 'sdk integration test')
    if (!r.certId)               throw new Error('missing certId')
    if (!r.revokedAt)            throw new Error('missing revokedAt')
    if (r.reason !== 'sdk integration test') throw new Error('wrong reason: ' + r.reason)
    if (typeof r.usage.freeRemaining !== 'number') throw new Error('missing usage.freeRemaining')
    log('certId',    r.certId)
    log('revokedAt', new Date(r.revokedAt * 1000).toISOString())
    log('reason',    r.reason)
    pass('ca.revokeCert() — certificate revoked successfully')
  } catch (err) { fail('ca.revokeCert()', err) }

  // 16.11 ca.revokeCert() — already revoked should return 409
  try {
    if (!issuedCertId) throw new Error('skipped — ca.issue() failed')
    await pq.ca.revokeCert(issuedCertId, 'duplicate revocation')
    fail('ca.revokeCert() duplicate — should have thrown', new Error('did not throw'))
  } catch (err) {
    if (err instanceof PQAuthError && err.status === 409) {
      pass('ca.revokeCert() duplicate — correctly returns 409')
    } else {
      fail('ca.revokeCert() duplicate', err)
    }
  }

  // 16.12 ca.getCrl() — after revocation
  let crlAfter, crlAfterList
  try {
    const r = await pq.ca.getCrl()
    if (!Array.isArray(r.crl)) throw new Error('crl is not an array')

    const entry = r.crl.find(e => e.certId === issuedCertId)
    if (entry) {
      const reasonIsValid = entry.reason === null || typeof entry.reason === 'string'
      if (!reasonIsValid) throw new Error('reason must be string or null, got: ' + typeof entry.reason)
      log('reason type', entry.reason === null ? 'null' : '"' + entry.reason + '"')
    }
    log('crl entries after revocation', String(r.crl.length))
    crlAfter = r.crl
    crlAfterList = r
    pass('ca.getCrl() after revocation — CRL fetched, reason field is string or null')
  } catch (err) { fail('ca.getCrl() after revocation', err) }

  // 16.12b ca.verifyCrl() — optional (requires FIPSIGN_ROOT_CERT_JSON or FIPSIGN_ROOT_CERT_PEM, as 16.5)
  if (ROOT_CERT_JSON || ROOT_CERT_PEM) {
    try {
      if (!crlAfterList) throw new Error('skipped — previous steps failed')
      const root = crlAfterList.raw.format === 'x509' ? ROOT_CERT_PEM : ROOT_CERT_JSON
      if (!root) throw new Error('no root certificate for this kind of CA (' + crlAfterList.raw.format + ')')
      const ok = await pq.ca.verifyCrl(crlAfterList, root)
      if (!ok.valid) throw new Error('the list did not verify: ' + ok.error)
      if (Math.abs(Date.now() / 1000 - ok.generatedAt) > 120) throw new Error('generatedAt is not recent: ' + ok.generatedAt)
      const hidden = { ...crlAfterList.raw, revokedCerts: crlAfterList.raw.revokedCerts.filter(e => e.certId !== issuedCertId) }
      const bad = await pq.ca.verifyCrl(hidden, root)
      if (bad.valid) throw new Error('the same list without the revocation must not verify')
      log('generatedAt', new Date(ok.generatedAt * 1000).toISOString())
      pass('ca.verifyCrl() — the signed list verifies with the root; without the revocation it does not')
    } catch (err) { fail('ca.verifyCrl()', err) }
  } else {
    console.log('  ' + DIM + '  → ca.verifyCrl() tests skipped (no FIPSIGN_ROOT_CERT_JSON / FIPSIGN_ROOT_CERT_PEM)' + RESET)
  }

  // 16.13 ca.isCertRevoked() — after revocation
  try {
    if (!issuedCertId || !crlAfter) throw new Error('skipped — previous steps failed')
    const revoked = pq.ca.isCertRevoked(issuedCertId, crlAfter)
    if (!revoked) throw new Error('cert SHOULD be revoked now')
    log('revoked', String(revoked))
    pass('ca.isCertRevoked() — cert correctly found in CRL after revocation')
  } catch (err) { fail('ca.isCertRevoked() after revocation', err) }

  // 16.14 ca.getCert() — status after revocation
  try {
    if (!issuedCertId) throw new Error('skipped — ca.issue() failed')
    const r = await pq.ca.getCert(issuedCertId)
    if (!r.status.revoked)   throw new Error('cert should be revoked now')
    if (!r.status.revokedAt) throw new Error('revokedAt should be set')
    log('revoked',   String(r.status.revoked))
    log('revokedAt', new Date(r.status.revokedAt * 1000).toISOString())
    pass('ca.getCert() after revocation — status.revoked is true')
  } catch (err) { fail('ca.getCert() after revocation', err) }

  // ─── 17 zes.sign() / zes.verify() ────────────────────────────────────────────
  section('17 · zes.sign() / zes.verify()')
  try {
    const data = { patient: 'Jane Doe', diagnosis: 'confidential', record_id: 'MR-2026-4491' }

    const r = await pq.zes.sign(data)
    if (!r.token?.payload)    throw new Error('missing token.payload')
    if (!r.hash)              throw new Error('missing hash')
    if (r.hash.length !== 64) throw new Error('hash is ' + r.hash.length + ' chars, expected 64 (hex)')
    if (!/^[0-9a-f]{64}$/.test(r.salt ?? '')) throw new Error('missing salt')
    const decodedSub = JSON.parse(atob(r.token.payload)).sub
    if (decodedSub !== 'zes:' + r.hash) throw new Error('token sub is "' + decodedSub + '", expected "zes:' + r.hash + '"')
    log('hash', r.hash)
    log('sub',  decodedSub)
    pass('zes.sign() — hashes data locally with a salt and signs zes:<hash>')

    const v = await pq.zes.verify(r.token, data, r.salt)
    if (!v.valid)       throw new Error('valid is false')
    if (!v.dataMatches) throw new Error('dataMatches should be true for original data')
    log('valid',       String(v.valid))
    log('dataMatches', String(v.dataMatches))
    pass('zes.verify() — original data matches token hash')

    const tamperedData = { ...data, diagnosis: 'tampered' }
    const vTampered = await pq.zes.verify(r.token, tamperedData, r.salt)
    if (!vTampered.valid)      throw new Error('signature itself should still be cryptographically valid')
    if (vTampered.dataMatches) throw new Error('dataMatches should be false for tampered data')
    log('valid (tampered data)',       String(vTampered.valid))
    log('dataMatches (tampered data)', String(vTampered.dataMatches))
    pass('zes.verify() — tampered data correctly reported as not matching')

    // Misma data lógica, distinto orden de keys — debe seguir coincidiendo
    // (canonicalización recursiva y determinística, independiente del orden).
    const reordered = { record_id: data.record_id, diagnosis: data.diagnosis, patient: data.patient }
    const v2 = await pq.zes.verify(r.token, reordered, r.salt)
    if (!v2.dataMatches) throw new Error('dataMatches is false for same data with reordered keys — canonicalization is not deterministic')
    pass('zes.verify() — matches regardless of key order')

    try {
      await pq.zes.verify(r.token, data)
      throw new Error('a salted token verified without its salt')
    } catch (err) { if (err.code !== 'MISSING_SALT') throw err }
    pass('zes.verify() — a salted token without its salt throws MISSING_SALT')

    await pq.revoke(r.token, 'zes integration test cleanup')
    pass('revoke() on a zes token — works exactly like any other token, no zes-specific call needed')
  } catch (err) { fail('zes.sign()/zes.verify()', err) }

  section('18 · Mandate')

  let mandateId, mandateToken

  // 18.1 mandate.emit()
  try {
    const r = await pq.mandate.emit({
      agentId:          'agent_test_' + Date.now(),
      issuedBy:         'sdk_integration_test',
      scope:            ['read_tickets', 'send_reply'],
      budgetTotal:      3,
      expiresInSeconds: 3600,
      bearer:           true,
    })
    if (!r.mandate.id)                 throw new Error('missing mandate.id')
    if (!r.mandate.token?.payload)     throw new Error('missing mandate.token.payload')
    if (!r.mandate.token?.signature)   throw new Error('missing mandate.token.signature')
    if (r.mandate.status !== 'active') throw new Error('status is "' + r.mandate.status + '", expected "active"')
    if (r.mandate.budgetTotal !== 3)   throw new Error('budgetTotal is ' + r.mandate.budgetTotal + ', expected 3')
    if (JSON.stringify(r.mandate.scope) !== JSON.stringify(['read_tickets', 'send_reply']))
      throw new Error('scope is ' + JSON.stringify(r.mandate.scope))
    if (typeof r.usage.freeRemaining !== 'number') throw new Error('missing usage.freeRemaining')
    mandateId    = r.mandate.id
    mandateToken = r.mandate.token
    log('id',     mandateId)
    log('status', r.mandate.status)
    log('scope',  r.mandate.scope.join(', '))
    pass('mandate.emit() — mandate created with correct fields')
  } catch (err) { fail('mandate.emit()', err) }

  // 18.2 mandate.verify() — granted, in-scope action
  try {
    if (!mandateId) throw new Error('skipped — mandate.emit() failed')
    const v = await pq.mandate.verify(mandateToken, 'read_tickets', 1)
    if (v.result !== 'granted') throw new Error('result is "' + v.result + '", expected "granted" (reason: ' + v.reason + ')')
    if (v.actionMatched !== 'read_tickets') throw new Error('actionMatched is "' + v.actionMatched + '"')
    if (v.budgetRemaining !== 2) throw new Error('budgetRemaining is ' + v.budgetRemaining + ', expected 2')
    log('result',          v.result)
    log('budgetRemaining', String(v.budgetRemaining))
    pass('mandate.verify() — in-scope action granted, budget decremented correctly')
  } catch (err) { fail('mandate.verify() — granted', err) }

  // 18.3 mandate.verify() — denied, out-of-scope action (must NOT consume budget)
  try {
    if (!mandateId) throw new Error('skipped')
    const v = await pq.mandate.verify(mandateToken, 'delete_everything', 1)
    if (v.result !== 'denied') throw new Error('result is "' + v.result + '", expected "denied"')
    if (v.reason !== 'scope_not_authorized') throw new Error('reason is "' + v.reason + '", expected "scope_not_authorized"')
    if (!v.authorizedScope) throw new Error('missing authorizedScope on denial')
    log('reason',          v.reason)
    log('authorizedScope', v.authorizedScope.join(', '))
    pass('mandate.verify() — out-of-scope action denied with reason and authorizedScope')
  } catch (err) { fail('mandate.verify() — denied (scope)', err) }

  // 18.4 mandate.get() — budgetConsumed reflects ONLY the granted call, scope untouched
  try {
    if (!mandateId) throw new Error('skipped')
    const g = await pq.mandate.get(mandateId)
    if (g.mandate.budgetConsumed !== 1)
      throw new Error('budgetConsumed is ' + g.mandate.budgetConsumed + ', expected 1 — a denied verify() must never consume budget')
    if (g.mandate.budgetRemaining !== 2) throw new Error('budgetRemaining is ' + g.mandate.budgetRemaining + ', expected 2')
    if (JSON.stringify(g.mandate.scopeCurrent) !== JSON.stringify(['read_tickets', 'send_reply']))
      throw new Error('scopeCurrent should be unchanged before narrow()')
    log('budgetConsumed', String(g.mandate.budgetConsumed))
    log('status',         g.mandate.status)
    pass('mandate.get() — state reflects only the granted verify(), denial did not consume budget')
  } catch (err) { fail('mandate.get()', err) }

  // 18.5 mandate.list() — mandate appears in the project's list
  try {
    if (!mandateId) throw new Error('skipped')
    const l = await pq.mandate.list()
    const found = l.mandates.find(m => m.id === mandateId)
    if (!found) throw new Error('mandate ' + mandateId + ' not found in the first page of list() (count: ' + l.count + ')')
    log('count', String(l.count))
    pass('mandate.list() — created mandate appears in the project list')
  } catch (err) { fail('mandate.list()', err) }

  // 18.6 mandate.narrow() — shrink scope, confirm the removed action is now denied
  try {
    if (!mandateId) throw new Error('skipped')
    const p = await pq.mandate.narrow(mandateId, ['read_tickets'])
    if (JSON.stringify(p.scope) !== JSON.stringify(['read_tickets']))
      throw new Error('scope after narrow is ' + JSON.stringify(p.scope) + ', expected ["read_tickets"]')
    log('scope after narrow', p.scope.join(', '))
    pass('mandate.narrow() — scope correctly reduced')

    const vRemoved = await pq.mandate.verify(mandateToken, 'send_reply', 1)
    if (vRemoved.result !== 'denied') throw new Error('send_reply should be denied after narrow, got "' + vRemoved.result + '"')
    if (vRemoved.reason !== 'scope_not_authorized') throw new Error('reason is "' + vRemoved.reason + '"')
    pass('mandate.verify() — action removed by narrow() is correctly denied')
  } catch (err) { fail('mandate.narrow()', err) }

  // 18.7 Budget exhaustion — 2 remaining, cost=1 each, 3rd consuming call denied
  try {
    if (!mandateId) throw new Error('skipped')
    const v1 = await pq.mandate.verify(mandateToken, 'read_tickets', 1)
    if (v1.result !== 'granted' || v1.budgetRemaining !== 1)
      throw new Error('unexpected state after 1st consuming call: ' + JSON.stringify(v1))
    const v2 = await pq.mandate.verify(mandateToken, 'read_tickets', 1)
    if (v2.result !== 'granted' || v2.budgetRemaining !== 0)
      throw new Error('unexpected state after 2nd consuming call: ' + JSON.stringify(v2))
    const v3 = await pq.mandate.verify(mandateToken, 'read_tickets', 1)
    if (v3.result !== 'denied') throw new Error('3rd call should be denied — budget exhausted, got "' + v3.result + '"')
    if (v3.reason !== 'budget_exhausted') throw new Error('reason is "' + v3.reason + '", expected "budget_exhausted"')
    if (v3.budgetConsumedUnits !== 3 || v3.budgetTotalUnits !== 3)
      throw new Error('budgetConsumedUnits/budgetTotalUnits mismatch: ' + JSON.stringify(v3))
    log('budgetConsumedUnits', String(v3.budgetConsumedUnits))
    log('budgetTotalUnits',    String(v3.budgetTotalUnits))
    pass('mandate.verify() — budget correctly exhausted after 3 granted calls, 4th denied')
  } catch (err) { fail('mandate — budget exhaustion', err) }

  // 18.8 mandate.suspend() → verify() denied specifically for suspension (checked before budget on the backend)
  try {
    if (!mandateId) throw new Error('skipped')
    const p = await pq.mandate.suspend(mandateId)
    if (p.status !== 'suspended') throw new Error('status is "' + p.status + '", expected "suspended"')
    pass('mandate.suspend() — status set to suspended')

    const v = await pq.mandate.verify(mandateToken, 'read_tickets', 1)
    if (v.result !== 'denied') throw new Error('verify should be denied while suspended')
    if (v.reason !== 'mandate_suspended')
      throw new Error('reason is "' + v.reason + '", expected "mandate_suspended" — suspension must be checked before budget')
    log('reason', v.reason)
    pass('mandate.verify() — denied for suspension even with budget already exhausted (confirms check order)')
  } catch (err) { fail('mandate.suspend()', err) }

  // 18.9 mandate.suspend() — idempotent on an already-suspended mandate
  try {
    if (!mandateId) throw new Error('skipped')
    const p = await pq.mandate.suspend(mandateId)
    if (p.status !== 'suspended') throw new Error('status is "' + p.status + '", expected "suspended"')
    if (p.message !== 'Already suspended') throw new Error('missing/unexpected message: "' + p.message + '"')
    log('message', p.message)
    pass('mandate.suspend() — idempotent, second call reports "Already suspended"')
  } catch (err) { fail('mandate.suspend() — idempotent', err) }

  // 18.10 mandate.resume()
  try {
    if (!mandateId) throw new Error('skipped')
    const p = await pq.mandate.resume(mandateId)
    if (p.status !== 'active') throw new Error('status is "' + p.status + '", expected "active"')
    pass('mandate.resume() — status set back to active')
  } catch (err) { fail('mandate.resume()', err) }

  // 18.11 mandate.revoke() → verify() denied specifically for revocation
  try {
    if (!mandateId) throw new Error('skipped')
    const p = await pq.mandate.revoke(mandateId)
    if (p.status !== 'revoked') throw new Error('status is "' + p.status + '", expected "revoked"')
    pass('mandate.revoke() — status set to revoked')

    const v = await pq.mandate.verify(mandateToken, 'read_tickets', 1)
    if (v.result !== 'denied') throw new Error('verify should be denied after revoke')
    if (v.reason !== 'mandate_revoked') throw new Error('reason is "' + v.reason + '", expected "mandate_revoked"')
    log('reason', v.reason)
    pass('mandate.verify() — denied after revoke()')
  } catch (err) { fail('mandate.revoke()', err) }

  // 18.12 mandate.narrow() on a revoked mandate — revoke is irreversible, must reject
  try {
    if (!mandateId) throw new Error('skipped')
    try {
      await pq.mandate.narrow(mandateId, ['read_tickets'])
      throw new Error('narrow() should have thrown for a revoked mandate, but succeeded')
    } catch (err) {
      if (!(err instanceof PQAuthError)) throw err
      log('error', err.message)
      pass('mandate.narrow() — correctly rejected on a revoked (irreversible) mandate')
    }
  } catch (err) { fail('mandate.narrow() on revoked', err) }

  // 18.13 Regression test — invalid API key must surface a real reason, not undefined
  // (this is exactly the gap found and fixed while building mandate.verify(): generic
  // backend failures like an invalid API key don't carry a `result` field, and must be
  // normalized into { result: 'denied', reason } instead of silently dropping the message)
  try {
    const badPq = new PQAuth(clientOptions({ apiKey: 'pqa_' + '0'.repeat(64) }))
    const v = await badPq.mandate.verify(mandateToken, 'read_tickets', 1)
    if (v.result !== 'denied') throw new Error('expected "denied" for an invalid API key, got "' + v.result + '"')
    if (!v.reason) throw new Error('reason is missing/undefined — the generic-failure normalization regressed')
    log('reason', v.reason)
    pass('mandate.verify() — invalid API key surfaces a real reason, not undefined (regression test)')
  } catch (err) { fail('mandate.verify() — invalid API key', err) }

  // 18.14 mandate.get() — the id is URL-encoded, never interpreted as a path
  try {
    try {
      await pq.mandate.get('../usage')
      throw new Error('get("../usage") succeeded: the id was used as a path and reached another endpoint')
    } catch (err) {
      if (!(err instanceof PQAuthError)) throw err
      if (err.status !== 404) throw new Error('status is ' + err.status + ', expected 404')
      log('status', String(err.status))
      pass('mandate.get() — a path-like id is URL-encoded and answered 404')
    }
  } catch (err) { fail('mandate.get() — id encoding', err) }

  // 18.15 mandate.list({ limit, cursor }) — page shape and cursor
  try {
    const first = await pq.mandate.list({ limit: 1 })
    if (first.mandates.length > 1) throw new Error('limit=1 returned ' + first.mandates.length + ' mandates')
    if (first.count !== first.mandates.length) throw new Error('count is ' + first.count + ' but the page holds ' + first.mandates.length)
    if ('total' in first) throw new Error('unexpected "total" field: it was replaced by count and nextCursor')
    if (first.nextCursor !== null && typeof first.nextCursor !== 'string') throw new Error('nextCursor must be a string or null')
    log('page 1',     first.mandates.map(m => m.id).join(', ') || '(empty)')
    log('nextCursor', first.nextCursor === null ? 'null (last page)' : 'present')
    if (first.nextCursor !== null) {
      const second   = await pq.mandate.list({ limit: 1, cursor: first.nextCursor })
      const firstIds = first.mandates.map(m => m.id)
      if (second.mandates.length > 1) throw new Error('page 2 with limit=1 returned ' + second.mandates.length + ' mandates')
      if (second.mandates.some(m => firstIds.includes(m.id))) throw new Error('page 2 repeats a mandate from page 1')
    }
    pass('mandate.list({ limit, cursor }) — page shape, count and cursor')
  } catch (err) { fail('mandate.list() — pagination', err) }

  // 18.16 mandate.list() — an invalid limit or cursor is a 400
  try {
    for (const [name, options] of [['limit 0', { limit: 0 }], ['cursor "not-a-cursor"', { cursor: 'not-a-cursor' }]]) {
      try {
        await pq.mandate.list(options)
        throw new Error(name + ' should have been rejected')
      } catch (err) {
        if (!(err instanceof PQAuthError)) throw err
        if (err.status !== 400) throw new Error(name + ': status is ' + err.status + ', expected 400')
        log(name, err.message)
      }
    }
    pass('mandate.list() — invalid limit and invalid cursor rejected with 400')
  } catch (err) { fail('mandate.list() — invalid parameters', err) }

  // 18.17 Proof of possession — emit with the agent's public key (the private key stays here, with the "agent")
  let popId, popToken, agentKeys
  try {
    agentKeys = await generateAgentKeyPair()
    if (agentKeys.algorithm !== 'ML-DSA-65') throw new Error('the default algorithm is ' + agentKeys.algorithm + ', expected ML-DSA-65')
    const r = await pq.mandate.emit({
      agentId:          'agent_pop_' + Date.now(),
      issuedBy:         'sdk_integration_test',
      scope:            ['read_tickets'],
      budgetTotal:      5,
      expiresInSeconds: 3600,
      agentPublicKey:   agentKeys.publicKey,
    })
    if (r.mandate.requiresAgentSignature !== true) throw new Error('requiresAgentSignature is ' + r.mandate.requiresAgentSignature + ', expected true')
    popId    = r.mandate.id
    popToken = r.mandate.token
    log('id', popId)
    pass('mandate.emit({ agentPublicKey }) — the mandate requires the agent signature')
  } catch (err) { fail('mandate.emit() — proof of possession', err) }

  // 18.18 verify without the agent's signature is denied (and free)
  try {
    if (!popId) throw new Error('skipped — the PoP mandate was not created')
    const v = await pq.mandate.verify(popToken, 'read_tickets', 1)
    if (v.result !== 'denied') throw new Error('result is "' + v.result + '", expected "denied"')
    if (v.reason !== 'agent_signature_required') throw new Error('reason is "' + v.reason + '", expected "agent_signature_required"')
    log('reason', v.reason)
    pass('mandate.verify() — denied without the agent signature')
  } catch (err) { fail('mandate.verify() — PoP, no signature', err) }

  // 18.19 verify with the signature made by signAgentCall() is granted (it accepts the mandate token)
  let popSignature
  try {
    if (!popId) throw new Error('skipped')
    popSignature = await signAgentCall({ mandate: popToken, action: 'read_tickets', cost: 1, secretKey: agentKeys.secretKey, algorithm: agentKeys.algorithm })
    const v = await pq.mandate.verify(popToken, 'read_tickets', 1, { agentSignature: popSignature })
    if (v.result !== 'granted') throw new Error('result is "' + v.result + '", expected "granted" (reason: ' + v.reason + ')')
    if (v.budgetRemaining !== 4) throw new Error('budgetRemaining is ' + v.budgetRemaining + ', expected 4')
    log('budgetRemaining', String(v.budgetRemaining))
    pass('mandate.verify({ agentSignature }) — granted with a signature from signAgentCall()')
  } catch (err) { fail('mandate.verify() — PoP, with signature', err) }

  // 18.20 the same signature cannot be used twice
  try {
    if (!popSignature) throw new Error('skipped')
    const v = await pq.mandate.verify(popToken, 'read_tickets', 1, { agentSignature: popSignature })
    if (v.result !== 'denied') throw new Error('result is "' + v.result + '", expected "denied"')
    if (v.reason !== 'agent_signature_replayed') throw new Error('reason is "' + v.reason + '", expected "agent_signature_replayed"')
    log('reason', v.reason)
    pass('mandate.verify() — the same agent signature is rejected the second time')
  } catch (err) { fail('mandate.verify() — PoP, replay', err) }

  // 18.21 a signature made for another cost is a mismatch
  try {
    if (!popId) throw new Error('skipped')
    const sig = await signAgentCall({ mandate: popId, action: 'read_tickets', cost: 2, secretKey: agentKeys.secretKey, algorithm: agentKeys.algorithm })
    const v = await pq.mandate.verify(popToken, 'read_tickets', 1, { agentSignature: sig })
    if (v.result !== 'denied') throw new Error('result is "' + v.result + '", expected "denied"')
    if (v.reason !== 'agent_signature_mismatch') throw new Error('reason is "' + v.reason + '", expected "agent_signature_mismatch"')
    log('reason', v.reason)
    pass('mandate.verify() — a signature made for another cost is denied')
  } catch (err) { fail('mandate.verify() — PoP, cost mismatch', err) }

  // 18.22 mandate.get() tells which mandates need the agent signature
  try {
    if (!popId || !mandateId) throw new Error('skipped')
    const withKey    = await pq.mandate.get(popId)
    const withoutKey = await pq.mandate.get(mandateId)
    if (withKey.mandate.requiresAgentSignature !== true) throw new Error('PoP mandate: requiresAgentSignature is ' + withKey.mandate.requiresAgentSignature)
    if (withoutKey.mandate.requiresAgentSignature !== false) throw new Error('plain mandate: requiresAgentSignature is ' + withoutKey.mandate.requiresAgentSignature)
    pass('mandate.get() — requiresAgentSignature is true with agentPublicKey, false without')
  } catch (err) { fail('mandate.get() — requiresAgentSignature', err) }

  // 18.23 signAgentCall() — id or token give the same subject; bad arguments fail locally
  try {
    if (!popId) throw new Error('skipped')
    const decode    = t => JSON.parse(new TextDecoder().decode(fromBase64(t.payload)))
    const fromId    = decode(await signAgentCall({ mandate: popId,    action: ' read_tickets ', cost: 1, secretKey: agentKeys.secretKey, algorithm: agentKeys.algorithm }))
    const fromToken = decode(await signAgentCall({ mandate: popToken, action: 'read_tickets',   cost: 1, secretKey: agentKeys.secretKey, algorithm: agentKeys.algorithm }))
    if (fromId.sub !== popId || fromToken.sub !== popId) throw new Error('sub is "' + fromId.sub + '" / "' + fromToken.sub + '", expected ' + popId)
    if (fromId.action !== 'read_tickets') throw new Error('the action was not trimmed: "' + fromId.action + '"')
    if (!(fromId.exp > fromId.iat)) throw new Error('exp must be after iat')
    const bad = [
      ['cost -1',               { cost: -1 },                       'INVALID_ARGUMENT'],
      ['cost 1.5',              { cost: 1.5 },                      'INVALID_ARGUMENT'],
      ['blank action',          { action: '   ' },                  'INVALID_ARGUMENT'],
      ['expiresInSeconds 0',    { expiresInSeconds: 0 },            'INVALID_ARGUMENT'],
      ['missing algorithm',     { algorithm: undefined },           'INVALID_ARGUMENT'],
      ['secretKey not base64',  { secretKey: 'not base64 !!!' },    'INVALID_SECRET_KEY'],
    ]
    for (const [name, override, code] of bad) {
      let caught = null
      try { await signAgentCall({ mandate: popId, action: 'read_tickets', cost: 1, secretKey: agentKeys.secretKey, algorithm: agentKeys.algorithm, ...override }) } catch (err) { caught = err }
      if (!(caught instanceof PQAuthError)) throw new Error(name + ': expected a PQAuthError, got ' + caught)
      if (caught.code !== code) throw new Error(name + ': code is "' + caught.code + '", expected "' + code + '"')
    }
    log('checked', bad.map(b => b[0]).join(', '))
    pass('signAgentCall() — id or token give the same subject; invalid arguments are rejected locally')
  } catch (err) { fail('signAgentCall()', err) }

  // 18.24 mandate.listAll() — follows nextCursor across pages (limit 1) and stops cleanly
  try {
    if (!popId || !mandateId) throw new Error('skipped')
    const ids = []
    for await (const m of pq.mandate.listAll({ limit: 1 })) {
      ids.push(m.id)
      if ((ids.includes(popId) && ids.includes(mandateId)) || ids.length >= 50) break
    }
    if (!ids.includes(popId) || !ids.includes(mandateId)) throw new Error('listAll() did not reach both mandates of this run in ' + ids.length + ' items')
    if (new Set(ids).size !== ids.length) throw new Error('listAll() returned a mandate twice')
    log('items read', String(ids.length))
    pass('mandate.listAll() — iterates page by page and can be stopped with break')
  } catch (err) { fail('mandate.listAll()', err) }

  // 18.25 revoke the PoP mandate (cleanup)
  try {
    if (!popId) throw new Error('skipped')
    const p = await pq.mandate.revoke(popId)
    if (p.status !== 'revoked') throw new Error('status is "' + p.status + '", expected "revoked"')
    pass('mandate.revoke() — PoP mandate revoked')
  } catch (err) { fail('mandate.revoke() — PoP mandate', err) }

  // 18.26 generateAgentKeyPair() — the three variants, their sizes, the default and invalid names (local, free)
  try {
    const sizes = { 'ML-DSA-44': [1312, 32], 'ML-DSA-65': [1952, 32], 'ML-DSA-87': [2592, 32] }
    for (const [alg, [pub, sec]] of Object.entries(sizes)) {
      const k = await generateAgentKeyPair({ algorithm: alg })
      if (k.algorithm !== alg) throw new Error(alg + ': the algorithm field is ' + k.algorithm)
      const pubLen = fromBase64(k.publicKey).length
      const secLen = fromBase64(k.secretKey).length
      if (pubLen !== pub) throw new Error(alg + ': public key is ' + pubLen + ' bytes, expected ' + pub)
      if (secLen !== sec) throw new Error(alg + ': secret key is ' + secLen + ' bytes, expected ' + sec)
    }
    const dflt = await generateAgentKeyPair()
    if (dflt.algorithm !== 'ML-DSA-65') throw new Error('the default algorithm is ' + dflt.algorithm)
    let caught = null
    try { await generateAgentKeyPair({ algorithm: 'ML-DSA-99' }) } catch (err) { caught = err }
    if (!(caught instanceof PQAuthError) || caught.code !== 'UNSUPPORTED_ALGORITHM') throw new Error('unknown algorithm: expected UNSUPPORTED_ALGORITHM, got ' + (caught && caught.code))
    log('variants', Object.keys(sizes).join(', '))
    pass('generateAgentKeyPair() — the three variants have the right sizes, 65 is the default and unknown names are rejected')
  } catch (err) { fail('generateAgentKeyPair()', err) }

  // 18.27 Agents with ML-DSA-44 and ML-DSA-87 keys — signAgentCall signs with their variant, verify() grants
  const variantIds = []
  try {
    for (const alg of ['ML-DSA-44', 'ML-DSA-87']) {
      const keys = await generateAgentKeyPair({ algorithm: alg })
      const r = await pq.mandate.emit({
        agentId:          'agent_' + alg.slice(-2) + '_' + Date.now(),
        issuedBy:         'sdk_integration_test',
        scope:            ['read_tickets'],
        budgetTotal:      5,
        expiresInSeconds: 3600,
        agentPublicKey:   keys.publicKey,
      })
      variantIds.push(r.mandate.id)
      const sig = await signAgentCall({ mandate: r.mandate.token, action: 'read_tickets', cost: 1, secretKey: keys.secretKey, algorithm: keys.algorithm })
      if (sig.algorithm !== alg) throw new Error(alg + ': the signature is labelled ' + sig.algorithm)
      const v = await pq.mandate.verify(r.mandate.token, 'read_tickets', 1, { agentSignature: sig })
      if (v.result !== 'granted') throw new Error(alg + ': result is "' + v.result + '", expected "granted" (reason: ' + v.reason + ')')
      log(alg, 'granted, budgetRemaining ' + v.budgetRemaining)
    }
    pass('mandate with an ML-DSA-44 and an ML-DSA-87 agent — signAgentCall signs with each and verify() grants')
  } catch (err) { fail('mandate — agent keys of other ML-DSA variants', err) }
  for (const id of variantIds) { try { await pq.mandate.revoke(id) } catch { /* cleanup only */ } }

  // 18.28 signAgentCall() — what it needs from a key is checked before anything is sent
  try {
    const { ml_dsa87 } = await import('@noble/post-quantum/ml-dsa.js')
    const k87   = await generateAgentKeyPair({ algorithm: 'ML-DSA-87' })
    // The form handed out until 0.38.0: the whole key.
    const whole = Buffer.from(ml_dsa87.keygen(fromBase64(k87.secretKey)).secretKey).toString('base64')
    const cases = [
      ['a seed without algorithm',     { secretKey: k87.secretKey },                        'INVALID_ARGUMENT'],
      ['an old 87 key with 65',        { secretKey: whole, algorithm: 'ML-DSA-65' },        'INVALID_SECRET_KEY'],
      ['a key of no known size',       { secretKey: Buffer.alloc(48).toString('base64') },  'INVALID_SECRET_KEY'],
      ['unknown algorithm name',       { secretKey: k87.secretKey, algorithm: 'ML-DSA-99' }, 'UNSUPPORTED_ALGORITHM'],
    ]
    for (const [name, override, code] of cases) {
      let caught = null
      try { await signAgentCall({ mandate: 'mdt_local_check', action: 'read_tickets', cost: 1, ...override }) } catch (err) { caught = err }
      if (!(caught instanceof PQAuthError)) throw new Error(name + ': expected a PQAuthError, got ' + caught)
      if (caught.code !== code) throw new Error(name + ': code is "' + caught.code + '", expected "' + code + '"')
    }
    for (const [name, secretKey, algorithm] of [['a seed', k87.secretKey, 'ML-DSA-87'], ['an old key', whole, undefined]]) {
      const ok = await signAgentCall({ mandate: 'mdt_local_check', action: 'read_tickets', cost: 1, secretKey, algorithm })
      if (ok.algorithm !== 'ML-DSA-87') throw new Error(name + ' was not accepted: ' + ok.algorithm)
    }
    log('checked', cases.map(c => c[0]).join(', '))
    pass('signAgentCall() — takes a seed with its algorithm and an old whole key alone, and refuses the rest locally')
  } catch (err) { fail('signAgentCall() — local checks of the key', err) }

  // 18.29 The CA only takes ML-DSA-65: a key of another variant is refused with 400 (before anything is issued or charged)
  try {
    const k44 = await generateAgentKeyPair({ algorithm: 'ML-DSA-44' })
    let caught = null
    try {
      await pq.ca.issue({ subject: 'device-wrong-variant-test', publicKey: k44.publicKey, expiresInSeconds: 3600 })
    } catch (err) { caught = err }
    if (caught === null) throw new Error('ca.issue() accepted an ML-DSA-44 public key')
    if (!(caught instanceof PQAuthError) || caught.status !== 400) throw new Error('expected API_ERROR(400), got ' + caught)
    log('message', caught.message)
    pass('ca.issue() — an ML-DSA-44 public key is refused with 400 (the CA only takes ML-DSA-65)')
  } catch (err) { fail('ca.issue() — key of another variant', err) }

  // ─── 19 Local verify — Mandate tokens and non-ASCII claims ──────────────────
  section('19 · verify() local — Mandate tokens and non-ASCII claims')

  try {
    if (!mandateToken) throw new Error('skipped — section 18 did not produce a mandate token')
    const local = await pqLocal.verify(mandateToken)
    if (local.valid) throw new Error('a Mandate token verified as a normal token (local)')
    if (!/Mandate token/.test(local.error ?? '')) throw new Error('unexpected local error: ' + local.error)
    if (local.local !== true) throw new Error('local should be true')
    const remote = await pq.verify(mandateToken)
    if (remote.valid) throw new Error('a Mandate token verified as a normal token (remote)')
    log('local error',  local.error)
    log('remote error', remote.error)
    pass('verify() — a Mandate token is rejected, locally and remotely')
  } catch (err) { fail('verify() — Mandate token', err) }

  try {
    const name = 'José Ñandú'
    const city = 'Córdoba €'
    const { token } = await pq.sign({ sub: 'user_utf8', name, city })
    const r = await pqLocal.verify(token)
    if (!r.valid) throw new Error('valid is false: ' + r.error)
    if (r.payload.name !== name || r.payload.city !== city) throw new Error('claims came back as ' + JSON.stringify([r.payload.name, r.payload.city]))
    log('name', r.payload.name)
    log('city', r.payload.city)
    pass('verify() local — non-ASCII claims come back intact (UTF-8)')
  } catch (err) { fail('verify() local — non-ASCII claims', err) }

  // ─── 20 A failed check is not a rejected token ──────────────────────────────
  section('20 · verify() / PQAuthError — a failed check is not a rejected token')

  try {
    const { token } = await pq.sign({ sub: 'failure_test', expiresInSeconds: 3600 })
    const r = await pq.verify({ ...token, payload: 'TAMPERED_PAYLOAD' })
    if (r.valid) throw new Error('a tampered token was accepted')
    if (r.failure !== 'rejected') throw new Error('failure is ' + JSON.stringify(r.failure) + ', expected "rejected"')
    if (r.retryAfter !== undefined) throw new Error('retryAfter is set on a rejection')
    log('error', r.error)
    pass('verify() — a tampered token is failure "rejected"')
  } catch (err) { fail('verify() — a tampered token is failure "rejected"', err) }

  // A stub FIPSign on localhost answers with exactly the replies we need (no tokens spent, no waiting).
  let reply = { status: 200, headers: {}, body: { success: true, valid: true, payload: { sub: 'u', iat: 1, exp: 9999999999 } } }
  const stub = createServer((req, res) => {
    req.resume()
    req.on('end', () => {
      res.writeHead(reply.status, { 'Content-Type': 'application/json', ...reply.headers })
      res.end(JSON.stringify(reply.body))
    })
  })
  await new Promise(resolve => stub.listen(0, resolve))
  const stubUrl = 'http://localhost:' + stub.address().port
  const pqStub  = new PQAuth({ apiKey: 'pqa_' + 'a'.repeat(64), baseUrl: stubUrl, timeout: 2000 })
  const someToken = { payload: 'eyJ4IjoxfQ==', signature: 'AAAA', algorithm: 'ML-DSA-65', issuedAt: 1 }
  const RATE  = { success: false, error: 'Rate limit exceeded. Maximum 300 requests per minute per API key.', code: 'rate_limited' }
  const QUOTA = { success: false, error: 'Token limit reached.', code: 'token_quota_exhausted' }

  try {
    const cases = [
      ['401 valid:false (revoked)',       401, {},                   { success: false, valid: false, error: 'Token has been revoked' }, 'rejected',        undefined],
      ['400 malformed token',             400, {},                   { success: false, error: 'Invalid token format' },                  'rejected',        undefined],
      ['429 rate_limited + Retry-After 7', 429, { 'Retry-After': '7' }, RATE,                                                            'rate_limited',    7],
      ['429 token_quota_exhausted',       429, {},                   QUOTA,                                                            'quota_exhausted', undefined],
      ['401 invalid API key (no "valid")', 401, {},                  { success: false, error: 'API key required or invalid.' },        'unavailable',     undefined],
      ['500 server error',                500, {},                   { success: false, error: 'Internal server error' },               'unavailable',     undefined],
    ]
    for (const [label, status, headers, body, failure, retryAfter] of cases) {
      reply = { status, headers, body }
      const r = await pqStub.verify(someToken)
      if (r.valid !== false || r.failure !== failure || r.retryAfter !== retryAfter) {
        throw new Error(label + ' → valid=' + r.valid + ' failure=' + r.failure + ' retryAfter=' + r.retryAfter + ', expected ' + failure + ' / ' + retryAfter)
      }
      log(label, failure + (retryAfter === undefined ? '' : ' (retryAfter ' + retryAfter + ')'))
    }
    pass('verify() — rejected / rate_limited / quota_exhausted / unavailable are told apart')
  } catch (err) { fail('verify() — failure kinds', err) }

  try {
    reply = { status: 429, headers: { 'Retry-After': '7' }, body: RATE }
    let e1; try { await pqStub.sign({ sub: 'x' }) } catch (e) { e1 = e }
    if (!(e1 instanceof PQAuthError)) throw new Error('sign() did not throw a PQAuthError')
    if (e1.code !== 'API_ERROR' || e1.status !== 429 || e1.serverCode !== 'rate_limited' || e1.retryAfter !== 7) {
      throw new Error('rate limit error is ' + JSON.stringify({ code: e1.code, status: e1.status, serverCode: e1.serverCode, retryAfter: e1.retryAfter }))
    }
    reply = { status: 429, headers: {}, body: QUOTA }
    let e2; try { await pqStub.sign({ sub: 'x' }) } catch (e) { e2 = e }
    if (e2?.serverCode !== 'token_quota_exhausted' || e2.retryAfter !== undefined) throw new Error('quota error is ' + JSON.stringify({ serverCode: e2?.serverCode, retryAfter: e2?.retryAfter }))
    pass('PQAuthError — serverCode and retryAfter tell a rate limit from an exhausted quota')
  } catch (err) { fail('PQAuthError — serverCode and retryAfter', err) }

  try {
    reply = { status: 429, headers: { 'Retry-After': '7' }, body: RATE }
    const z = await pqStub.zes.verify(someToken, { a: 1 })
    if (z.valid !== false || z.dataMatches !== false || z.failure !== 'rate_limited' || z.retryAfter !== 7) {
      throw new Error('zes.verify() answered ' + JSON.stringify({ valid: z.valid, dataMatches: z.dataMatches, failure: z.failure, retryAfter: z.retryAfter }))
    }
    pass('zes.verify() — carries failure and retryAfter')
  } catch (err) { fail('zes.verify() — failure and retryAfter', err) }

  try {
    const call = async () => {
      const out = {}
      const res = { status(c) { out.status = c; return res }, json(b) { out.body = b }, setHeader(k, v) { out.header = [k, v] } }
      await pqStub.middleware()({ headers: { authorization: 'Bearer ' + Buffer.from(JSON.stringify(someToken)).toString('base64') } }, res, () => { out.next = true })
      return out
    }
    reply = { status: 401, headers: {}, body: { success: false, valid: false, error: 'Token has been revoked' } }
    const rejected = await call()
    if (rejected.status !== 401 || rejected.body.error !== 'Token has been revoked') throw new Error('a refused token did not give 401: ' + JSON.stringify(rejected))
    reply = { status: 429, headers: { 'Retry-After': '7' }, body: RATE }
    const limited = await call()
    if (limited.status !== 503 || limited.header?.join('=') !== 'Retry-After=7' || limited.body.error !== 'Authentication service temporarily unavailable') {
      throw new Error('a rate limit did not give 503 + Retry-After: ' + JSON.stringify(limited))
    }
    reply = { status: 500, headers: {}, body: { success: false, error: 'Internal server error' } }
    const down = await call()
    if (down.status !== 503 || down.header !== undefined) throw new Error('a server error did not give a plain 503: ' + JSON.stringify(down))
    pass('middleware() — 401 only for a refused token, 503 when FIPSign could not check')
  } catch (err) { fail('middleware() — 401 vs 503', err) }

  try {
    const { mandate } = await pq.mandate.emit({ agentId: 'failure_test', issuedBy: 'test-sdk', scope: ['read'], budgetTotal: 1, expiresInSeconds: 600, bearer: true })
    const m = await pq.verify(mandate.token)
    if (m.valid || m.failure !== 'rejected') throw new Error('a Mandate token on verify() gave failure ' + m.failure)
    pass('verify() — a Mandate token is failure "rejected"')
  } catch (err) { fail('verify() — a Mandate token is "rejected"', err) }

  stub.close()

  // ─── Summary ─────────────────────────────────────────────────────────────────
  const total = passed + failed
  console.log('\n' + '─'.repeat(48))
  console.log(BOLD + 'Results: ' + passed + '/' + total + ' passed' + RESET)
  if (failed === 0) {
    console.log(GREEN + BOLD + 'All tests passed. SDK is working correctly.' + RESET + '\n')
  } else {
    console.log(RED + BOLD + failed + ' test(s) failed. See above for details.' + RESET + '\n')
    process.exit(1)
  }
}

run().catch(err => {
  console.error('\n' + RED + 'Unexpected error:' + RESET, err)
  process.exit(1)
})
