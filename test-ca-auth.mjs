#!/usr/bin/env node
/**
 * ca.authenticate() - is whoever presented this certificate its holder, and is the certificate still good?
 *
 * Offline: no API key, no network, no tokens. A stub FIPSign on localhost serves the revocation list.
 *
 * Usage:  npm run build && node test-ca-auth.mjs
 *
 * test-ca-auth-fixtures.json holds certificates and lists issued by FIPSign (a test CA, with the test devices' private
 * keys), for PQCert and X.509. `expired` was issued for 60 seconds.
 */
import { createServer } from 'node:http'
import { readFileSync } from 'node:fs'
import { PQAuth, createChallenge, signChallenge, generateKeyPair } from 'fipsign-sdk'
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'

const GREEN = '\x1b[32m', RED = '\x1b[31m', BOLD = '\x1b[1m', RESET = '\x1b[0m'
let passed = 0, failed = 0
const check = (name, cond, why = '') => {
  if (cond) { passed++; console.log(GREEN + 'PASS' + RESET + '  ' + name) }
  else { failed++; console.log(RED + 'FAIL' + RESET + '  ' + name + (why ? '\n        ' + why : '')) }
}

const FX = JSON.parse(readFileSync(new URL('./test-ca-auth-fixtures.json', import.meta.url), 'utf8'))
const clone = x => JSON.parse(JSON.stringify(x))
const b64 = u8 => Buffer.from(u8).toString('base64')
const unb64 = s => new Uint8Array(Buffer.from(s, 'base64'))
const now = () => Math.floor(Date.now() / 1000)

// A serializer written for this test, apart from the SDK's: keys sorted at every level, arrays keep their order.
const ser = v => Array.isArray(v) ? '[' + v.map(ser).join(',') + ']'
  : (v !== null && typeof v === 'object') ? '{' + Object.keys(v).sort().map(k => JSON.stringify(k) + ':' + ser(v[k])).join(',') + '}'
  : JSON.stringify(v)

// ─── A stub FIPSign ──────────────────────────────────────────────────────────

let answer = {}, status = 200, requests = 0
let route = null            // answers by address, when a test needs more than one list
const asked = []
const stub = createServer((req, res) => {
  requests++
  asked.push(req.url)
  req.resume()
  req.on('end', () => {
    const reply = route ? route(new URL(req.url, 'http://stub')) : { status, body: answer }
    res.statusCode = reply.status; res.setHeader('content-type', 'application/json'); res.end(JSON.stringify(reply.body))
  })
})
await new Promise(r => stub.listen(0, '127.0.0.1', r))
const client = () => new PQAuth({ apiKey: 'pqa_' + '0'.repeat(64), baseUrl: `http://127.0.0.1:${stub.address().port}` })
const pq = client()

const AUDIENCE = 'doors.example.com'
const LONG = 100 * 365 * 24 * 3600   // the lists of the fixtures were signed when they were captured

// One attempt: a new challenge, answered by `device` (with `key`, when it is not its own).
function attempt(f, device, overrides = {}, key = device.secretKey) {
  const challenge = createChallenge()
  const signature = signChallenge({ certificate: device.certificate, secretKey: key, challenge, audience: AUDIENCE })
  return { certificate: device.certificate, rootCertificate: f.root, challenge, audience: AUDIENCE, signature, crl: f.crl, maxCrlAgeSeconds: LONG, ...overrides }
}
const refused = async (name, options, code, target = pq) => {
  const r = await target.ca.authenticate(options)
  check(name, r.valid === false && r.code === code, JSON.stringify(r).slice(0, 300))
}

check('createChallenge(): 32 random bytes in hex', /^[0-9a-f]{64}$/.test(createChallenge()) && createChallenge() !== createChallenge())

for (const format of ['pqcert', 'x509']) {
  const f = FX[format]
  console.log(BOLD + `\n${format}` + RESET)

  const options = attempt(f, f.good)
  const who = await pq.ca.authenticate(options)
  check('the holder of a certificate of this CA is recognized', who.valid === true, JSON.stringify(who).slice(0, 300))
  check('and it says who it is', who.subject === 'door-17' && who.certId === f.good.certId && who.publicKey === f.good.publicKey && who.expiresAt > now())
  if (format === 'pqcert') check('with the meta of the certificate', who.meta?.floor === 3 && who.meta?.site === 'Córdoba 🏭')
  check('what is signed: type, certId, audience and challenge', ml_dsa65.verify(unb64(options.signature),
    new TextEncoder().encode(ser({ type: 'fipsign-cert-auth', certId: f.good.certId, audience: AUDIENCE, challenge: options.challenge })), unb64(f.good.publicKey)))
  check('a private key given as its 32-byte seed works', (await pq.ca.authenticate(attempt(f, f.seeded))).valid === true)

  // Answers signed beforehand by each SDK for the same device: what one signs, the other recognizes.
  for (const [sdkName, answered] of Object.entries(f.answers)) {
    const r = await pq.ca.authenticate({ ...attempt(f, f.seeded), ...answered })
    check(`the answer of a device that runs the ${sdkName} SDK is recognized`, r.valid === true && r.subject === 'door-19', JSON.stringify(r).slice(0, 200))
  }
  await refused('a revoked certificate', attempt(f, f.revoked), 'CERT_REVOKED')
  await refused('the answer to another challenge', attempt(f, f.good, { challenge: createChallenge() }), 'INVALID_SIGNATURE')
  await refused('the answer given to another service', attempt(f, f.good, { audience: 'other.example.com' }), 'INVALID_SIGNATURE')
  await refused('a certificate presented by someone without its key', attempt(f, f.good, {}, f.revoked.secretKey), 'INVALID_SIGNATURE')
  await refused('a signature that is not one', attempt(f, f.good, { signature: 'not-base64 !!' }), 'INVALID_SIGNATURE')
  await refused('a certificate of another CA', attempt(f, f.stranger), 'INVALID_CERT')
  await refused('the wrong root', attempt(f, f.good, { rootCertificate: f.otherRoot }), 'INVALID_CERT')
  await refused('the root presented as a device certificate', { ...attempt(f, f.good), certificate: f.root }, 'INVALID_CERT')

  let altered
  if (format === 'pqcert') {
    altered = { ...f.good.certificate, subject: 'door-1' }
  } else {
    const der = unb64(f.good.certificate.replace(/-----[^-]+-----|\s/g, ''))
    const at = Buffer.from(der).indexOf('door-17')
    der[at + 6] = '1'.charCodeAt(0)
    altered = `-----BEGIN CERTIFICATE-----\n${b64(der)}\n-----END CERTIFICATE-----\n`
  }
  await refused('an altered certificate', { ...attempt(f, f.good), certificate: altered }, 'INVALID_CERT')
  await refused('something that is not a certificate', { ...attempt(f, f.good), certificate: format === 'x509' ? 'hello' : { hello: 1 } }, 'INVALID_CERT')

  if (f.expired.expiresAt < now()) await refused('an expired certificate', attempt(f, f.expired), 'CERT_EXPIRED')
  else check('an expired certificate (the fixtures are less than 60 s old: run again)', false)

  await refused('a revocation list of another CA', attempt(f, f.good, { crl: f.otherCrl }), 'INVALID_CRL')
  await refused('a list with a revocation removed', attempt(f, f.revoked, { crl: { ...clone(f.crl), revokedCerts: [] } }), 'INVALID_CRL')
  await refused('a list older than accepted', attempt(f, f.good, { maxCrlAgeSeconds: 360 }), 'CRL_TOO_OLD')
  await refused('an old list that names the certificate: revoked, however old', attempt(f, f.revoked, { maxCrlAgeSeconds: 360 }), 'CERT_REVOKED')
  for (const [what, maxCrlAgeSeconds] of [['under 360', 359], ['negative', -1], ['not a number', NaN], ['a string', '3600']]) {
    await refused(`a maxCrlAgeSeconds ${what}`, attempt(f, f.good, { maxCrlAgeSeconds }), 'INVALID_ARGUMENT')
  }

  await refused('no challenge', attempt(f, f.good, { challenge: '' }), 'INVALID_ARGUMENT')
  await refused('no audience', attempt(f, f.good, { audience: undefined }), 'INVALID_ARGUMENT')
  await refused('no signature', attempt(f, f.good, { signature: undefined }), 'INVALID_ARGUMENT')
  await refused('no root', attempt(f, f.good, { rootCertificate: undefined }), 'INVALID_ARGUMENT')

  const list = { caId: f.crl.caId, crl: f.crl.revokedCerts }
  check('isCertRevoked(): the certificate itself, or its certId',
    pq.ca.isCertRevoked(f.revoked.certificate, list.crl) === true && pq.ca.isCertRevoked(f.revoked.certId, list.crl) === true &&
    pq.ca.isCertRevoked(f.good.certificate, list.crl) === false && pq.ca.isCertRevoked(f.good.certId, list.crl) === false)

  const verified = format === 'pqcert' ? pq.ca.verifyCert(f.good.certificate, f.root) : await pq.ca.verifyX509Cert(f.good.certificate, f.root)
  check('verifying the certificate alone also says who it belongs to',
    verified.valid === true && verified.subject === 'door-17' && verified.certId === f.good.certId && verified.publicKey === f.good.publicKey && verified.expiresAt > now(), JSON.stringify(verified).slice(0, 200))

  status = 200; answer = { success: true, crl: f.crl }
  const fetched = await client().ca.authenticate({ ...attempt(f, f.revoked), crl: undefined })
  check('without `crl` the SDK asks FIPSign for the list', fetched.valid === false && fetched.code === 'CERT_REVOKED', JSON.stringify(fetched))
  const result = await client().ca.getCrl()
  check('a getCrl() result can be passed as `crl`', (await pq.ca.authenticate(attempt(f, f.good, { crl: result }))).valid === true)
  check('and still verifies with verifyCrl()', (await pq.ca.verifyCrl(result, f.root)).valid === true)

  if (format === 'x509') {
    // Issued before the serial number was the identifier: the list has the certId it was given then, and its serial.
    const entry = f.crl.revokedCerts.find(e => e.certId === f.legacy.certId)
    check('fixture: the certId of the old certificate is not its serial', !!entry?.serial && entry.certId !== `cert_${entry.serial}`)
    await refused('an old certificate is found revoked by its serial number', attempt(f, f.legacy), 'CERT_REVOKED')
    check('also by isCertRevoked()', pq.ca.isCertRevoked(f.legacy.certificate, f.crl.revokedCerts) === true)
    await refused('a root that is not a certificate', attempt(f, f.good, { rootCertificate: 'hello' }), 'INVALID_ARGUMENT')
    const rootAsDevice = await pq.ca.verifyX509Cert(f.root, f.root)
    check('verifyX509Cert() refuses a CA certificate as a device certificate', rootAsDevice.valid === false)
    const realNow = Date.now
    Date.now = () => realNow() - 3 * 365 * 24 * 3600 * 1000
    await refused('a certificate that is not valid yet', attempt(f, f.good), 'CERT_NOT_YET_VALID')
    Date.now = realNow
  }
}

// ─── Things that need a CA made here ─────────────────────────────────────────

console.log(BOLD + '\nthe revocation list the SDK keeps' + RESET)

const ca = ml_dsa65.keygen(crypto.getRandomValues(new Uint8Array(32)))
const sign = object => ({ ...object, signature: b64(ml_dsa65.sign(new TextEncoder().encode(ser(object)), ca.secretKey)) })
const root = sign({ type: 'CA_ROOT', id: 'ca_test', subject: 'Test CA', publicKey: b64(ca.publicKey), issuedAt: 1, expiresAt: now() + 3600, algorithm: 'ML-DSA-65', standard: 'NIST FIPS 204' })
const keys = await generateKeyPair()
const certificate = sign({ type: 'CA_CERT', id: 'cert_test', caId: 'ca_test', subject: 'door-1', publicKey: keys.publicKey, issuedAt: now(), expiresAt: now() + 3600, algorithm: 'ML-DSA-65', standard: 'NIST FIPS 204' })
const listOf = (revoked, at = now()) => ({ success: true, crl: sign({ caId: 'ca_test', subject: 'Test CA', format: 'pqcert', algorithm: 'ML-DSA-65', generatedAt: at, revokedCerts: revoked }) })
const f = { root, crl: undefined }
const device = { certificate, secretKey: keys.secretKey }
const live = overrides => attempt(f, device, { maxCrlAgeSeconds: undefined, ...overrides })

const realNow = Date.now
const later = seconds => { Date.now = () => realNow() + seconds * 1000 }

let sdk = client()
status = 200; answer = listOf([]); requests = 0
const many = await Promise.all([1, 2, 3, 4, 5].map(() => sdk.ca.authenticate(live())))
check('several attempts at once share one request for the list', many.every(r => r.valid) && requests === 1, `${requests} requests`)
await sdk.ca.authenticate(live())
check('the list is kept', requests === 1)

answer = listOf([{ certId: 'cert_test', revokedAt: now(), reason: 'stolen' }])
later(301)
await refused('a revocation is seen once the list is renewed (5 minutes)', live(), 'CERT_REVOKED', sdk)
check('which asked again', requests === 2)
Date.now = realNow

sdk = client()
status = 200; answer = listOf([])
await sdk.ca.authenticate(live())
status = 500; answer = { success: false, error: 'boom' }
later(400)
check('if the list cannot be renewed, the one it has serves while it is young enough', (await sdk.ca.authenticate(live())).valid === true)
later(3700)
// the certificate of this CA is past its hour by then: a longer one
const lasting = { ...certificate, expiresAt: now() + 100_000 }; delete lasting.signature
const lastingRoot = { ...root, expiresAt: now() + 100_000 }; delete lastingRoot.signature
const old = attempt({ root: sign(lastingRoot) }, { certificate: sign(lasting), secretKey: keys.secretKey }, { crl: undefined, maxCrlAgeSeconds: undefined })
await refused('and after that the answer is no', old, 'CRL_UNAVAILABLE', sdk)
Date.now = realNow

await refused('no list at all: no', live(), 'CRL_UNAVAILABLE', client())
sdk = client()
status = 200; answer = listOf([])
await sdk.ca.authenticate(live())
status = 500; answer = { success: false, error: 'boom' }; requests = 0
later(400)
await sdk.ca.authenticate(live())
await sdk.ca.authenticate(live())
check('a renewal that failed is not retried on every call', requests === 1, `${requests} requests`)
later(431)
await sdk.ca.authenticate(live())
check('but 30 seconds later it is', requests === 2, `${requests} requests`)
Date.now = realNow

status = 200; answer = listOf([], now() - 7200)
await refused('a list signed two hours ago is too old', live(), 'CRL_TOO_OLD', client())

requests = 0
await client().ca.authenticate(live({ signature: 'AAAA' }))
await client().ca.authenticate(live({ certificate: { ...certificate, subject: 'x' } }))
check('a bad certificate or a bad answer causes no request to FIPSign', requests === 0)

console.log(BOLD + '\nsignChallenge() and getRoot()' + RESET)
const signingError = key => { try { signChallenge({ certificate, secretKey: key, challenge: 'c', audience: 'a' }); return null } catch (e) { return e.code } }
check('a private key that is not one', signingError('AAAA') === 'INVALID_SECRET_KEY' && signingError('!!!') === 'INVALID_SECRET_KEY')
let code
try { signChallenge({ certificate, secretKey: keys.secretKey, challenge: '', audience: 'a' }) } catch (e) { code = e.code }
check('a missing argument', code === 'INVALID_ARGUMENT')

status = 200; answer = { success: true, caId: 'ca_test', subject: 'Test CA', format: 'pqcert', expiresAt: root.expiresAt, rootCertificate: root }
check('getRoot() returns the root certificate', (await client().ca.getRoot()).rootCertificate.id === 'ca_test')

// ─── ML-DSA-87 ───────────────────────────────────────────────────────────────

const signError = options => { try { signChallenge(options); return null } catch (e) { return e.code } }

for (const format of ['pqcert', 'x509']) {
  const f = FX.mldsa87[format]
  console.log(BOLD + `\nML-DSA-87, ${format}` + RESET)
  const who = await pq.ca.authenticate(attempt(f, f.good))
  check('the holder of a certificate of an ML-DSA-87 CA is recognized', who.valid === true && who.subject === 'door-87' && who.publicKey === f.good.publicKey, JSON.stringify(who).slice(0, 300))
  check('with its key given as the 32-byte seed too', (await pq.ca.authenticate(attempt(f, f.seeded))).valid === true)
  for (const [sdkName, answered] of Object.entries(f.answers ?? {})) {
    const r = await pq.ca.authenticate({ ...attempt(f, f.seeded), ...answered })
    check(`the ML-DSA-87 answer of a device that runs the ${sdkName} SDK is recognized`, r.valid === true && r.subject === 'door-89', JSON.stringify(r).slice(0, 200))
  }
  await refused('a revoked one', attempt(f, f.revoked), 'CERT_REVOKED')
  await refused('the answer to another challenge', attempt(f, f.good, { challenge: createChallenge() }), 'INVALID_SIGNATURE')
  await refused('the root of an ML-DSA-65 CA', attempt(f, f.good, { rootCertificate: FX[format].root }), 'INVALID_CERT')
  check('an ML-DSA-65 key cannot answer for an ML-DSA-87 certificate',
    signError({ certificate: f.good.certificate, secretKey: FX[format].good.secretKey, challenge: 'c', audience: 'a' }) === 'INVALID_SECRET_KEY')
  check('the list verifies with verifyCrl()', (await pq.ca.verifyCrl(f.crl, f.root)).valid === true)
  check('and not with the root of another CA', (await pq.ca.verifyCrl(f.crl, FX[format].root)).valid === false)
  const alone = format === 'pqcert' ? pq.ca.verifyCert(f.good.certificate, f.root) : await pq.ca.verifyX509Cert(f.good.certificate, f.root)
  check('the certificate alone verifies', alone.valid === true && alone.certId === f.good.certId, JSON.stringify(alone).slice(0, 200))
}

const big = await generateKeyPair({ algorithm: 'ML-DSA-87' })
check('generateKeyPair(): ML-DSA-87 keys', unb64(big.publicKey).length === 2592 && unb64(big.secretKey).length === 32)
check('and ML-DSA-65 by default', unb64((await generateKeyPair()).publicKey).length === 1952)
let badAlgorithm
try { await generateKeyPair({ algorithm: 'ML-DSA-44' }) } catch (e) { badAlgorithm = e.code }
check('a CA certifies no other kind', badAlgorithm === 'UNSUPPORTED_ALGORITHM')

// ─── A CA that was replaced ──────────────────────────────────────────────────

for (const format of ['pqcert', 'x509']) {
  const r = FX.rotation[format]
  console.log(BOLD + `\na replaced CA, ${format}` + RESET)
  const both = { root: r.acceptedRoots, crl: [r.newList, r.oldList] }
  const present = (device, overrides = {}) => attempt(both, device, overrides)

  const old = await pq.ca.authenticate(present(r.oldDevice))
  check('with both roots, a device of the retired CA is recognized', old.valid === true && old.subject === 'door-1', JSON.stringify(old).slice(0, 300))
  check('and one of the new CA', (await pq.ca.authenticate(present(r.newDevice))).valid === true)
  await refused('a certificate revoked after its CA was retired', present(r.oldRevoked), 'CERT_REVOKED')
  await refused('with only the new root, the old device is not', present(r.oldDevice, { rootCertificate: r.newRoot }), 'INVALID_CERT')
  await refused('with several roots, a certificate of none of them', present(FX[format].good), 'INVALID_CERT')
  await refused('the list of the other CA does not serve', present(r.oldDevice, { crl: r.newList }), 'INVALID_CRL')
  await refused('an empty list of roots', present(r.oldDevice, { rootCertificate: [] }), 'INVALID_ARGUMENT')

  const lists = { [r.newKeyId]: r.newList, [r.oldKeyId]: r.oldList }
  route = url => lists[url.searchParams.get('keyId')]
    ? { status: 200, body: { success: true, crl: lists[url.searchParams.get('keyId')] } }
    : { status: 404, body: { success: false, error: 'No CA of this project matches' } }
  let sdk = client()
  requests = 0; asked.length = 0
  const online = device => sdk.ca.authenticate(present(device, { crl: undefined }))
  check('online, the SDK asks for the list of the CA that issued the certificate',
    (await online(r.oldDevice)).valid === true && asked.at(-1) === `/ca/crl?keyId=${r.oldKeyId}`, asked.join(' '))
  check('and for the other one, for a device of the new CA',
    (await online(r.newDevice)).valid === true && asked.at(-1) === `/ca/crl?keyId=${r.newKeyId}`, asked.join(' '))
  await online(r.oldDevice); await online(r.newDevice)
  check('each list is kept on its own', requests === 2, `${requests} requests`)
  check('getCrl({ keyId }) asks for that one', (await sdk.ca.getCrl({ keyId: r.oldKeyId })).caId === r.oldList.caId)

  const gone = { status: 410, body: { success: false, error: 'This CA was declared compromised', code: 'ca_compromised' } }
  const compromisedOld = url => url.searchParams.get('keyId') === r.oldKeyId ? gone : { status: 200, body: { success: true, crl: r.newList } }
  // The list is already kept: the renewal brings the news, and the kept list must not be used any more.
  route = compromisedOld
  later(301)
  await refused('a CA declared compromised: its devices are refused at the next renewal', present(r.oldDevice, { crl: undefined }), 'CA_COMPROMISED', sdk)
  route = url => ({ status: 500, body: { success: false, error: 'boom' } })
  requests = 0
  await refused('and stay refused, with no further request', present(r.oldDevice, { crl: undefined }), 'CA_COMPROMISED', sdk)
  check('(none was made)', requests === 0)
  Date.now = realNow
  route = compromisedOld
  await refused('a verifier that starts afterwards is told the same', present(r.oldDevice, { crl: undefined }), 'CA_COMPROMISED', client())
  check('the other CA is not affected', (await client().ca.authenticate(present(r.newDevice, { crl: undefined }))).valid === true)
  route = null
}

console.log(BOLD + '\nroots of both formats' + RESET)
const mixed = [FX.rotation.pqcert.newRoot, FX.rotation.x509.newRoot]
for (const format of ['pqcert', 'x509']) {
  const r = FX.rotation[format]
  const who = await pq.ca.authenticate(attempt({ root: mixed, crl: r.newList }, r.newDevice))
  check(`a ${format} certificate finds its root among them`, who.valid === true, JSON.stringify(who).slice(0, 200))
}

stub.close()
console.log(`\n${passed} passed, ${failed} failed`)
process.exit(failed ? 1 : 0)
