# fipsign-sdk

[![npm](https://img.shields.io/npm/v/fipsign-sdk)](https://www.npmjs.com/package/fipsign-sdk)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![NIST FIPS 204](https://img.shields.io/badge/NIST-FIPS%20204-blue)](https://csrc.nist.gov/pubs/fips/204/final)

Post-quantum signing SDK for Node.js and the browser. Signs and verifies any payload using **ML-DSA-65** (NIST FIPS 204) — resistant to Shor's algorithm, standardized by NIST in August 2024.

**Not just for auth.** Sign users, orders, documents, devices, AI agents, events — any entity that needs a tamper-proof, quantum-resistant signature.

📖 **[Full documentation, API reference, and guides →](https://fipsign.dev/guide)**

---

## Install

```bash
npm install fipsign-sdk
```

Needs Node 20 or newer (or a modern browser).

---

## Options

`new PQAuth(apiKey)`, or one object: `apiKey`, `baseUrl`, `timeout`, `localVerify`, `projectId`, `checkRevocations`, `maxRevocationAgeSeconds`. Since 0.35.0 an unknown option, or a second argument, is an error (`INVALID_OPTIONS`) instead of being ignored.

## Quick start

1. Create a free account at [app.fipsign.dev](https://app.fipsign.dev).
2. In the dashboard, create a project, then create an API key inside it. Save the key — it won't be shown again.
3. Use it:

```typescript
import { PQAuth } from 'fipsign-sdk'

const fipsign = new PQAuth('pqa_your_api_key')

const { token } = await fipsign.sign({ sub: 'user_123', role: 'admin' })

const { valid, payload } = await fipsign.verify(token)
if (!valid) throw new Error('invalid token')

console.log(payload.sub) // 'user_123'
```

That's signing and verifying. The SDK also covers offline (in-memory) verification, revocation, webhooks, and a full Certificate Authority module (PQCert + X.509) for issuing post-quantum certificates to devices and services — all in the [developer guide](https://fipsign.dev/guide).

---

## When verify() says no

`verify()` never throws. When `valid` is `false`, `failure` says why:

| `failure` | Meaning | What to do |
|---|---|---|
| `'rejected'` | The token is not acceptable (bad signature, expired, revoked, ...) | Answer 401 |
| `'rate_limited'` | Too many requests in the current minute. The token was not checked | Wait `retryAfter` seconds and try again |
| `'quota_exhausted'` | Free tokens and packs used up. The token was not checked | Buy a pack from the dashboard |
| `'unavailable'` | FIPSign could not answer (timeout, network, server error, invalid API key). The token was not checked | Try again; answer 503 |

```typescript
const { valid, payload, failure, retryAfter } = await fipsign.verify(token)
if (!valid && failure === 'rejected') return res.status(401).end()          // the token is bad
if (!valid) return res.status(503).set('Retry-After', String(retryAfter ?? 5)).end()  // not the token's fault
```

`fipsign.middleware()` (Express / Fastify) does this for you: 401 for a refused token, 503 (with `Retry-After` when known) for the rest.

## Verifying on your own server

With `localVerify: true`, `verify()` checks tokens in memory, without an API call per token:

```typescript
const fipsign = new PQAuth({
  apiKey: 'pqa_your_api_key', localVerify: true, projectId: 'proj_your_project_id',
  checkRevocations: true,  // refuse revoked tokens too
})
await fipsign.preloadPublicKey() // optional: fetch the keys (and the revocations) at startup
```

- With `checkRevocations: true` (0.35.0), the project's revocation list is fetched and renewed every minute, free. A token revoked with `revoke()` or `revokeSubject()` stops passing within about a minute, and at once on the server that revoked it. If the list cannot be renewed, the last one is used for up to an hour (`maxRevocationAgeSeconds`), and then `verify()` answers `'unavailable'`.
- Without it, a revoked token keeps passing until it expires.
- Where a revocation has to count at once on every server, use the default (remote) verification.
- The project's public keys are renewed every 5 minutes, and never used more than 1 hour after the last successful fetch.
- After a key rotation, tokens signed with the previous key keep verifying for as long as the server accepts them (24 hours). Learning the new key takes 30 seconds at most.

## Tokens as JWTs

`signJwt()` is `sign()` with the token written as a JWT (RFC 7515, with the ML-DSA names of RFC 9964), for software that expects one. It costs the same.

```typescript
const { token } = await fipsign.signJwt({ sub: 'user_123', aud: 'billing-api' })  // token is a string

await fipsign.verify(token)                  // remote or local, as configured
await fipsign.revoke(token, 'logged out')
app.use('/api', fipsign.middleware())        // reads "Authorization: Bearer <token>"
```

- FIPSign sets `iss`, `jti`, `iat` and `exp`; sending one of them, or `nbf`, is refused.
- `verify()` does not check `aud`. If you use it, compare `payload.aud` yourself.
- Mandates are never JWTs.

**Verifying without this SDK.** Publish the project's public keys from the dashboard; anyone can then check its JWTs with a JOSE library that knows ML-DSA (`jose` on Node 24, or `jwcrypto` in Python; `PyJWT` does not yet):

```typescript
import { createRemoteJWKSet, jwtVerify } from 'jose'

const issuer = 'https://api.fipsign.dev/projects/proj_your_project_id'
const keys   = createRemoteJWKSet(new URL(`${issuer}/.well-known/jwks.json`))
const { payload } = await jwtVerify(token, keys, { issuer, audience: 'billing-api' })
```

Whoever verifies this way does not learn about revoked tokens, and after an emergency rotation accepts the old ones until it refreshes its copy of the keys (`jose` keeps it up to 10 minutes).

## What a mandate can spend

A mandate says what an agent may do (`scope`), for how long, and up to how much. The budget is in your own unit: money, e-mails, records.

```typescript
const { mandate } = await fipsign.mandate.emit({
  agentId: 'payer', issuedBy: 'finance@acme.com', scope: ['pay', 'email'], expiresInSeconds: 3600,
  unit: 'USDC', decimals: 6,          // with decimals, every amount is a string
  budgetTotal: '500',                 // null: no limit · '0': nothing
  limits: {
    pay:   { maxPerCall: '100', maxTotal: '400', maxCalls: 20 },
    email: { cost: '0', maxCalls: 50 },   // fixed cost: the caller cannot choose it
  },
  bearer: true,                       // no agent key: see "Who can use a mandate"
})

const check = await fipsign.mandate.verify(mandate.token, 'pay', '12.5', {
  resource: 'invoice-4821',           // what it acts on: kept in the log and searchable
  idempotencyKey: 'invoice-4821',     // sending it again spends nothing more
})
check.budgetRemaining        // '487.5'
check.actionCallsRemaining   // 19
check.authorizationSeq       // what void() takes

check.mandateId              // which mandate this was; also check.agentId and check.issuedBy (0.36.0)

// The payment failed: give the budget and the call back (an "Executor" or full-access key, never the agent's).
await fipsign.mandate.void(check.mandateId, { idempotencyKey: 'invoice-4821' })

// An agent was compromised, or somebody left: end all their mandates at once.
await fipsign.mandate.revokeAll({ agentId: 'payer' }, { reason: 'key leaked' })    // or { issuedBy }
```

Three keys of the same project, one per job (the permissions are chosen in the dashboard when the key is created): **Full access** for the backend that issues and manages mandates, **Executor** for the service that does what the agent asks (`mandate.verify()`, `mandate.void()`, and the public keys that check receipts), and **Agent** for the agent itself (`mandate.verify()` only).

Without `decimals` amounts are integers (`budgetTotal: 100`, cost `1`). `narrow()` only ever lowers: `narrow(id, ['pay'])` or `narrow(id, { budgetTotal: '100', limits: { pay: { maxPerCall: '10' } } })`. `list()` and `listAll()` take `agentId`, `issuedBy` and `status` (`'active'`, `'suspended'`, `'revoked'` or `'expired'`): `listAll({ status: 'active' })` is what your agents can do right now. A mandate whose time is over reads as `status: 'expired'`.

**Changed in 0.27.0.** `budgetTotal: 0` is now a budget of nothing (use `null` for no limit), `budgetRemaining` is `null` when there is no limit, and in TypeScript the amounts are typed `number | string | null`.

## When mandate.verify() says no

`mandate.verify()` never throws either. When `result` is `'denied'`, `failure` says whether FIPSign decided or the answer never arrived:

| `failure` | Meaning | Anything consumed? | What to do |
|---|---|---|---|
| `'rejected'` | FIPSign refused the call; `reason` says why (scope, budget, expired, revoked, suspended, agent signature, ...) | No | Do not act |
| `'rate_limited'` | Too many requests in the current minute, for the API key or for this mandate | No | Wait `retryAfter` seconds and try again |
| `'quota_exhausted'` | Free tokens and packs used up | No | Buy a pack from the dashboard |
| `'unavailable'` | FIPSign answered but could not check the call (an invalid API key, or `code: 'idempotency_in_progress'`) | No | Do not act; fix the cause, or try again in a moment |
| `'outcome_unknown'` | No usable answer (timeout, network, server error). The call may have been granted and charged | Maybe | Do not act on it; repeat it with the same `idempotencyKey` (below) |

```typescript
const call = () => fipsign.mandate.verify(token, 'send_email', 1, { idempotencyKey: `email-${message.id}` })

let check = await call()
if (check.failure === 'outcome_unknown') check = await call()   // same key: applied once, whatever happened before
if (check.result === 'granted') return sendEmail()
```

With `agentSignature`, repeat it with the same signature while it has not expired, or sign the same call again: the key is what identifies the operation. The SDK never repeats a call by itself.

### Who can use a mandate

`emit()` takes either the agent's public key or `bearer: true`; with neither, or both, it is refused and nothing is charged.

```typescript
import { generateAgentKeyPair, signAgentCall } from 'fipsign-sdk'

// Where the agent lives. secretKey never leaves it. Keep algorithm with it.
const { publicKey, secretKey, algorithm } = await generateAgentKeyPair()

// Where you issue: only this agent can use it.
const { mandate } = await fipsign.mandate.emit({ /* ... */, agentPublicKey: publicKey })

// The agent signs each call, and the service that runs the action checks it.
const agentSignature = await signAgentCall({ mandate: mandate.token, action: 'pay', cost: 100, secretKey, algorithm })
const check = await fipsign.mandate.verify(mandate.token, 'pay', 100, { agentSignature })
```

With `bearer: true` there is no key: whoever holds the token and an API key of your project can use it, and an `agentSignature` sent with it is not looked at. A service that must only act for an agent that proved who it is says so, whoever issued the mandate:

```typescript
const check = await fipsign.mandate.verify(token, 'pay', 100, { agentSignature, requireAgentSignature: true })
// A bearer mandate: result 'denied', reason 'mandate_has_no_agent_key', nothing spent.
```

A granted answer also says `agentSignatureVerified`: `true` when the call was signed with the agent's key.

**Changed with 0.35.0.** A mandate without `agentPublicKey` has to say `bearer: true`. FIPSign itself requires it, so it applies to code on earlier versions too.

## Prove what an agent was allowed to do

FIPSign keeps a log of everything that happens to a mandate (emitted, each call it granted, denied or gave back, narrowed, suspended, resumed, revoked) and signs it. Pass your own id as `correlationId` (a ticket, a request id) to find an event later, and ask for a **receipt** on the calls you may have to prove:

```typescript
const { mandate, receipt } = await fipsign.mandate.emit({ /* ... */, correlationId: 'ticket-4821' })
const check = await fipsign.mandate.verify(mandate.token, 'send_reply', 1, { receipt: true, correlationId: 'req-77' })  // check.receipt
const done  = await fipsign.mandate.revoke(mandate.id, { correlationId: 'ticket-4822' })                                // done.receipt
```

`emit()` and the changes (`narrow`, `suspend`, `resume`, `revoke`) always return a receipt; `verify()` returns one when you pass `receipt: true`, granted or denied. Keep it next to your own record. It is FIPSign's signature over that event and over everything the log held before it, so the history cannot be rewritten later without the receipt showing it. Check it on your own machine, with no network:

```typescript
import { publicKeyFingerprint, verifyMandateReceipt } from 'fipsign-sdk'

// Once, the day you integrate. `publicKey` is the answer of:  curl -H "X-API-Key: pqa_your_api_key" https://api.fipsign.dev/public-key
// Save it (or just its fingerprint):
const fingerprint = await publicKeyFingerprint(publicKey)

// Any day later:
const { valid, problems } = await verifyMandateReceipt(receipt, { publicKey })
if (!valid) console.error(problems)
```

A project that rotated its keys has more than one: a receipt is checked with the key that made it. Pin the fingerprint you saved and let `mandate.publicKeys()` (every key the project has had, the retired ones too) supply the keys; a key is accepted only if its own fingerprint is the one you pinned:

```typescript
const { keys } = await fipsign.mandate.publicKeys()
const { valid, problems } = await verifyMandateReceipt(receipt, { pinFingerprint: fingerprint, keys })
```

An emergency rotation (dashboard, for a leaked API key) is different from a routine one. A mandate it cut reads as `status: 'revoked'` with `keyRevoked: true`, and the key it stopped accepting has `revokedAt` set in `publicKeys()`.

Read the log, one mandate or the whole project:

```typescript
for await (const e of fipsign.mandate.eventsAll(mandate.id)) console.log(e.seq, e.type, JSON.parse(e.body))
const { events } = await fipsign.mandate.queryEvents({ correlationId: 'ticket-4821' })       // also: type, action, resource, keyId, traceId, from, to
for await (const e of fipsign.mandate.queryEventsAll({ type: 'verify_denied' })) console.log(e.mandateId, e.at)
```

Export the whole log of a mandate and check it, with no network:

```typescript
import { verifyMandateExport } from 'fipsign-sdk'

const pages = await fipsign.mandate.exportAll(mandate.id)
const check = await verifyMandateExport(pages, { pinFingerprint: fingerprint })   // or { publicKey }
console.log(check.valid, check.complete, check.problems)
```

**Pass the receipts you kept.** An export is checked against itself and FIPSign's signatures, so a history rewritten and signed again would pass. Your receipts are what shows it: each one is checked and compared with the log (version 0.33.0 or later).

```typescript
const check = await verifyMandateExport(pages, { pinFingerprint: fingerprint, receipts: savedReceipts })
console.log(check.valid, check.receiptsMatched, check.problems)
```

| Field | Meaning |
|---|---|
| `valid` | Every event follows the one before it and is what it says it is, and every signature that is in the export verifies. `problems` lists what does not |
| `receiptsMatched` | How many of the `receipts` you passed are good and are in the log as they say. A receipt the log does not hold makes `valid` false; one that is older than the export, or later than the pages you passed, is listed in `notes` as not compared |
| `complete` | The log starts at event 1 and ends in a checkpoint that seals everything before it. A log that is `valid` but not `complete` has events at its end that only the signed head (or a receipt you hold) protects |
| `keyTrust` | `'pinned'`: the key was fixed by you (`publicKey` or `pinFingerprint`). `'fipsign'`: you gave neither, so the keys came from FIPSign (`mandate.verifyReceipt()` and `mandate.verifyExport()` only): that detects a log that was altered, but not a key that FIPSign itself replaced |

The receipt of `revokeAll()` is checked the same way, with `verifyMandateRevocation()` or `mandate.verifyRevocation()`.

`verifyMandateReceipt()` and `verifyMandateExport()` never throw and need no API key. A signature proves what FIPSign recorded and when; it does not prove that your service made the request. Events are kept for 365 days.

### Private keys

`generateAgentKeyPair()` and `generateKeyPair()` return the private key as its **32-byte seed** in base64, the same form as the Python SDK: a key made with either SDK signs with either one.

- `signAgentCall()` needs the `algorithm` that came with the key, because a seed does not say which variant it is. With the wrong one the server answers `agent_signature_invalid`.
- `signChallenge()` reads the variant from the certificate.
- To use the key with another ML-DSA library that wants the whole key, derive it from the seed (with `@noble/post-quantum`: `ml_dsa65.keygen(seed).secretKey`).

**Keys made before 0.39.0** are the whole key (2560, 4032 or 4896 bytes). Both functions still sign with them, but the Python SDK cannot load them.

**Changed in 0.39.0:** code that makes a new agent key and calls `signAgentCall()` without `algorithm` now fails with `INVALID_ARGUMENT`.

## Recognize a device by its certificate

Your CA issues each device a certificate. When the device connects, `ca.authenticate()` answers in one call whether it is who it says: the certificate is from your CA and in date, whoever sends it holds its private key, and it has not been revoked.

```typescript
import { PQAuth, createChallenge, signChallenge, generateKeyPair } from 'fipsign-sdk'

// Once, when the device is set up. The private key stays on the device.
const { publicKey, secretKey } = await generateKeyPair()   // generateKeyPair({ algorithm: 'ML-DSA-87' }) for an ML-DSA-87 CA
const { certificate } = await fipsign.ca.issue({ subject: 'door-17', publicKey, expiresInSeconds: 365 * 24 * 3600 })
const { acceptedRoots } = await fipsign.ca.getRoot()      // keep them with your service

// Each time the device connects.
const challenge = createChallenge()                       // service: send it to the device, accept it once
const signature = signChallenge({ certificate, secretKey, challenge, audience: 'doors.example.com' })  // device

const who = await fipsign.ca.authenticate({               // service
  certificate, signature, challenge, audience: 'doors.example.com', rootCertificate: acceptedRoots,
})
if (!who.valid) throw new Error(who.code)                 // INVALID_CERT, CERT_REVOKED, INVALID_SIGNATURE...
console.log(who.subject, who.certId)                      // 'door-17'
```

- **The roots** are what you trust: keep them in the configuration of your service instead of asking for them on each connection. `rootCertificate` takes one root or a list.
- **`challenge`** is yours to keep: make a new one for each attempt, expire it after a short time and never accept it twice. Without that, a copied answer works again.
- **`audience`** is the name of your service. It stops another service from passing on to you the answer a device gave to it.
- **Revocation** is checked against the signed list of the CA that issued the certificate. The SDK downloads it and keeps it for 5 minutes, so a revocation takes effect within that time. If the list cannot be obtained, or is older than `maxCrlAgeSeconds` (one hour by default), the answer is a refusal. Without a connection, pass the list you downloaded as `crl`.
- `signChallenge()` and the certificate check work offline, with PQCert and X.509 certificates, ML-DSA-65 and ML-DSA-87, and between the JavaScript and Python SDKs.

`ca.verifyCert()` and `ca.verifyX509Cert()` check the certificate only: they also say who it belongs to (`subject`, `certId`), but a certificate is public, so it does not prove who is sending it.

## Replace your CA

You replace a CA from the dashboard, and choose what becomes of the one before:

- **Retired** (a normal change): its certificates stay valid and can still be revoked. Add the new root to your service and keep the old one while devices get new certificates: `rootCertificate: [newRoot, oldRoot]`.
- **Compromised** (its private key may be in other hands): none of its certificates are accepted. `ca.authenticate()` answers `CA_COMPROMISED` for them, within 5 minutes. Remove that root from your service.

The verifying side needs version 0.31.0 or later for this: earlier ones only look at the list of the CA that issues today.

## Check the revocation list of your CA

`ca.getCrl()` returns the certificates your CA has revoked, and the list is signed by the CA. For a CA that was replaced, ask for its own list with `ca.getCrl({ keyId })` (the `keyId`s are in `ca.getRoot()`). `ca.verifyCrl()` checks that signature offline, so a list that was altered on the way, or that belongs to another CA, is not taken as good:

```typescript
const list  = await fipsign.ca.getCrl()
const check = await fipsign.ca.verifyCrl(list, rootCert)  // the root of your CA, from ca.getRoot() (a PEM string for an X.509 CA)
if (!check.valid) throw new Error(check.error)
if (fipsign.ca.isCertRevoked(cert, list.crl)) throw new Error('revoked')   // the certificate (object or PEM) or its certId
```

The signature covers `generatedAt`, so an old list cannot pass as a new one, but a correctly signed old list is still valid: `check.generatedAt` tells you when it was made, and how old a list you accept is up to you. Details: the CA chapter of the [guide](https://fipsign.dev/guide).

---

## Sign a user out everywhere

`revoke()` needs the token. `revokeSubject()` only needs the `sub`: everything signed for it until now stops passing `verify()`, and what you sign afterwards works.

```ts
await fipsign.revokeSubject('user_123', 'password changed')
```

- Since 0.26.0. The key needs full access or the "Tokens" permissions.
- `verify()` against the API knows at once, and so does `localVerify` with `checkRevocations: true` (within about a minute). Without it, or with the published keys of a JWT, those tokens keep passing until they expire.
- It revokes by the exact `sub`. zes proofs have their own (`zes:…`) and Mandates their own `mandate.revoke()`, so neither is touched.
- Tokens now carry `_iatms`, the instant they were issued in milliseconds, set by FIPSign.

## Sign data without sending it (zes)

`zes.sign()` hashes your data on your machine and signs only the hash. The data never reaches the API.

```ts
const record = { patient: 'Jane Doe', diagnosis: 'confidential' }

const { token, salt } = await pq.zes.sign(record)
// Store `token` and `salt` next to the record.

const { valid, dataMatches } = await pq.zes.verify(token, record, salt)
if (!valid || !dataMatches) throw new Error('invalid or altered')
```

- **The salt.** The hash is HMAC-SHA256 of the data, keyed with a random salt that is not in the token and is never sent to the API. Without it, whoever sees the token cannot find the data by trying guesses. Keep it as you keep the data: whoever needs to check the data needs the salt.
- **What is hashed.** The data as JSON, keys sorted. Values JSON cannot carry (`ArrayBuffer`, `Blob`, `File`, `Map`, `Set`) are refused with `UNHASHABLE_DATA`. For a file, pass `new Uint8Array(await file.arrayBuffer())`, or a hash of the file as a string.
- **Lifetime.** A zes token is a normal token: it expires (1 hour by default, 24 hours at most) and can be revoked.
- **Not a login token.** Since 0.24.0, `middleware()` answers 401 to a zes token: it is a proof about data, and whoever receives it to check that data must not get into your app with it. `verify()` does accept it, so if you check logins with `verify()` yourself, refuse a payload with `zes: true` or a `sub` starting with `zes:`.

**Upgrading from 0.21.0 or older**

- `zes.sign()` now salts by default: store the `salt` it returns and pass it to `zes.verify()`, which throws `MISSING_SALT` without it. Tokens you already have need no salt.
- Older versions cannot verify salted tokens. If one service signs and another verifies, upgrade the one that verifies first.
- `zes.sign(data, { salted: false })` keeps the old plain SHA-256. Use it only for data nobody can guess.
- Objects with `toJSON()` (ORM records, decimal types) are now hashed as what it returns. A token signed over one with an older version may not match any more.
- **Important:** in 0.21.0 and older, every `ArrayBuffer`, `Blob`, `File`, `Map` and `Set` had the same hash, and every `Date` too. A token signed over such a value does not prove what it was, and it no longer verifies with it. Sign that data again.

## Seal a document (prove years later that it has not changed)

A seal says "this document, exactly so, was sealed by this project at this time". It does not expire and signs nobody in.
The document never leaves your machine: only its SHA-512 is sent. Sealing costs tokens; checking is free and needs no
account.

```javascript
import { readFileSync, writeFileSync } from 'node:fs'
import { PQAuth } from 'fipsign-sdk'

const pq = new PQAuth(process.env.FIPSIGN_API_KEY)   // a full-access key, or a "Seal" key

const document = readFileSync('contract.pdf')
const { seal } = await pq.seal.create(document, { reference: 'Contract 2027-14' })
writeFileSync('contract.pdf.seal.json', JSON.stringify(seal))   // keep the two together
```

Whoever receives the two files checks them:

```javascript
import { verifySeal } from 'fipsign-sdk'

const check = await verifySeal(JSON.parse(readFileSync('contract.pdf.seal.json', 'utf8')), readFileSync('contract.pdf'))
if (check.valid)                       console.log('Sealed on', new Date(check.sealedAt * 1000), 'by project', check.projectId)
else if (check.failure === 'rejected') console.log('Not good:', check.reason)   // document_changed, annulled, not_on_record…
else                                   console.log('Could not be checked:', check.error)
```

- `pq.seal.list({ document })`, `pq.seal.get(sealId)` and `pq.seal.annul(sealId)` need a full-access key. Annulling cannot be undone.
- Rotating your keys does not change seals already made.
- `verifySealOffline(seal, document, { pinFingerprint })` checks without FIPSign, if you know the fingerprint of the
  project's key (`publicKeyFingerprint()`). It cannot see that a seal was annulled, or that it was made with a stolen
  signing key: ask FIPSign whenever you can.
- A seal proves that the document existed, unchanged, on that date and which project sealed it. It does not say which
  person signed it, and the date comes from FIPSign's clock: it is not a qualified electronic signature or timestamp.

## Seal many records with one seal

For data that comes in quantity, such as meter readings or log lines: one seal covers the whole batch, at the price of one
seal, and any single record can still be proved on its own, without showing the others.

```javascript
import { writeFileSync, readFileSync } from 'node:fs'
import { PQAuth, batchProof } from 'fipsign-sdk'

const pq = new PQAuth(process.env.FIPSIGN_API_KEY)

// Each record is a text or bytes. Keep them exactly as they are: a single changed character is another record.
const records = readFileSync('readings-10h.jsonl', 'utf8').split('\n').filter(Boolean)
const { batch } = await pq.seal.createBatch(records, { reference: 'Readings, 28 December 2026, 10:00' })
writeFileSync('readings-10h.batch.json', JSON.stringify(batch))   // keep it next to the records

// Months later, somebody disputes one reading
const proof = await batchProof(batch, records, 41)
writeFileSync('reading-41.proof.json', JSON.stringify(proof))
```

Whoever receives the proof file drops it on [fipsign.dev/seal](https://fipsign.dev/seal), or checks it in code:

```javascript
import { verifyProof } from 'fipsign-sdk'

const check = await verifyProof(JSON.parse(readFileSync('reading-41.proof.json', 'utf8')))
if (check.valid) console.log(check.record, 'was sealed on', new Date(check.sealedAt * 1000), 'by project', check.projectId)
```

- The `batch` file carries a secret number that keeps the other records from being guessed. Hand out proofs, not the batch.
- The proof carries the record, so there is no second file to send.
- Annulling the seal of a batch annuls all its records.
- `verifyProofOffline(proof, { pinFingerprint })` checks without FIPSign, with the same limits as `verifySealOffline()`.
- A batch of 100,000 records takes a few seconds to seal or to prove one of; the proof stays under 10 KB.

## Check an update before installing it

A seal also tells a device that a file it downloaded, such as new firmware, is the one you released. Create a project only
for your releases, so that no key that lives on your servers or devices can seal software, and seal each version:

```javascript
await pq.seal.create(readFileSync('gateway-2.4.0.bin'), { reference: 'gateway 2.4.0' })   // the product, then the version
```

The device knows the ID of your release project, which product it is and when its installed version was sealed, and
installs only if all of this holds:

```javascript
import { verifySeal } from 'fipsign-sdk'

const check = await verifySeal(seal, downloadedBytes)
const install = check.valid                                   // unchanged, and not annulled
  && check.projectId === RELEASE_PROJECT_ID                   // sealed by you, not by another FIPSign account
  && check.reference?.startsWith('gateway ') === true         // made for this product, not for another of yours
  && check.sealedAt > installedSealedAt                       // never back to an older version
```

Annul the seal of a version you withdraw. A device that cannot reach FIPSign can use `verifySealOffline()` with the
fingerprint of the release project's key, but then it cannot see that a version was annulled.

## Webhooks

FIPSign can tell your server what your own calls don't: an agent was refused, a mandate is running out of budget, a token or an API key was revoked, your balance is low. Add the address of your server in the [dashboard](https://app.fipsign.dev) and verify what arrives with the secret it shows:

```ts
import { verifyWebhook } from 'fipsign-sdk'

app.post('/webhooks/fipsign', express.raw({ type: 'application/json' }), async (req, res) => {
  let event
  try {
    event = await verifyWebhook(req.body, req.headers, process.env.FIPSIGN_WEBHOOK_SECRET)
  } catch {
    return res.sendStatus(400)          // not sent by FIPSign, altered, or too old
  }
  if (event.type === 'mandate.budget_low') await warnOwner(event.data.mandateId)
  res.sendStatus(200)                   // any 2xx; anything else is retried
})
```

- Pass `verifyWebhook()` the body **as received**, before any JSON parsing.
- The same event can arrive more than once: use `event.id` to ignore repeats.
- `token.revoked` names a token by `tokenHash`; `await tokenHash(token)` computes it for a token you hold. For `kind: 'subject'`, refuse every token of `data.sub` whose `_iatms` is not later than `data.revokedBeforeMs`.
- The signature follows [Standard Webhooks](https://www.standardwebhooks.com), so its libraries verify it too.

## Why ML-DSA-65?

JWT with RS256/ES256 and standard OAuth tokens rely on ECDSA or RSA — both breakable by Shor's algorithm on a sufficiently powerful quantum computer. ML-DSA-65 is based on lattice problems (Module-LWE / Module-SIS) with no known quantum speedup. Standardized by NIST in August 2024 as FIPS 204.

---

## Links

- 📖 [Developer guide — full API reference, error codes, webhooks, CA/X.509](https://fipsign.dev/guide)
- Dashboard: [app.fipsign.dev](https://app.fipsign.dev)
- API status: [status.fipsign.dev](https://status.fipsign.dev)
- NIST FIPS 204: [csrc.nist.gov/pubs/fips/204/final](https://csrc.nist.gov/pubs/fips/204/final)