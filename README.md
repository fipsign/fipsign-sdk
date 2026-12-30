# fipsign-sdk

[![npm](https://img.shields.io/npm/v/fipsign-sdk)](https://www.npmjs.com/package/fipsign-sdk)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![NIST FIPS 204](https://img.shields.io/badge/NIST-FIPS%20204-blue)](https://csrc.nist.gov/pubs/fips/204/final)

Post-quantum signing for Node.js and the browser. Sign users, orders, documents, devices and AI agent actions with **ML-DSA** (NIST FIPS 204): ML-DSA-44, 65 (the default) or 87, chosen per project.

📖 **[Developer guide: complete examples and full reference →](https://fipsign.dev/guide)**

## Install

```bash
npm install fipsign-sdk
```

Needs Node 20 or newer, or a modern browser.

## Quick start

1. Create a free account at [app.fipsign.dev](https://app.fipsign.dev).
2. Create a project and an API key inside it. Save the key: it is shown only once.
3. Sign and verify:

```typescript
import { PQAuth } from 'fipsign-sdk'

const fipsign = new PQAuth('pqa_your_api_key')

const { token } = await fipsign.sign({ sub: 'user_123', role: 'admin' })   // valid for 1 hour by default

const { valid, payload } = await fipsign.verify(token)
if (!valid) throw new Error('invalid token')

console.log(payload.sub)   // 'user_123'
```

## When verify() says no

`verify()` never throws. When `valid` is `false`, `failure` says why:

| `failure` | Meaning | What to do |
|---|---|---|
| `'rejected'` | The token is not acceptable (bad signature, expired, revoked, ...) | Answer 401 |
| `'rate_limited'` | Too many requests this minute. The token was not checked | Wait `retryAfter` seconds and try again |
| `'quota_exhausted'` | Free tokens and packs used up. The token was not checked | Buy a pack in the dashboard |
| `'unavailable'` | FIPSign could not answer. The token was not checked | Try again; answer 503 |

`fipsign.middleware()` (Express / Fastify) handles this for you.

## What else you can do

| To | Use | Guide |
|---|---|---|
| Verify on your own server, with no API call per token | `localVerify: true` | [Local verification](https://fipsign.dev/guide#sdk04) |
| Get the token as a JWT | `signJwt()` | [JWTs](https://fipsign.dev/guide#sdk02b) |
| Revoke a token, or everything signed for one user | `revoke()`, `revokeSubject()` | [Revocation](https://fipsign.dev/guide#sdk05) |
| Protect your routes | `middleware()` | [Middleware](https://fipsign.dev/guide#sdk06) |
| Give an AI agent limited, revocable permissions with a budget | `mandate.*` | [Mandate](https://fipsign.dev/guide#sdk14) |
| Run your own CA and recognize devices by their certificate | `ca.*` | [Certificates](https://fipsign.dev/guide#sdk12) |
| Sign data without sending it | `zes.*` | [ZES](https://fipsign.dev/guide#sdk13) |
| Seal documents, batches of records and software updates | `seal.*`, `verifySeal()` | [Seals](https://fipsign.dev/guide#sdk15) |
| Be told of refusals, revocations and a low balance | `verifyWebhook()` | [Webhooks](https://fipsign.dev/guide#sdk09) |

Also: [error handling](https://fipsign.dev/guide#sdk10) and [client options](https://fipsign.dev/guide#sdk11).

Looking for a whole use case (login, service to service, device commands, spending limits for an agent)? [Pick your task](https://fipsign.dev/guide#start-pick).

## Good to know

- With `localVerify`, add `checkRevocations: true` so that revoked tokens stop passing; without it they pass until they expire.
- If `mandate.verify()` answers `failure: 'outcome_unknown'`, do not act: repeat the call with the same `idempotencyKey`.
- A `zes` token is proof about data, not a login. `middleware()` refuses it; if you check logins with `verify()` yourself, refuse payloads with `zes: true` or a `sub` starting with `zes:`. Keep the `salt`: you need it to verify.
- `verify()` does not check `aud`. If you use it, compare `payload.aud` yourself.

## Links

- [Developer guide](https://fipsign.dev/guide)
- [Dashboard](https://app.fipsign.dev)
- [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)
