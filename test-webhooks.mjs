/**
 * verifyWebhook() and tokenHash(). Offline: no API key, no network, no tokens. Requests are signed here the way the
 * Standard Webhooks specification says, which is what FIPSign does.
 *
 * Usage:  npm run build && node test-webhooks.mjs
 * (it imports 'fipsign-sdk', which inside this repo is the build in dist/)
 */
import { createHash, createHmac, randomBytes } from 'node:crypto'
import { verifyWebhook, tokenHash, PQAuthError } from 'fipsign-sdk'

let passed = 0, failed = 0
function check(name, actual, expected) {
  const a = JSON.stringify(actual), e = JSON.stringify(expected)
  if (a === e) { passed++; console.log('PASS  ' + name) }
  else         { failed++; console.log('FAIL  ' + name + `\n        expected ${e}, got ${a}`) }
}
const code = async call => {
  try { await call(); return 'accepted' }
  catch (e) { return e instanceof PQAuthError ? e.code : String(e) }
}

const newSecret = () => 'whsec_' + randomBytes(32).toString('base64')
const SECRET = newSecret()
const now = () => Math.floor(Date.now() / 1000)
const EVENT = { id: 'evt_1', type: 'mandate.denied', timestamp: '2026-01-01T00:00:00.000Z', data: { agentId: 'bot', unit: '€ ñ 🎟' } }
const BODY = JSON.stringify(EVENT)

const sign = (secret, id, timestamp, body) =>
  'v1,' + createHmac('sha256', Buffer.from(secret.slice(6), 'base64')).update(`${id}.${timestamp}.${body}`).digest('base64')
const headersFor = (body = BODY, { secrets = [SECRET], id = 'evt_1', timestamp = now() } = {}) => ({
  'webhook-id':        id,
  'webhook-timestamp': String(timestamp),
  'webhook-signature': secrets.map(s => sign(s, id, timestamp, body)).join(' '),
})

check('returns the event', await verifyWebhook(BODY, headersFor(), SECRET), EVENT)
check('takes the body as bytes', await verifyWebhook(Buffer.from(BODY), headersFor(), SECRET), EVENT)
check('takes a Headers object', await verifyWebhook(BODY, new Headers(headersFor()), SECRET), EVENT)
check('header names in any case',
  await verifyWebhook(BODY, Object.fromEntries(Object.entries(headersFor()).map(([k, v]) => [k.toUpperCase(), v])), SECRET), EVENT)

const old = newSecret()
const rotating = headersFor(BODY, { secrets: [SECRET, old] })
check('while rotating, the new secret verifies', await code(() => verifyWebhook(BODY, rotating, SECRET)), 'accepted')
check('while rotating, the old secret verifies', await code(() => verifyWebhook(BODY, rotating, old)), 'accepted')

check('another secret', await code(() => verifyWebhook(BODY, headersFor(), newSecret())), 'INVALID_WEBHOOK')
check('a changed body', await code(() => verifyWebhook(BODY.replace('bot', 'bat'), headersFor(), SECRET)), 'INVALID_WEBHOOK')
check('a changed id', await code(() => verifyWebhook(BODY, { ...headersFor(), 'webhook-id': 'evt_2' }, SECRET)), 'INVALID_WEBHOOK')
check('a changed time', await code(() => verifyWebhook(BODY, { ...headersFor(), 'webhook-timestamp': String(now() + 1) }, SECRET)), 'INVALID_WEBHOOK')
check('an old request sent again', await code(() => verifyWebhook(BODY, headersFor(BODY, { timestamp: now() - 301 }), SECRET)), 'INVALID_WEBHOOK')
check('a time in the future', await code(() => verifyWebhook(BODY, headersFor(BODY, { timestamp: now() + 320 }), SECRET)), 'INVALID_WEBHOOK')
check('tolerance can be given',
  await code(() => verifyWebhook(BODY, headersFor(BODY, { timestamp: now() - 301 }), SECRET, { toleranceSeconds: 600 })), 'accepted')
check('no headers', await code(() => verifyWebhook(BODY, {}, SECRET)), 'INVALID_WEBHOOK')
check('a signature that is not base64',
  await code(() => verifyWebhook(BODY, { ...headersFor(), 'webhook-signature': 'v1,%%% v2,abc nonsense' }, SECRET)), 'INVALID_WEBHOOK')
check('an already parsed body is a mistake', await code(() => verifyWebhook(EVENT, headersFor(), SECRET)), 'INVALID_ARGUMENT')
check('not a webhook secret', await code(() => verifyWebhook(BODY, headersFor(), 'abc')), 'INVALID_ARGUMENT')

const sha = text => createHash('sha256').update(text).digest('hex')
check('tokenHash of a token object', await tokenHash({ payload: 'p', signature: 'c2ln', algorithm: 'ML-DSA-65', issuedAt: 1 }), sha('c2ln'))
check('tokenHash of a JWT', await tokenHash('aGVhZA.Ym9keQ.c2lnbmF0dXJl'), sha('c2lnbmF0dXJl'))
check('tokenHash of something else', await code(() => tokenHash('not-a-token')), 'INVALID_TOKEN')
check('tokenHash of nothing', await code(() => tokenHash({})), 'INVALID_TOKEN')

console.log(`\n${passed} passed, ${failed} failed`)
process.exit(failed ? 1 : 0)
