/**
 * revokeSubject(). Offline: no API key, no network, no tokens — a stub FIPSign on localhost records what it receives.
 *
 * Usage:  npm run build && node test-revoke-subject.mjs
 * (it imports 'fipsign-sdk', which inside this repo is the build in dist/)
 */
import { createServer } from 'node:http'
import { PQAuth, PQAuthError } from 'fipsign-sdk'

let passed = 0, failed = 0
function check(name, actual, expected) {
  const a = JSON.stringify(actual), e = JSON.stringify(expected)
  if (a === e) { passed++; console.log('PASS  ' + name) }
  else         { failed++; console.log('FAIL  ' + name + `\n        expected ${e}, got ${a}`) }
}

const ANSWER = { success: true, message: 'Every token of this subject issued until now is revoked', sub: 'user_123', revokedAt: 1785690939, note: 'n' }
let requests = [], answer = [200, ANSWER]
const stub = createServer((req, res) => {
  let body = ''
  req.on('data', chunk => { body += chunk })
  req.on('end', () => {
    requests.push({ method: req.method, url: req.url, key: req.headers['x-api-key'], body: JSON.parse(body) })
    res.writeHead(answer[0], { 'Content-Type': 'application/json' })
    res.end(JSON.stringify(answer[1]))
  })
})
await new Promise(resolve => stub.listen(0, '127.0.0.1', resolve))

const KEY = 'pqa_' + 'a'.repeat(64)
const pq  = new PQAuth({ apiKey: KEY, baseUrl: `http://127.0.0.1:${stub.address().port}` })
const sent = () => requests.splice(0)
const thrown = async call => {
  try { await call(); return 'no error' }
  catch (e) { return e instanceof PQAuthError ? { code: e.code, status: e.status } : String(e) }
}

check('returns what the server answers', await pq.revokeSubject('user_123', 'password changed'), ANSWER)
check('POST /revoke-subject with sub and reason', sent(),
  [{ method: 'POST', url: '/revoke-subject', key: KEY, body: { sub: 'user_123', reason: 'password changed' } }])

await pq.revokeSubject('user_123')
check('without a reason, none is sent', sent()[0].body, { sub: 'user_123' })

check('an empty sub is refused here', await thrown(() => pq.revokeSubject('')), { code: 'MISSING_SUB' })
check('and nothing is sent', sent(), [])

answer = [403, { success: false, error: 'This API key (Verify only) is not allowed to call POST /revoke-subject.', code: 'key_scope' }]
const refused = await thrown(() => pq.revokeSubject('user_123'))
check('a key without permission is an error with its status', refused.status, 403)
check('called once: it is not retried on its own', sent().length, 1)

stub.close()
console.log(`\n${passed} passed, ${failed} failed`)
process.exit(failed ? 1 : 0)
