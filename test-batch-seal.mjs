#!/usr/bin/env node
/**
 * Batch seals - many records under one seal, each provable on its own.
 *
 * Offline: no API key, no network, no tokens. The batch in test-batch-seal-fixtures.json was sealed by the FIPSign server
 * code; the same file is checked by the Python SDK, so both must compute the same bytes. The shape of the tree is checked
 * against the definition in RFC 6962, written here on its own.
 *
 * Usage:  npm run build && node test-batch-seal.mjs
 */
import { createServer } from 'node:http'
import { createHash, createHmac } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { PQAuth, PQAuthError, batchProof, verifyProof, verifyProofOffline } from 'fipsign-sdk'

const GREEN = '\x1b[32m', RED = '\x1b[31m', BOLD = '\x1b[1m', RESET = '\x1b[0m'
let passed = 0, failed = 0
const check = (name, cond, why = '') => {
  if (cond) { passed++; console.log(GREEN + 'PASS' + RESET + '  ' + name) }
  else { failed++; console.log(RED + 'FAIL' + RESET + '  ' + name + '\n        ' + String(typeof why === 'string' ? why : JSON.stringify(why)).slice(0, 700)) }
}
const section = title => console.log('\n' + BOLD + title + RESET)
const thrown = async fn => { try { await fn(); return null } catch (err) { return err } }

const FX      = JSON.parse(readFileSync(new URL('./test-batch-seal-fixtures.json', import.meta.url), 'utf8'))
const records = FX.records.map(r => 'text' in r ? r.text : new Uint8Array(Buffer.from(r.base64, 'base64')))
const sha512  = (...parts) => createHash('sha512').update(Buffer.concat(parts.map(p => Buffer.from(p)))).digest()
const batchText = (count, root) => `FIPSIGN-BATCH-v1\ncount=${count}\nroot=${root}\n`
const sealedHash = (count, root) => sha512(batchText(count, root)).toString('hex')

// The root of a list of records as RFC 6962 defines it (split at the largest power of two below n)
function definedRoot(list, secretHex) {
  const leaves = list.map((record, i) => {
    const salt = createHmac('sha512', Buffer.from(secretHex, 'hex')).update(String(i)).digest().subarray(0, 32)
    return sha512([0], salt, typeof record === 'string' ? Buffer.from(record, 'utf8') : record)
  })
  const root = nodes => {
    if (nodes.length === 1) return nodes[0]
    let k = 1
    while (k * 2 < nodes.length) k *= 2
    return sha512([1], root(nodes.slice(0, k)), root(nodes.slice(k)))
  }
  return root(leaves).toString('hex')
}

// ── A stub FIPSign ───────────────────────────────────────────────────────────
let seen = [], answer = { status: 200, body: {} }
const server = createServer((req, res) => {
  let raw = ''
  req.on('data', c => { raw += c })
  req.on('end', () => {
    seen.push({ method: req.method, url: req.url, body: raw ? JSON.parse(raw) : undefined })
    res.writeHead(answer.status, { 'Content-Type': 'application/json' })
    res.end(JSON.stringify(answer.body))
  })
})
await new Promise(r => server.listen(0, '127.0.0.1', r))
const baseUrl = `http://127.0.0.1:${server.address().port}`
const pq      = new PQAuth({ apiKey: 'pqa_' + 'a'.repeat(64), baseUrl })
const reply   = (body, status = 200) => { seen = []; answer = { status, body } }
const created = { success: true, seal: FX.batch.seal, sealId: 'seal_1' }

section('the batch the server sealed')
check('its root is the one RFC 6962 defines for these records', definedRoot(records, FX.batch.secret) === FX.batch.root)
check('what was sealed is the text with the count and the root',
  JSON.parse(FX.batch.seal.signed).hash === sealedHash(FX.batch.count, FX.batch.root), FX.batch.seal.signed)
for (let i = 0; i < records.length; i++) {
  const proof = await batchProof(FX.batch, records, i)
  const got   = await verifyProofOffline(proof, { pinFingerprint: FX.fingerprint })
  check(`record ${i}: the proof is the same as before, and good`,
    JSON.stringify(proof) === JSON.stringify(FX.proofs[i]) && got.valid && got.index === i && got.count === records.length
    && Buffer.from(got.record).equals(Buffer.from(records[i])), got)
}
check('a proof carries nothing of the other records',
  !/004512|004513|last one/.test(JSON.stringify(FX.proofs[0])), FX.proofs[0])

section('a proof that was touched')
const good   = FX.proofs[1]
const offline = proof => verifyProofOffline(proof, { pinFingerprint: FX.fingerprint })
const flip    = hex => (hex[0] === '0' ? '1' : '0') + hex.slice(1)
for (const [what, proof, reason] of [
  ['the record changed',           { ...good, record: good.record.replace('874.0', '8.74') }, 'document_changed'],
  ['the salt changed',             { ...good, salt: flip(good.salt) },                        'document_changed'],
  ['a hash of the path changed',   { ...good, path: [flip(good.path[0]), ...good.path.slice(1)] }, 'document_changed'],
  ['another place in the batch',   { ...good, index: 0 },                                     'document_changed'],
  ['a shorter path',               { ...good, path: good.path.slice(1) },                     'not_a_proof'],
  ['a longer path',                { ...good, path: [...good.path, good.path[0]] },           'not_a_proof'],
  ['an index past the end',        { ...good, index: 7 },                                     'not_a_proof'],
  ['a count that is not a number', { ...good, count: '7' },                                   'not_a_proof'],
  ['an absurd count',              { ...good, count: 2 ** 40 },                               'not_a_proof'],
  ['a path that is not a list',    { ...good, path: 'aa' },                                   'not_a_proof'],
  ['two records',                  { ...good, recordBase64: 'AAAA' },                         'not_a_proof'],
  ['no record',                    { ...good, record: undefined },                            'not_a_proof'],
  ['bytes that are not base64',    { ...good, record: undefined, recordBase64: '%%%' },       'not_a_proof'],
  ['a seal file, not a proof',     FX.batch.seal,                                             'not_a_proof'],
  ['the batch file, not a proof',  FX.batch,                                                  'not_a_proof'],
  ['nothing',                      null,                                                      'not_a_proof'],
]) {
  const got = await offline(proof)
  check(what + ' → ' + reason, got.valid === false && got.reason === reason && got.failure === 'rejected' && got.record === undefined, got)
}
let got = await offline({ ...good, count: 8 })
check('another count is refused', got.valid === false && got.record === undefined, got)
got = await verifyProofOffline(good, { pinFingerprint: 'f'.repeat(64) })
check('the key of somebody else is refused', got.reason === 'untrusted_key', got)

section('createBatch')
reply(created, 201)
const made = await pq.seal.createBatch(records, { reference: 'r' })
check('one call, with the SHA-512 of the batch text and the reference',
  seen.length === 1 && seen[0].url === '/seal' && seen[0].body.reference === 'r'
  && seen[0].body.hash === sealedHash(records.length, made.batch.root) && made.batch.root === definedRoot(records, made.batch.secret), seen)
check('gives back what create() gives, and the batch', made.sealId === 'seal_1' && made.batch.fipsignBatch === 1 && made.batch.count === 7 && made.batch.seal === made.seal)
reply(created, 201)
const again = await pq.seal.createBatch(records)
check('every batch has its own secret', again.batch.secret !== made.batch.secret && again.batch.root !== made.batch.root)
for (const [what, list] of [['an empty list', []], ['a text', 'abc'], ['an object as a record', [{ m3: 1 }]], ['a number', ['a', 2]], ['a hole', new Array(2)], ['half a character', ['\ud800']]]) {
  reply(created, 201)
  const err = await thrown(() => pq.seal.createBatch(list))
  check(`refuses ${what}, without calling`, err instanceof PQAuthError && err.code === 'INVALID_DOCUMENT' && seen.length === 0, err)
}
reply({ success: false, error: 'Token limit reached', code: 'token_quota_exhausted' }, 429)
let err = await thrown(() => pq.seal.createBatch(['a']))
check('no tokens left: the error says so', err?.serverCode === 'token_quota_exhausted', err)

section('every size')
let wrong = []
for (const n of [1, 2, 3, 4, 5, 6, 7, 8, 9, 15, 16, 17, 31, 32, 33]) {
  const list = Array.from({ length: n }, (_, i) => `reading ${i}`)
  reply(created, 201)
  const { batch } = await pq.seal.createBatch(list)
  if (batch.root !== definedRoot(list, batch.secret)) wrong.push(`root of ${n}`)
  for (let i = 0; i < n; i++) {
    reply({ success: true, valid: true, sealId: 'seal_1' })
    const result = await verifyProof(await batchProof(batch, list, i), { baseUrl })
    if (!result.valid || result.record !== list[i] || seen[0].body.hash !== sealedHash(n, batch.root)) wrong.push(`${i} of ${n}`)
  }
}
check('every record of batches of 1 to 33 leads to the sealed root', wrong.length === 0, wrong)

section('batchProof refuses')
for (const [what, args, code] of [
  ['other records',        [FX.batch, [...records.slice(0, 6), 'other'], 0], 'INVALID_BATCH'],
  ['another order',        [FX.batch, [...records].reverse(), 0],            'INVALID_BATCH'],
  ['not all the records',  [FX.batch, records.slice(1), 0],                  'INVALID_BATCH'],
  ['a seal for the batch', [FX.batch.seal, records, 0],                      'INVALID_BATCH'],
  ['an index past the end', [FX.batch, records, 7],                          'INVALID_OPTIONS'],
  ['a negative index',     [FX.batch, records, -1],                          'INVALID_OPTIONS'],
]) {
  const error = await thrown(() => batchProof(...args))
  check(what, error instanceof PQAuthError && error.code === code, error)
}

section('verifyProof with FIPSign')
reply({ success: true, valid: true, sealId: 'seal_1', projectId: 'proj_1', sealedAt: 1 })
got = await pq.seal.verifyProof(good)
check('asks about the seal and the batch text, and gives the record back',
  got.valid && got.record === good.record && got.index === 1 && got.count === 7 && got.projectId === 'proj_1'
  && seen[0].url === '/seal/verify' && seen[0].body.hash === sealedHash(FX.batch.count, FX.batch.root), { got, seen })
reply({ success: true, valid: false, reason: 'annulled', sealId: 'seal_1', annulledAt: 2 })
got = await pq.seal.verifyProof(good)
check('an annulled seal: no record', !got.valid && got.reason === 'annulled' && got.record === undefined, got)
reply({ success: false, error: 'down' }, 503)
got = await pq.seal.verifyProof(good)
check('no answer is not a no', !got.valid && got.failure === 'unavailable' && got.reason === undefined, got)

server.close()
console.log('\n' + BOLD + `${passed} passed, ${failed} failed` + RESET)
process.exit(failed ? 1 : 0)
