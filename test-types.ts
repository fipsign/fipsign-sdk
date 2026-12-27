// What TypeScript code that uses the SDK can write. It is compiled, never run.
//
// Usage:  npm run build && npx tsc --noEmit --strict --target es2022 --module nodenext --moduleResolution nodenext test-types.ts
import type { PQAuth, PQToken, VerifyResult, VerifyCertResult, VerifyCrlResult } from 'fipsign-sdk'

declare const pq: PQAuth
declare const token: PQToken
declare const key: string | undefined

export async function usage() {
  // A mandate is bound to the agent's key, or says that it is a bearer one
  const terms = { agentId: 'a', issuedBy: 'b', scope: ['c'], budgetTotal: 1, expiresInSeconds: 60 }
  await pq.mandate.emit({ ...terms, agentPublicKey: 'base64' })
  await pq.mandate.emit({ ...terms, bearer: true })
  await pq.mandate.emit({ ...terms, ...(key ? { agentPublicKey: key } : { bearer: true }) })
  // @ts-expect-error neither one
  await pq.mandate.emit(terms)
  // @ts-expect-error both at once
  await pq.mandate.emit({ ...terms, agentPublicKey: 'base64', bearer: true })

  // Once `valid` is checked, the data is there: no `!`, no `?.`
  const result = await pq.verify(token)
  if (result.valid) result.payload.sub.toUpperCase()
  else if (result.failure === 'rejected') result.error?.toUpperCase()

  const { valid, payload } = await pq.verify(token)
  if (valid) payload.sub.toUpperCase()

  // And not before
  // @ts-expect-error the payload of a result that was not checked may be null
  ;(await pq.verify(token)).payload.sub

  const zes = await pq.zes.verify(token, { a: 1 }, 'salt')
  if (zes.valid && zes.dataMatches) zes.payload.sub.toUpperCase()
  else zes.error?.toUpperCase()

  const cert = await pq.ca.verifyX509Cert('pem', 'pem')
  if (cert.valid) cert.subject.toUpperCase()
  else cert.error.toUpperCase()

  const crl = await pq.ca.verifyCrl(await pq.ca.getCrl(), 'pem')
  if (crl.valid) crl.generatedAt.toFixed()
  else crl.error.toUpperCase()

  // What compiled before 0.34.0 still does
  const before: VerifyResult = await pq.verify(token)
  before.payload?.sub
  before.failure
  before.error
  before.retryAfter
  const zesBefore: VerifyResult & { dataMatches: boolean } = zes
  const certBefore: VerifyCertResult = cert
  certBefore.certId
  certBefore.error
  const crlBefore: VerifyCrlResult = crl
  crlBefore.generatedAt
  return zesBefore
}
