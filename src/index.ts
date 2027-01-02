/**
 * fipsign-sdk
 *
 * Post-quantum signing SDK for Node.js and the browser.
 * Uses ML-DSA-44, ML-DSA-65, or ML-DSA-87 (NIST FIPS 204) — resistant to quantum computers.
 *
 * Sign anything: users, orders, documents, devices, events.
 * The only required field is `sub` — any string identifying the entity.
 */

import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js'
import { hmac } from '@noble/hashes/hmac.js'
import { sha512 } from '@noble/hashes/sha2.js'

// ─── Types ────────────────────────────────────────────────────────────────────

export interface PQAuthOptions {
  apiKey:       string
  baseUrl?:     string
  timeout?:     number
  localVerify?: boolean
  projectId?:   string
  /**
   * With `localVerify: true`, also refuse the tokens revoked with revoke() and revokeSubject(). The project's revocation
   * list is fetched from FIPSign and renewed every minute (free, no token cost), so a revocation takes effect within
   * about a minute, and at once for what this client revokes. Without it, local verification accepts a revoked token
   * until it expires. It does nothing without `localVerify`: POST /verify always checks.
   */
  checkRevocations?: boolean
  /**
   * With `checkRevocations`: for how long the list is still used when it cannot be renewed. After that, verify() answers
   * `failure: 'unavailable'`. From 60; default 3600 (1 hour).
   */
  maxRevocationAgeSeconds?: number
}

export interface SignOptions {
  sub:               string
  expiresInSeconds?: number
  /**
   * Any additional fields are stored in the token payload and returned on verify().
   * Field names starting with `_` are reserved for the server. `_iss` (issuer) and `_iatms`
   * (issued at, in milliseconds) are set automatically and ignored if provided; any other `_`
   * field makes the request fail with HTTP 400 (for example `_mandate`, which only Mandate
   * tokens carry).
   */
  [key: string]:     unknown
}

export interface PQToken {
  payload:   string
  signature: string
  algorithm: string
  issuedAt:  number
}

export interface SignResult {
  token: PQToken
  meta: {
    algorithm:        string
    standard:         string
    quantumResistant: boolean
    expiresIn:        number
    issuedFor:        string
    projectId:        string
    tokenCost:        number
    source:           'free' | 'pack' | 'free+pack'
  }
  usage: {
    freeRemaining:  number
    packRemaining:  number
    totalRemaining: number
    month:          string
  }
}

/** What signJwt() returns. The same as sign(), with the token written as a JWT. */
export interface JwtSignResult {
  /** "header.claims.signature". Send it as `Authorization: Bearer <token>`. */
  token: string
  meta:  SignResult['meta'] & { format: 'jwt'; issuer: string }
  usage: SignResult['usage']
}

/**
 * Why verify() answered `valid: false`.
 *
 * - `'rejected'`        FIPSign looked at the token and it is not acceptable: bad signature, expired, revoked,
 *                       malformed, issued for another project, or a Mandate token. Answer 401.
 * - `'rate_limited'`    Your API key sent too many requests in the current minute. The token was NOT checked:
 *                       wait `retryAfter` seconds and try again.
 * - `'quota_exhausted'` Your free tokens and your packs are used up. The token was NOT checked and waiting
 *                       does not help: buy a pack from the dashboard.
 * - `'unavailable'`     FIPSign could not answer: timeout, network failure, a server error, or an invalid API key.
 *                       The token was NOT checked.
 *
 * Only `'rejected'` says something about the token. Do not log a user out because of the other three.
 */
export type VerifyFailure = 'rejected' | 'rate_limited' | 'quota_exhausted' | 'unavailable'

interface AcceptedToken {
  valid:   true
  payload: TokenPayload
  /** true: checked on your machine (`localVerify`). */
  local?:  boolean
  /** verify() never sets it. zes.verify() does when a valid token cannot be compared with the data. */
  error?:  string
  failure?:    undefined
  retryAfter?: undefined
}

interface RefusedToken {
  valid:   false
  payload: null
  error?:  string
  local?:  boolean
  /** Why `valid` is false. See VerifyFailure. */
  failure?:    VerifyFailure
  /** Seconds to wait before trying again. Only present with `failure: 'rate_limited'`. */
  retryAfter?: number
}

/** Check `valid` first: TypeScript then knows which of the two it is. */
export type VerifyResult = AcceptedToken | RefusedToken

export interface TokenPayload {
  sub: string
  iat: number
  exp: number
  [key: string]: unknown
}

export interface RevokeResult {
  success:   boolean
  message:   string
  revokedAt: number
  sub:       string
  expiresAt: number
  note:      string
}

export interface RevokeSubjectResult {
  success:   boolean
  message:   string
  sub:       string
  /** Unix seconds: what was signed for `sub` until this instant is revoked. */
  revokedAt: number
  note:      string
}

export interface UsageResult {
  current: {
    month:          string
    freeUsed:       number
    freeRemaining:  number
    freeLimit:      number
    packRemaining:  number
    totalRemaining: number
    /** The balance the account is warned at, by email and by the balance.low webhook. Set in the dashboard. */
    lowBalanceThreshold?: number
  }
  monthlyHistory: {
    month:      string
    tokensUsed: number
    fromFree:   number
    fromPack:   number
    operations: number   // calls of the month that cost tokens
  }[]
  packs: {
    id:              string
    packType:        string
    tokensPurchased: number
    purchasedAt:     number
    paymentRef:      string | null
  }[]
  developer: { email: string }
  note:       string
}

export type WebhookEventType =
  | 'token.revoked'
  | 'certificate.revoked'
  | 'certificate.expiring'
  | 'ca.changed'
  | 'keys.rotated'
  | 'api_key.created'
  | 'api_key.revoked'
  | 'mandate.denied'
  | 'mandate.budget_low'
  | 'mandate.budget_exhausted'
  | 'mandate.narrowed'
  | 'mandate.suspended'
  | 'mandate.resumed'
  | 'mandate.revoked'
  | 'mandate.revoked_all'
  | 'balance.low'
  | 'balance.exhausted'
  | 'webhook.test'          // only sent by the test button of the dashboard

/** What FIPSign sends to a webhook address: verifyWebhook() returns it. */
export interface WebhookEvent {
  /** One per event, the same on every retry and resend: keep it to ignore repeats. */
  id:        string
  type:      WebhookEventType
  /** When it happened, ISO 8601. */
  timestamp: string
  /** Depends on `type`: see the webhooks section of the developer guide. */
  data:      Record<string, any>
}

export interface VerifyWebhookOptions {
  /** How far from now, either way, the signed time of the request may be. Default 300. */
  toleranceSeconds?: number
}

export interface HealthResult {
  status:           string
  algorithm:        string
  standard:         string
  quantumResistant: boolean
  version:          string
}

// ─── Certificate Authority types ──────────────────────────────────────────────

/** What a CA signs with, and the kind of key it certifies. */
export type CaAlgorithm = 'ML-DSA-65' | 'ML-DSA-87'

/**
 * `active`: the CA that issues. `retired`: replaced, its certificates keep being valid. `compromised`: nothing it signed
 * is to be accepted.
 */
export type CaStatus = 'active' | 'retired' | 'compromised'

export interface PQCert {
  type:       'CA_ROOT' | 'CA_CERT'
  id:         string
  subject:    string
  publicKey:  string
  caId?:      string
  issuedAt:   number
  expiresAt?: number
  algorithm:  CaAlgorithm
  standard:   'NIST FIPS 204'
  meta?:      Record<string, unknown>
  signature:  string
}

export interface CaIssueCertOptions {
  subject:          string
  publicKey:        string
  /** 60 seconds to 10 years. */
  expiresInSeconds: number
  /** PQCert CAs only. */
  meta?:            Record<string, unknown>
  /** X.509 CAs only: the O (organization) and OU (unit) of the certificate's name, 64 characters at most. */
  organization?:       string
  organizationalUnit?: string
}

export interface CaIssueCertResult {
  certificate: PQCert | string  // PQCert for the pqcert format, PEM string for x509
  meta: {
    certId:    string
    caId:      string
    subject:   string
    issuedAt:  number
    expiresAt: number
    algorithm: string
    standard:  string
    format?:   string  // 'pqcert' | 'x509' — present for x509 CAs
    sizeNote?: string  // x509 only: size advisory
    caExpiry?: {       // present only when expiresInSeconds was truncated to fit CA root lifetime
      truncated:                  boolean
      requestedExpiresInSeconds:  number
      resolvedExpiresInSeconds:   number
    }
  }
  usage: {
    freeRemaining:  number
    packRemaining:  number
    totalRemaining: number
  }
}

export interface CaRevokeCertResult {
  certId:    string
  revokedAt: number
  reason:    string | null | undefined  // null when no reason was given, undefined for PQCert CAs
  format?:   string  // 'x509' — present for x509 CAs only
  usage: {
    freeRemaining:  number
    packRemaining:  number
    totalRemaining: number
  }
}

export interface CaCertStatus {
  revoked:   boolean
  expired:   boolean
  revokedAt: number | null
  expiresAt: number
  /** What became of the CA that issued it. */
  caStatus?: CaStatus
}

export interface CaGetCertResult {
  certificate: PQCert | string  // PQCert for the pqcert format, PEM string for x509
  status:      CaCertStatus
  meta?: {     // x509 only: additional certificate metadata
    certId:    string
    caId:      string
    subject:   string
    format:    string
    algorithm: string
  }
}

export interface CrlEntry {
  certId:    string
  revokedAt: number
  reason:    string | null
  /** X.509 CAs: the serial number of the revoked certificate, in hex. It is what a certificate is recognized by. */
  serial?:   string
}

export interface CaGetCrlResult {
  caId:        string
  subject:     string
  crl:         CrlEntry[]
  generatedAt: number
  raw?:        Record<string, unknown>  // the full signed list (SignedCrl), the one ca.verifyCrl() checks
}

/**
 * The revocation list as the CA signs it: the `crl` field of the answer of GET /ca/crl, kept in `raw` by ca.getCrl().
 * The signature is ML-DSA (the variant of the CA, in `algorithm`) over the canonical JSON of this object without `signature` (keys sorted at every level).
 */
export interface SignedCrl {
  caId:         string
  subject:      string
  format:       'pqcert' | 'x509'
  algorithm:    CaAlgorithm
  generatedAt:  number
  revokedCerts: CrlEntry[]
  signature:    string  // base64
}

export type VerifyCrlResult =
  | {
      valid: true
      /**
       * Unix time (seconds) at which the CA generated and signed the list. The signature covers it, so it cannot be moved
       * forward: how old a list you are willing to accept is up to you (`Date.now() / 1000 - generatedAt`).
       */
      generatedAt: number
      error?: undefined
    }
  | { valid: false; generatedAt?: undefined; error: string }

export type VerifyCertResult =
  | {
      valid: true
      /** A PQCert for a PQCert CA, the PEM string for an X.509 CA. */
      cert:  PQCert | string
      /** Who the certificate belongs to. */
      certId:    string
      subject:   string
      publicKey: string   // base64
      expiresAt: number   // Unix seconds
      error?: undefined
    }
  | {
      valid: false
      error: string
      cert?:      undefined
      certId?:    undefined
      subject?:   undefined
      publicKey?: undefined
      expiresAt?: undefined
    }

/** One CA of the project, as ca.getRoot() lists it. */
export interface CaInfo {
  caId:      string
  subject:   string
  format:    'pqcert' | 'x509'
  algorithm: CaAlgorithm
  status:    CaStatus
  expiresAt: number
  /** Names the CA by its public key. It is what ca.getCrl({ keyId }) takes. */
  keyId:     string
}

export interface CaRootResult {
  /** The CA that issues today. These fields are null after a CA was declared compromised, until another one is made. */
  caId:            string | null
  subject:         string | null
  format:          'pqcert' | 'x509' | null
  algorithm:       CaAlgorithm | null
  expiresAt:       number | null
  /** The CA_ROOT object of a PQCert CA, or the PEM string of an X.509 CA. */
  rootCertificate: PQCert | string | null
  /** What a verifier should accept today: the root of the active CA and of the retired ones. Pass it to ca.authenticate(). */
  acceptedRoots:   (PQCert | string)[]
  /** Every CA the project has had. */
  cas:             CaInfo[]
}

export interface CaAuthenticateOptions {
  /** The certificate that was presented: a PQCert object, or a PEM string (X.509). */
  certificate:       PQCert | string
  /**
   * The root certificate of your CA, which you keep yourself: it is what the certificate is checked against. After a CA
   * is replaced, pass both roots in an array while devices are being changed: the one that issued the certificate is used.
   */
  rootCertificate:   PQCert | string | (PQCert | string)[]
  /** The challenge you made with createChallenge() for this attempt. */
  challenge:         string
  /** The name of your service, the same the device passed to signChallenge(). */
  audience:          string
  /** What the device answered: signChallenge(). */
  signature:         string
  /**
   * The revocation list to check against (the result of ca.getCrl()). Leave it out and the SDK asks FIPSign for it and
   * keeps it for 5 minutes. Pass your own to decide when it is downloaded, for example on a gateway with no connection;
   * with several roots, pass an array with the list of each CA.
   */
  crl?:              CaGetCrlResult | SignedCrl | (CaGetCrlResult | SignedCrl)[]
  /** The oldest revocation list accepted, counted from the moment the CA signed it. Default 3600 (one hour), at least 360. */
  maxCrlAgeSeconds?: number
}

export type CaAuthenticateErrorCode =
  | 'INVALID_ARGUMENT'    // something in the options is missing or of the wrong type
  | 'INVALID_CERT'        // not a certificate issued by this CA
  | 'CERT_EXPIRED'        // it, or the root, is past its date
  | 'CERT_NOT_YET_VALID'
  | 'INVALID_SIGNATURE'   // whoever answered does not hold the private key of the certificate
  | 'CERT_REVOKED'
  | 'CRL_UNAVAILABLE'     // the list could not be obtained, so revocation could not be checked
  | 'INVALID_CRL'         // the list is not one this CA signed
  | 'CRL_TOO_OLD'
  | 'CA_COMPROMISED'      // the CA that issued it was declared compromised: remove its root certificate

export type CaAuthenticateResult =
  | { valid: true;  certId: string; subject: string; publicKey: string; expiresAt: number; meta?: Record<string, unknown> }
  | { valid: false; code: CaAuthenticateErrorCode; error: string }

export interface SignChallengeOptions {
  /** The device's own certificate. */
  certificate: PQCert | string
  /** The private key that goes with it: from generateKeyPair() (JavaScript) or generate_key_pair() (Python). */
  secretKey:   string
  /** The challenge the service sent. */
  challenge:   string
  /** The name of the service that is asking. A signature made for one service is refused by any other. */
  audience:    string
}

// ─── Mandate types ────────────────────────────────────────────────────────────

/** `'expired'` is an active or suspended mandate whose time is over. A revoked one stays `'revoked'`. */
export type MandateStatus = 'active' | 'suspended' | 'revoked' | 'expired'

/**
 * A budget, a cost or a maximum. A mandate without `decimals` counts whole units: integers (`25`). A mandate with `decimals`
 * takes and gives decimal strings (`"12.5"`), so that no amount is ever rounded.
 */
export type MandateAmount = number | string

/** The rules of one action of the scope. */
export interface MandateActionLimit {
  /** The price of the action: every verify must declare exactly this cost, so the caller does not choose it. */
  cost?:       MandateAmount
  /** The most one call may cost. Not together with `cost`. */
  maxPerCall?: MandateAmount
  /** The most all the calls of this action may add up to. */
  maxTotal?:   MandateAmount
  /** How many times the action may be granted. Always a whole number. */
  maxCalls?:   number
}

/** By action name: each one must be in the scope. */
export type MandateLimits = Record<string, MandateActionLimit>

export interface Mandate {
  id:               string
  agentId:          string
  issuedBy:         string
  scopeOriginal:    string[]
  scopeCurrent:     string[]
  /** Your label for what is counted ("USDC", "emails"), when the mandate was emitted with one. */
  unit?:            string
  /** Present when the amounts of this mandate are decimal strings, with up to this many places. */
  decimals?:        number
  /** null: no limit. 0: a budget of nothing. */
  budgetTotal:      MandateAmount | null
  budgetConsumed:   MandateAmount
  /** null when `budgetTotal` is null: use `budgetConsumed` to see the usage. */
  budgetRemaining:  MandateAmount | null
  limits?:          MandateLimits
  /** What each action has spent and how many times it was granted. */
  consumedByAction: Record<string, MandateAmount>
  callsByAction:    Record<string, number>
  status:           MandateStatus
  issuedAt:         number
  expiresAt:        number
  /** Seconds left until `expiresAt`; 0 once the mandate has expired. */
  expiresInSeconds: number
  updatedAt:        number
  /** true when the mandate was emitted with `agentPublicKey`: every verify then needs the agent's signature. */
  requiresAgentSignature: boolean
  /**
   * Present, and true, when an emergency rotation of the project keys cut this mandate: `status` is then 'revoked' and it
   * can never be verified again.
   */
  keyRevoked?:      boolean
}

export interface MandateEmitFields {
  agentId:          string
  issuedBy:         string
  scope:            string[]
  /**
   * The most the mandate can spend, in your own unit: money, e-mails, records, anything countable. `null` for no limit; `0` is
   * a budget of nothing (only calls that cost 0 pass).
   */
  budgetTotal:      MandateAmount | null
  expiresInSeconds: number
  /** Your label for what is counted ("USDC", "emails"), up to 32 characters. FIPSign gives it no meaning. */
  unit?:            string
  /**
   * 0 to 18 (2 for cents, 6 for USDC, 8 for BTC, 18 for ETH). With it, every amount of the mandate (budgetTotal, cost,
   * maximums) is a decimal string such as "12.5". Without it, amounts are integers.
   */
  decimals?:        number
  /**
   * Rules per action.
   * @example { pay: { maxPerCall: "100", maxTotal: "500" }, send_email: { cost: 1, maxCalls: 50 } }
   */
  limits?:          MandateLimits
  /**
   * Your own id for this call (a ticket, a request id): 1 to 128 characters, no control characters. It is written inside the
   * audit event, so the receipt covers it, and you can find the event with it (mandate.queryEvents).
   */
  correlationId?:   string
}

/**
 * What mandate.emit() takes: the fields above and, of the next two, exactly one. A mandate is bound to the key of its
 * agent unless a bearer one is asked for.
 */
export type MandateEmitOptions = MandateEmitFields & (
  | {
      /**
       * Base64 ML-DSA public key of the agent (any of the three variants; generateAgentKeyPair() makes one). Every
       * mandate.verify() must then carry an `agentSignature` made with the matching private key (see signAgentCall()).
       * The private key never reaches FIPSign.
       */
      agentPublicKey: string
      bearer?:        false
    }
  | {
      /** A bearer mandate: anyone holding the token and an API key of the project can use it. */
      bearer:          true
      agentPublicKey?: undefined
    }
)

export interface MandateEmitResult {
  mandate: {
    id:          string
    agentId:     string
    issuedBy:    string
    scope:       string[]
    unit?:       string
    decimals?:   number
    budgetTotal: MandateAmount | null
    limits?:     MandateLimits
    expiresAt:   number
    status:      MandateStatus
    token:       PQToken
    /** Present (true) only when the mandate was emitted with `agentPublicKey`. */
    requiresAgentSignature?: true
  }
  usage: {
    freeRemaining:  number
    packRemaining:  number
    totalRemaining: number
    month:          string
  }
  /** FIPSign's signature over the event "emitted" of this mandate. Keep it: see MandateReceipt. */
  receipt?: MandateReceipt
}

/**
 * Reasons for a denied mandate.verify(). The type stays open on purpose: failures that never
 * reach the mandate checks (invalid API key, rate limit, network error) put their own message in `reason`.
 */
export type MandateDenyReason =
  | 'invalid_signature'
  | 'mandate_expired'
  | 'mandate_revoked'
  | 'mandate_suspended'
  | 'scope_not_authorized'
  | 'budget_exhausted'
  | 'cost_mismatch'
  | 'cost_over_limit'
  | 'action_calls_exhausted'
  | 'action_budget_exhausted'
  | 'authorization_voided'
  | 'agent_signature_required'
  | 'agent_signature_invalid'
  | 'agent_signature_mismatch'
  | 'agent_signature_replayed'
  | 'mandate_has_no_agent_key'

/**
 * Why mandate.verify() answered `result: 'denied'`. The values of VerifyFailure, plus `'outcome_unknown'`.
 *
 * - `'rejected'`        FIPSign looked at the call and refused it (`reason` says why: scope, budget, expired, revoked,
 *                       suspended, agent signature...) or the request was not well formed. Nothing was consumed.
 * - `'rate_limited'`    Too many requests in the current minute, for your API key or for this mandate (`reason` says which).
 *                       Nothing was consumed: wait `retryAfter` seconds and try again.
 * - `'quota_exhausted'` Your free tokens and your packs are used up. Nothing was consumed (the mandate budget is given
 *                       back) and waiting does not help: buy a pack from the dashboard.
 * - `'unavailable'`     FIPSign answered but could not check the call (an invalid API key, or `code:
 *                       'idempotency_in_progress'`: the first call with that key has not finished). Nothing was consumed by this one.
 * - `'outcome_unknown'` NO usable answer arrived: timeout, network failure, an answer that could not be read, or a server
 *                       error. FIPSign may have granted the call, used up its budget and charged its tokens without you
 *                       ever hearing about it. Do not act as if it was granted. If you sent an `idempotencyKey`, send the
 *                       SAME call again with it: you get `granted` and nothing is spent twice (`replayed: true` if the first
 *                       one had been applied). With `agentSignature`, sign the call again if the signature has expired.
 *                       Without a key, compare `budgetConsumed` of mandate.get(id) with the value you had before.
 *
 * Decide on `failure`, not on the text of `reason`. A call that was not granted is always `result: 'denied'`, so code
 * that only checks `result !== 'granted'` keeps working: it never acts on a call that may not have been granted.
 */
export type MandateVerifyFailure = VerifyFailure | 'outcome_unknown'

/**
 * Why a receipt asked for with `receipt: true` is not in a denial.
 *
 * - `'token_quota_exhausted'` The receipt of a denial costs tokens and there were none.
 * - `'denial_limit_reached'`  Past the first 20 denials of that reason in an hour, per mandate, denials are only counted, so
 *                             there is no event to sign. Nothing is charged.
 */
export type MandateReceiptOmitted = 'token_quota_exhausted' | 'denial_limit_reached'

export interface MandateVerifyResult {
  result:               'granted' | 'denied'
  reason?:              MandateDenyReason | (string & {})
  /** Why `result` is 'denied'. Absent when granted. See MandateVerifyFailure. */
  failure?:             MandateVerifyFailure
  /** Seconds to wait before trying again. Only present with `failure: 'rate_limited'`. */
  retryAfter?:          number
  /**
   * Which mandate this was, its agent and who gave the permission, as its signed token says (0.36.0). Present when
   * FIPSign recognised the token as a mandate of your project: granted, or denied by a check of the mandate. Absent when
   * it did not (`reason: 'invalid_signature'`) and when there was no answer from it.
   */
  mandateId?:           string
  agentId?:             string
  issuedBy?:            string
  actionMatched?:       string
  /** Only when granted. true: the call was signed with the agent's key. false: the mandate has no agent key. */
  agentSignatureVerified?: boolean
  /** The number of this authorization: what mandate.void() takes to give it back. Only when granted. */
  authorizationSeq?:    number
  /** true: this `idempotencyKey` had already been granted. The same authorization again; nothing was spent now. */
  replayed?:            boolean
  /** What is left of the total budget after this call. null: the mandate has no total limit. */
  budgetRemaining?:     MandateAmount | null
  /** What is left of this action's `maxTotal`, when it has one. */
  actionBudgetRemaining?: MandateAmount
  /** How many more times this action can be granted, when it has `maxCalls`. */
  actionCallsRemaining?:  number
  expiresInSeconds?:    number
  /** With `scope_not_authorized`. */
  authorizedScope?:     string[]
  /** With `budget_exhausted`. */
  budgetConsumedUnits?: MandateAmount
  budgetTotalUnits?:    MandateAmount
  /** With `cost_mismatch`: the price of the action. */
  requiredCost?:        MandateAmount
  /** With `cost_over_limit`. */
  maxPerCall?:          MandateAmount
  /** With `action_budget_exhausted`. */
  actionConsumedUnits?: MandateAmount
  actionMaxTotalUnits?: MandateAmount
  /** With `action_calls_exhausted`. */
  actionCalls?:         number
  actionMaxCalls?:      number
  /** FIPSign's error code, when the answer carries one: 'rate_limited', 'token_quota_exhausted', 'idempotency_key_reused'... */
  code?:                string
  usage?: {
    freeRemaining:  number
    packRemaining:  number
    totalRemaining: number
    month:          string
  }
  /** Only with `receipt: true` in the options, and only when FIPSign recorded the call (granted, or denied by a mandate check). */
  receipt?: MandateReceipt
  /** Only on a denial of a call that asked for a receipt: why there is none (0.42.0). The answer to the call is the same. */
  receiptOmitted?: MandateReceiptOmitted | (string & {})
}

export interface MandateVerifyOptions {
  /** Required when the mandate was emitted with `agentPublicKey`. Made by signAgentCall(); single use. */
  agentSignature?: PQToken
  /**
   * Grant only if the agent proved that it holds the mandate's key. A mandate emitted without `agentPublicKey` asks for
   * no signature, so nothing sent with it is checked: with this it is denied (`mandate_has_no_agent_key`), and nothing is
   * spent. For the service that runs the action.
   */
  requireAgentSignature?: boolean
  /**
   * What this call acts on (a claim number, a file id): 1 to 256 characters. Written in the audit event and searchable with
   * mandate.queryEvents({ resource }). With `agentSignature`, pass the same `resource` to signAgentCall().
   */
  resource?: string
  /**
   * Your id for this operation (an invoice number, a job id): 1 to 128 characters. Sending the same call again with it returns
   * the same authorization and spends nothing, so a call whose answer was lost can be repeated safely. Reusing it for another
   * action, cost or resource is refused (`code: 'idempotency_key_reused'`).
   */
  idempotencyKey?: string
  /**
   * `true` asks FIPSign for its signature over the event this call produced (`receipt` in the answer), granted or denied.
   * Signing takes a little time, so it is off by default: ask for it on the calls you may have to prove later.
   */
  receipt?: boolean
  /** Your own id for this call: written inside the audit event, so the receipt covers it, and usable as a filter (mandate.queryEvents). */
  correlationId?: string
}

export interface MandatePatchResult {
  id:         string
  status:     MandateStatus
  scope?:     string[]
  budgetTotal?: MandateAmount | null
  limits?:      MandateLimits
  updatedAt?: number
  /** Only present when suspend() is called on an already-suspended mandate. */
  message?:   string
  /** FIPSign's signature over the event this change produced. Keep it: see MandateReceipt. Absent when nothing changed. */
  receipt?:   MandateReceipt
}

export interface MandateGetResult {
  mandate: Mandate
}

/**
 * What narrow() can lower. A list of actions narrows the scope; the object form also lowers the budget and the maximums, or adds
 * a maximum where there was none. A fixed `cost` cannot be changed.
 */
export interface MandateNarrowChanges {
  scope?:       string[]
  budgetTotal?: MandateAmount
  limits?:      Record<string, Pick<MandateActionLimit, 'maxPerCall' | 'maxTotal' | 'maxCalls'>>
}

/** Which authorization to give back: the `authorizationSeq` of the verify, or its `idempotencyKey`. */
export type MandateAuthorizationRef =
  | { authorizationSeq: number; idempotencyKey?: never }
  | { idempotencyKey: string; authorizationSeq?: never }

export interface MandateVoidResult {
  mandateId:        string
  authorizationSeq: number
  action:           string
  cost:             MandateAmount
  /** true: it had already been given back. Nothing more was returned now. */
  alreadyVoided?:   boolean
  budgetRemaining:  MandateAmount | null
  actionBudgetRemaining?: MandateAmount
  actionCallsRemaining?:  number
  /** FIPSign's signature over the event "verify_voided". */
  receipt?:         MandateReceipt
}

/** Whose mandates revokeAll() ends: one of the two. */
export type MandateRevokeAllTarget =
  | { agentId: string; issuedBy?: never }
  | { issuedBy: string; agentId?: never }

export interface MandateRevokeAllOptions {
  /** Why: written in the log of each mandate and in your account's activity. Up to 256 characters. */
  reason?:        string
  correlationId?: string
}

/** FIPSign's signature over a revokeAll(): what was ended, and until when. Check it with verifyMandateRevocation(). */
export interface MandateRevocationReceipt {
  /** The text that was signed: canonical JSON of { v, kind, projectId, by, value, at, revokedBeforeMs }. */
  signed:         string
  signature:      string
  algorithm:      MlDsaVariant
  keyFingerprint: string
}

export interface MandateRevokeAllResult {
  message:   string
  agentId?:  string
  issuedBy?: string
  /** Unix seconds: everything emitted until then is revoked. */
  revokedAt: number
  note:      string
  receipt?:  MandateRevocationReceipt
}

export interface MandateListOptions {
  /** Only the mandates of this agent, or of this issuer (both: only those that match both). */
  agentId?:  string
  issuedBy?: string
  /**
   * Only the mandates that are in this status now, as each one reports it: a mandate cut by revokeAll() or by an emergency
   * key rotation is `'revoked'`, and one whose time is over is `'expired'` for the day it stays listed.
   */
  status?:   MandateStatus
  /** Page size. The server validates it (it sets the default and the maximum). */
  limit?:  number
  /** The `nextCursor` of the previous page, exactly as received. Omit it for the first page. */
  cursor?: string
}

export interface MandateListResult {
  mandates:   Mandate[]
  /** Number of mandates in THIS page. A page can hold fewer than `limit`, even none. */
  count:      number
  /** Pass it as `cursor` to get the next page. null on the last page. */
  nextCursor: string | null
}

// ─── Mandate audit types: events, receipts, export ────────────────────────────

/** What can be recorded about a mandate. The audit log keeps one event per occurrence. */
export type MandateEventType =
  | 'emitted'
  | 'verify_granted'
  | 'verify_denied'
  | 'verify_released'
  | 'verify_replayed'
  | 'verify_voided'
  | 'narrowed'
  | 'suspended'
  | 'resumed'
  | 'revoked'
  | 'chain_started'
  | 'checkpoint'
  | 'denials_omitted'
  | 'log_limit_reached'

/**
 * One entry of the audit log of a mandate. Entries are chained: `hash` is the SHA-256 (lowercase hex) of
 * `prevHash + "\n" + body`, where `prevHash` is the `hash` of the entry before it (64 zeros for the first).
 * `body` is a string: the exact text that was hashed (canonical JSON). Parse it to read the event; never re-serialize it.
 */
export interface MandateEvent {
  seq:      number
  type:     MandateEventType | (string & {})
  /** Unix seconds. */
  at:       number
  prevHash: string
  hash:     string
  body:     string
}

/**
 * FIPSign's signature over one event of one mandate, returned by mandate.emit(), the PATCH methods and, when you ask for
 * it, mandate.verify(). Keep it: it commits to the whole history of the mandate up to that event, so the history cannot be
 * rewritten later without the receipt showing it. Check it with mandate.verifyReceipt() or verifyMandateReceipt().
 */
export interface MandateReceipt {
  /** The text that was signed: canonical JSON of { v, kind, projectId, mandateId, seq, hash, at }. */
  signed:         string
  /** Base64, ML-DSA detached signature (FIPS 204) made with the project key. */
  signature:      string
  algorithm:      MlDsaVariant
  /** SHA-256 (lowercase hex) of the public key that made the signature. */
  keyFingerprint: string
  event:          MandateEvent
}

/** Optional input of the calls that change a mandate (narrow, suspend, resume, revoke). */
export interface MandateChangeOptions {
  /**
   * Your own id for this call (a ticket, a request id): 1 to 128 characters, no control characters. It is written inside the
   * event, so the receipt covers it, and you can find the event with it (mandate.queryEvents).
   */
  correlationId?: string
}

/** One public key of the project, as GET /public-keys lists it. */
export interface MandatePublicKey {
  /** SHA-256 (lowercase hex) of the public key bytes: the value a receipt carries as `keyFingerprint`. */
  fingerprint: string
  algorithm:   MlDsaVariant
  /** Base64. */
  publicKey:   string
  status:      'current' | 'retired'
  /** Unix seconds: when FIPSign wrote the key down (not when the key was made). */
  recordedAt:  number
  /** Unix seconds: when the project rotated it away. null for the current key and for a key retired before the history existed. */
  retiredAt:   number | null
  /**
   * Unix seconds: when an emergency rotation stopped accepting this key; null otherwise. FIPSign always sends it; optional
   * because an export saved before emergency rotations existed does not have it.
   */
  revokedAt?:  number | null
}

export interface MandatePublicKeysResult {
  projectId: string
  /** The current key first, then the retired ones, the most recently retired first. */
  keys:      MandatePublicKey[]
  count:     number
}

export interface MandateEventsOptions {
  /** Return the events after this seq (0 or more). Default 0. */
  after?: number
  /** Page size, 1 to 500. Default 100. */
  limit?: number
}

export interface MandateEventsResult {
  mandateId: string
  events:    MandateEvent[]
  count:     number
  /** Pass it as `after` to get the next page. null on the last page. */
  nextAfter: number | null
  /** The end of the chain as it is right now, or null when the mandate has no log yet. */
  head:      { seq: number; hash: string; lastCheckpointSeq: number } | null
}

/** Filters of mandate.queryEvents(). Every one is an exact match, except the period (from <= at <= to, Unix seconds). */
export interface MandateEventsQuery {
  mandateId?:     string
  type?:          MandateEventType
  action?:        string
  /** The id of an API key: the first 16 characters of its hash, as the dashboard lists it. */
  keyId?:         string
  correlationId?: string
  /** The `resource` a verify named. */
  resource?:      string
  /** The trace id of the W3C "traceparent" header of the call (32 lowercase hex characters). */
  traceId?:       string
  from?:          number
  to?:            number
  /** Page size, 1 to 200. Default 50. */
  limit?:         number
  /** The `nextCursor` of the previous page, exactly as received. */
  cursor?:        string
}

export interface MandateProjectEvent extends MandateEvent {
  mandateId: string
}

export interface MandateEventsQueryResult {
  /** Newest first. */
  events:     MandateProjectEvent[]
  count:      number
  /** Pass it as `cursor` to get the next page. null on the last page. */
  nextCursor: string | null
  from:       number | null
  to:         number | null
}

/**
 * The end of the chain, signed by FIPSign: at the moment of the export while the mandate is alive (`source: 'live'`), or when
 * its log was closed, before the mandate was deleted (`source: 'final'`; its signed text says `"final": true`).
 */
export interface MandateExportHead {
  seq:               number
  hash:              string
  at:                number
  source:            'live' | 'final'
  lastCheckpointSeq: number
  signed:            string
  signature:         string
  algorithm:         MlDsaVariant
  keyFingerprint:    string
}

/** One page of mandate.export(). Check the pages, in order, with mandate.verifyExport() or verifyMandateExport(). */
export interface MandateExportPage {
  format:      string
  projectId:   string
  mandateId:   string
  generatedAt: number
  events:      MandateEvent[]
  count:       number
  /** Pass it as `after` to get the next page. null on the last page. */
  nextAfter:   number | null
  head:        MandateExportHead | null
  /** Every public key of the project, so a signature made before a key rotation can still be checked. */
  publicKeys:  MandatePublicKey[]
}

export interface MandateExportOptions {
  /** Return the events after this seq (0 or more). Default 0. */
  after?: number
  /** Page size, 1 to 1000. Default 500. */
  limit?: number
}

/**
 * Which keys to check a signature with. A signature is only as trustworthy as the key it is checked with: give a key you
 * already trusted (a `publicKey` you saved when you integrated, or the `pinFingerprint` you saved), not one that FIPSign
 * shows you at the moment of the check.
 */
export interface MandateKeyOptions {
  /** Public key(s), base64, that you trust: what GET /public-key returned when you integrated. */
  publicKey?:      string | string[]
  /**
   * Fingerprint(s) you saved (publicKeyFingerprint() of the key). The key itself is taken from `keys`, or from the export
   * when checking one, and accepted only if its own fingerprint is the pinned one. Pin one fingerprint per key you trust.
   */
  pinFingerprint?: string | string[]
  /**
   * Candidate keys, for example the `keys` of mandate.publicKeys(): only those whose fingerprint you pinned are trusted.
   * (mandate.verifyReceipt() and mandate.verifyExport(), when you give neither `publicKey` nor `pinFingerprint`, check with
   * these keys, or with the ones FIPSign lists, and say `keyTrust: 'fipsign'`.)
   */
  keys?:           Array<string | { publicKey: string }>
}

export interface MandateRevocationCheckOptions extends MandateKeyOptions {
  /** Fail unless the revocation is of this project / of this agent or issuer. */
  expect?: { projectId?: string; agentId?: string; issuedBy?: string }
}

export interface MandateRevocationCheck {
  valid:      boolean
  problems:   string[]
  keyTrust:   MandateKeyTrust
  projectId?: string
  /** What was revoked: every mandate whose `by` field was `value`, emitted until `revokedAt`. */
  by?:              'agentId' | 'issuedBy'
  value?:           string
  revokedAt?:       number
  revokedBeforeMs?: number
}

export interface MandateExportCheckOptions extends MandateKeyOptions {
  /**
   * Receipts you kept of this mandate (one, or a list): each is checked like verifyMandateReceipt() does and then compared with
   * the export. Without them the export is only checked against itself and FIPSign's own signatures, which cannot show a history
   * that was rewritten and signed again. A receipt that the log does not hold makes the check fail.
   */
  receipts?: unknown
}

export interface MandateReceiptCheckOptions extends MandateKeyOptions {
  /** Fail unless the receipt is for this project / this mandate. */
  expect?: { projectId?: string; mandateId?: string }
}

/**
 * `'pinned'`: the key was fixed by you (`publicKey` or `pinFingerprint`): the check does not depend on FIPSign's word.
 * `'fipsign'`: no key or fingerprint was given, so the keys came from FIPSign itself (mandate.verifyReceipt() and
 * mandate.verifyExport() only): the check detects a receipt or a log that was altered, but cannot tell a key that FIPSign
 * (or somebody who can write its database) replaced.
 */
export type MandateKeyTrust = 'pinned' | 'fipsign'

export interface MandateReceiptCheck {
  /** true only if the signature, the event and the hash all check out and nothing in `problems`. */
  valid:      boolean
  problems:   string[]
  keyTrust:   MandateKeyTrust
  projectId?: string
  mandateId?: string
  event?:     MandateEvent
}

export interface MandateExportCheck {
  valid:         boolean
  problems:      string[]
  /** Things that are not wrong but limit what was checked (for example: the export starts at event 40). */
  notes:         string[]
  keyTrust:      MandateKeyTrust
  projectId:     string
  mandateId:     string
  /** Events checked. */
  events:        number
  lastSeq:       number
  /** Checkpoints whose signature and covered event were checked. */
  checkpoints:   number
  /** Every event up to this seq is sealed by a verified checkpoint. */
  sealedThrough: number
  /** The signed head was there and matches the chain: nothing was missing when it was signed (`head.at`). */
  headChecked:   boolean
  /** The log starts at event 1, ends with a verified checkpoint that seals everything before it, and the signed head says that nothing follows. */
  complete:      boolean
  /** That head was signed when FIPSign closed the log, after the mandate was over: nothing was added later. */
  final:         boolean
  /** How many of the `receipts` you passed are good and were found in the log as they say. 0 when you passed none. */
  receiptsMatched: number
}

// ─── Middleware types ─────────────────────────────────────────────────────────

export interface MiddlewareRequest {
  headers: { [key: string]: string | string[] | undefined }
}

export interface MiddlewareResponse {
  status:     (code: number) => MiddlewareResponse
  json:       (data: unknown) => void
  /** Used to send Retry-After with a 503. Express, and Fastify through @fastify/express, have it. */
  setHeader?: (name: string, value: string) => unknown
}

export type NextFunction = (err?: unknown) => void

// ─── Errors ───────────────────────────────────────────────────────────────────

export class PQAuthError extends Error {
  /**
   * The `code` field of the server's error answer, when it has one. Today: `'rate_limited'` (too many
   * requests in the current minute) or `'token_quota_exhausted'` (free tokens and packs used up).
   * `code` below stays `'API_ERROR'` for both.
   */
  public readonly serverCode?: string
  /** Seconds to wait, from the `Retry-After` header of the server's answer. Sent with `'rate_limited'`. */
  public readonly retryAfter?: number

  constructor(
    message: string,
    public readonly code: string,
    public readonly status?: number,
    extra?: { serverCode?: string; retryAfter?: number }
  ) {
    super(message)
    this.name = 'PQAuthError'
    this.serverCode = extra?.serverCode
    this.retryAfter = extra?.retryAfter
  }
}

// Retry-After as a whole number of seconds (the only form FIPSign sends); anything else is ignored.
function parseRetryAfter(value: string | null | undefined): number | undefined {
  const text = value?.trim()
  return text !== undefined && /^\d+$/.test(text) ? Number(text) : undefined
}

function incompleteAnswer(field: string): string {
  return `The answer says success but has no "${field}": it did not come from FIPSign. Check baseUrl`
}

// The error for an answer that is not a success: keeps the server's `code` and Retry-After.
function apiError(
  status: number,
  data: { error?: string; code?: unknown } | null,
  retryAfter: number | undefined
): PQAuthError {
  return new PQAuthError(
    data?.error ?? `Request failed with status ${status}`,
    'API_ERROR',
    status,
    { serverCode: typeof data?.code === 'string' ? data.code : undefined, retryAfter }
  )
}

// True for the errors of fetching the public key (local verification): no answer, or an answer that is not the key.
function isNoAnswer(err: unknown): err is PQAuthError {
  return err instanceof PQAuthError && (err.code === 'NETWORK_ERROR' || err.code === 'TIMEOUT')
}

function noAnswerResult(err: PQAuthError): VerifyResult {
  const base = { valid: false, payload: null, error: err.message, local: true } as const
  if (err.status === 429) {
    return err.retryAfter === undefined
      ? { ...base, failure: 'rate_limited' }
      : { ...base, failure: 'rate_limited', retryAfter: err.retryAfter }
  }
  return { ...base, failure: 'unavailable' }
}

// What a failed POST /verify answer means: the token was refused, or FIPSign could not decide.
function classifyVerifyFailure(
  status: number,
  data: { valid?: unknown; code?: unknown } | null,
  retryAfter: number | undefined
): { failure: VerifyFailure; retryAfter?: number } {
  if (status === 429) {
    if (data?.code === 'token_quota_exhausted') return { failure: 'quota_exhausted' }
    return retryAfter === undefined ? { failure: 'rate_limited' } : { failure: 'rate_limited', retryAfter }
  }
  // 401 with "valid": false is a token that was looked at and refused. The other 401 (invalid API key)
  // has no "valid" field. 400 is a token object that is not well formed.
  if ((status === 401 && data?.valid === false) || status === 400) return { failure: 'rejected' }
  return { failure: 'unavailable' }
}

// What a POST /mandate/verify answer that is not "granted" means. FIPSign consumes nothing on a denial (403), a malformed
// request (400), an invalid API key (401), an unsupported content type (415) or a 429, so any other 4xx is the same.
// Anything else (a 5xx, or a status that should not happen) may have come after the call was applied: 'outcome_unknown'.
function classifyMandateVerifyFailure(
  status: number,
  data: { result?: unknown; code?: unknown } | null,
  retryAfter: number | undefined
): { failure: MandateVerifyFailure; retryAfter?: number } {
  if (status === 429) return classifyVerifyFailure(status, data, retryAfter)
  if (data?.result === 'denied' || status === 400 || data?.code === 'idempotency_key_reused') return { failure: 'rejected' }
  if (status >= 400 && status < 500) return { failure: 'unavailable' }
  return { failure: 'outcome_unknown' }
}

// The optional fields the calls that change a mandate send next to their action.
function changeFields(options: MandateChangeOptions | undefined): { correlationId?: string } {
  return options?.correlationId !== undefined ? { correlationId: options.correlationId } : {}
}

// The query string of mandate.queryEvents(): only the filters that were given.
function eventsQueryString(query: MandateEventsQuery | undefined): string {
  const params = new URLSearchParams()
  const names = ['mandateId', 'type', 'action', 'keyId', 'correlationId', 'resource', 'traceId', 'from', 'to', 'limit', 'cursor'] as const
  for (const name of names) {
    const value = query?.[name]
    if (value !== undefined) params.set(name, String(value))
  }
  return params.toString()
}

// ─── Crypto helpers ───────────────────────────────────────────────────────────

function fromBase64(b64: string): Uint8Array {
  const binary = atob(b64)
  const bytes  = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i)
  return bytes
}

function toBase64(bytes: Uint8Array): string {
  let binary = ''
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i])
  return btoa(binary)
}

function toBase64Url(bytes: Uint8Array): string {
  return toBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

// Strict, one written form per value, like the server. Null for anything else.
function fromBase64Url(text: string): Uint8Array | null {
  if (!/^[A-Za-z0-9_-]+$/.test(text) || text.length % 4 === 1) return null
  const bytes = fromBase64(text.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - text.length % 4) % 4))
  return toBase64Url(bytes) === text ? bytes : null
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('')
}

async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text))
  return toHex(new Uint8Array(digest))
}

// ─── Webhooks ────────────────────────────────────────────────────────────────
// Deliveries are signed as the Standard Webhooks specification says (https://www.standardwebhooks.com): HMAC-SHA256
// over "<webhook-id>.<webhook-timestamp>.<body>", with the bytes of the secret after "whsec_".

type WebhookHeaders = { get(name: string): string | null } | Record<string, string | string[] | undefined>

function webhookHeader(headers: WebhookHeaders, name: string): string {
  if (typeof headers?.get === 'function') return (headers as { get(name: string): string | null }).get(name) ?? ''
  const value = Object.entries(headers ?? {}).find(([key]) => key.toLowerCase() === name)?.[1]
  return Array.isArray(value) ? value.join(' ') : typeof value === 'string' ? value : ''
}

/**
 * Checks that a request to your webhook address was sent by FIPSign, and returns the event it carries. Throws a
 * PQAuthError with code `'INVALID_WEBHOOK'` when it was not: answer it with 400 and do nothing with it.
 *
 * `body` is the request body exactly as received (string or bytes), before any JSON parsing. `secret` is the
 * `whsec_…` value shown when the address was added.
 *
 * ```ts
 * app.post('/webhooks/fipsign', express.raw({ type: 'application/json' }), async (req, res) => {
 *   let event
 *   try { event = await verifyWebhook(req.body, req.headers, process.env.FIPSIGN_WEBHOOK_SECRET!) }
 *   catch { return res.sendStatus(400) }
 *   // ...handle event.type; use event.id to ignore a repeat
 *   res.sendStatus(200)
 * })
 * ```
 */
export async function verifyWebhook(
  body:    string | Uint8Array,
  headers: WebhookHeaders,
  secret:  string,
  options: VerifyWebhookOptions = {}
): Promise<WebhookEvent> {
  const refused = (why: string) => new PQAuthError(`Webhook refused — ${why}`, 'INVALID_WEBHOOK')

  if (typeof secret !== 'string' || !secret.startsWith('whsec_')) {
    throw new PQAuthError('The webhook secret is the "whsec_…" value shown when the address was added', 'INVALID_ARGUMENT')
  }
  if (typeof body !== 'string' && !(body instanceof Uint8Array)) {
    throw new PQAuthError('Pass the raw request body (string or bytes), not a parsed object', 'INVALID_ARGUMENT')
  }

  const id         = webhookHeader(headers, 'webhook-id')
  const timestamp  = webhookHeader(headers, 'webhook-timestamp')
  const signatures = webhookHeader(headers, 'webhook-signature')
  if (!id || !timestamp || !signatures) throw refused('the webhook-id, webhook-timestamp or webhook-signature header is missing')

  const tolerance = options.toleranceSeconds ?? 300
  if (!/^\d+$/.test(timestamp) || Math.abs(Date.now() / 1000 - Number(timestamp)) > tolerance) {
    throw refused('its timestamp is too far from the time of this machine')
  }

  const bytes   = typeof body === 'string' ? new TextEncoder().encode(body) : body
  const prefix  = new TextEncoder().encode(`${id}.${timestamp}.`)
  const content = new Uint8Array(prefix.length + bytes.length)
  content.set(prefix)
  content.set(bytes, prefix.length)

  const key = await crypto.subtle.importKey(
    'raw', fromBase64(secret.slice('whsec_'.length)) as BufferSource, { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']
  )
  // Several signatures while a secret is being rotated: one has to match. crypto.subtle compares in constant time.
  for (const part of signatures.split(' ')) {
    const [version, value] = part.split(',')
    if (version !== 'v1' || !value) continue
    let signature: Uint8Array
    try { signature = fromBase64(value) } catch { continue }
    if (await crypto.subtle.verify('HMAC', key, signature as BufferSource, content)) {
      return JSON.parse(new TextDecoder().decode(bytes)) as WebhookEvent
    }
  }
  throw refused('no signature matches this secret')
}

/**
 * The `tokenHash` of a token, as the `token.revoked` webhook names it. A server that verifies tokens on its own keeps
 * the hashes it is told about and refuses a token whose hash is among them.
 */
export async function tokenHash(token: PQToken | string): Promise<string> {
  const parts     = typeof token === 'string' ? token.split('.') : []
  const signature = typeof token === 'string' ? (parts.length === 3 ? parts[2] : '') : token?.signature
  if (typeof signature !== 'string' || !signature) {
    throw new PQAuthError('Pass the token object that sign() returned, or the JWT string', 'INVALID_TOKEN')
  }
  return sha256Hex(signature)
}

// ─── zes: what is hashed, and how ────────────────────────────────────────────

// The `zesAlg` claim of a salted zes token. A zes token without it is unsalted (SHA-256 of the data).
const ZES_SALTED_ALGORITHM = 'HMAC-SHA256'
const ZES_SALT_BYTES = 32

// The text zes hashes: `data` as JSON with the keys of every object sorted. Like JSON.stringify, it takes
// objects with toJSON() as what that returns (a Date is its ISO string); byte arrays (Uint8Array, Buffer)
// are the exception and are written index by index.
//
// Throws for a value that JSON cannot carry. An ArrayBuffer, a Blob, a File, a Map or a Set are all written
// as {}: every one of them would have the same hash, whatever it holds.
function zesText(data: unknown): string {
  const prepare = (value: unknown, key: string): unknown => {
    if (value !== null && typeof value === 'object' && !ArrayBuffer.isView(value)) {
      const { toJSON } = value as { toJSON?: unknown }
      if (typeof toJSON === 'function') value = toJSON.call(value, key)
    }
    if (Array.isArray(value)) return value.map((item, i) => prepare(item, String(i)))
    if (value === null || typeof value !== 'object') return value

    const source = value as Record<string, unknown>
    const keys   = Object.keys(source).sort()
    const proto  = Object.getPrototypeOf(source)
    // A plain object, also one made in another frame or vm context.
    const plain     = proto === null || Object.getPrototypeOf(proto) === null
    const byteArray = ArrayBuffer.isView(source) && 'length' in source
    if (!plain && !byteArray && keys.length === 0) {
      throw new PQAuthError(
        `zes cannot hash this value (${Object.prototype.toString.call(source).slice(8, -1)}): JSON cannot carry what is inside. ` +
        'Pass plain data; for a file, pass new Uint8Array(buffer) or a hash of the file as a string.',
        'UNHASHABLE_DATA'
      )
    }
    // Without a prototype, so that a key called "__proto__" is an ordinary key and is hashed too.
    const sorted: Record<string, unknown> = Object.create(null)
    for (const k of keys) sorted[k] = prepare(source[k], k)
    return sorted
  }

  const text = JSON.stringify(prepare(data, ''))
  if (text === undefined) {
    throw new PQAuthError('zes cannot hash undefined, a function or a symbol', 'UNHASHABLE_DATA')
  }
  return text
}

// HMAC-SHA256 of the text, keyed with the salt (hex). Without the salt nobody can test guesses of the data.
async function zesSaltedHash(salt: string, text: string): Promise<string> {
  const saltBytes = new Uint8Array(ZES_SALT_BYTES)
  for (let i = 0; i < ZES_SALT_BYTES; i++) saltBytes[i] = parseInt(salt.slice(2 * i, 2 * i + 2), 16)
  const key = await crypto.subtle.importKey('raw', saltBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
  return toHex(new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(text))))
}

// A zes token is a proof about a piece of data. For the server it is a normal token, so what tells it apart is
// what zes.sign() puts in it: `zes: true`, and `sub` = 'zes:<hash>' (the only mark when signing by hand).
function isZesPayload(payload: TokenPayload): boolean {
  return payload.zes === true || (typeof payload.sub === 'string' && payload.sub.startsWith('zes:'))
}

// A token payload is JSON text carried as base64 of its UTF-8 bytes (this is what the server does).
// atob()/btoa() alone only handle Latin-1, so accents, € or emoji would come out garbled or throw.
function encodePayloadJson(json: string): string {
  return toBase64(new TextEncoder().encode(json))
}

// Strict: bytes that are not valid UTF-8 throw instead of being silently replaced.
function decodePayloadJson(b64: string): string {
  return new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(fromBase64(b64))
}

// ─── Local token verification ─────────────────────────────────────────────────

function getMlDsa(algorithm: string) {
  switch (algorithm) {
    case 'ML-DSA-44': return ml_dsa44
    case 'ML-DSA-65': return ml_dsa65
    case 'ML-DSA-87': return ml_dsa87
    default: throw new PQAuthError(`Unsupported algorithm: ${algorithm}`, 'UNSUPPORTED_ALGORITHM')
  }
}

const BAD_SIGNATURE = 'Invalid signature — token was tampered with or not issued by this server'

// Whether one of the project's keys signed `message`: the current one, then the retired ones that are still accepted.
function signedByProject(
  mlDsa: ReturnType<typeof getMlDsa>,
  signature: Uint8Array,
  message: Uint8Array,
  keys: ProjectKeys
): boolean {
  const now = Math.floor(Date.now() / 1000)
  const publicKeys = [keys.current, ...keys.retired.filter(k => k.expiresAt > now).map(k => k.publicKey)]
  return publicKeys.some(publicKey => mlDsa.verify(signature, message, fromBase64(publicKey)))
}

// What is checked once the signature is known to be good. The same for both forms of token.
function acceptClaims(payload: TokenPayload, fromThisProject: boolean): TokenPayload {
  const now = Math.floor(Date.now() / 1000)
  if (typeof payload.exp !== 'number') throw new PQAuthError(BAD_SIGNATURE, 'INVALID_PAYLOAD')
  if (payload.exp < now) {
    throw new PQAuthError(`Token expired ${now - payload.exp} seconds ago`, 'TOKEN_EXPIRED')
  }
  if (!fromThisProject) throw new PQAuthError(BAD_SIGNATURE, 'ISSUER_MISMATCH')
  // A Mandate token is not a normal token: this function only checks signature and expiry, so it
  // would say "valid" even for a revoked or suspended mandate. Same rule as POST /verify on the server.
  if (payload._mandate === true) {
    throw new PQAuthError('This is a Mandate token. Verify it with mandate.verify()', 'MANDATE_TOKEN')
  }
  return payload
}

// A part of a JWT that holds a JSON object. Null if it does not.
function decodeJwtObject(text: string): Record<string, unknown> | null {
  const bytes = fromBase64Url(text)
  if (!bytes) return null
  try {
    const value = JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(bytes))
    return value !== null && typeof value === 'object' && !Array.isArray(value) ? value : null
  } catch {
    return null
  }
}

// The JWT form, as POST /sign?format=jwt writes it.
function verifyJwtLocally(jwt: string, keys: ProjectKeys, expectedProjectId: string): TokenPayload {
  // Without these two, which FIPSign sends with the keys, there is nothing to check a JWT against.
  if (!keys.algorithm || !keys.issuer) {
    throw new PQAuthError('Public key response missing algorithm or issuer field', 'NETWORK_ERROR')
  }
  const parts     = jwt.split('.')
  const header    = parts.length === 3 ? decodeJwtObject(parts[0]) : null
  const claims    = parts.length === 3 ? decodeJwtObject(parts[1]) : null
  const signature = parts.length === 3 ? fromBase64Url(parts[2]) : null
  // "crit" names extensions a verifier must understand (RFC 7515, 4.1.11). FIPSign writes none.
  if (!header || !claims || !signature || 'crit' in header) {
    throw new PQAuthError('Invalid token format — not a JWT', 'INVALID_TOKEN')
  }
  // The algorithm is the one of the project, never the one the token asks for.
  if (header.alg !== keys.algorithm) {
    throw new PQAuthError(`Invalid token — this project signs with ${keys.algorithm}`, 'ALGORITHM_MISMATCH')
  }
  const message = new TextEncoder().encode(`${parts[0]}.${parts[1]}`)
  if (!signedByProject(getMlDsa(keys.algorithm), signature, message, keys)) {
    throw new PQAuthError(BAD_SIGNATURE, 'INVALID_SIGNATURE')
  }
  const issuedByThisProject = claims.iss === keys.issuer && keys.issuer.endsWith(`/projects/${expectedProjectId}`)
  return acceptClaims(claims as TokenPayload, issuedByThisProject)
}

// The same answer as POST /verify, apart from the revocation list.
function verifyLocally(
  token: PQToken | string,
  keys: ProjectKeys,
  expectedProjectId: string
): TokenPayload {
  if (typeof token === 'string') return verifyJwtLocally(token, keys, expectedProjectId)
  if (typeof token.payload !== 'string' || typeof token.signature !== 'string') {
    throw new PQAuthError('Invalid token — payload and signature must be strings', 'INVALID_TOKEN')
  }
  const mlDsa = getMlDsa(token.algorithm)
  let signature: Uint8Array
  try {
    signature = fromBase64(token.signature)
  } catch {
    throw new PQAuthError('Invalid token — signature is not valid base64', 'INVALID_TOKEN')
  }
  // FIPSign accepts a signature in one written form only, so this does too.
  if (toBase64(signature) !== token.signature) {
    throw new PQAuthError('Invalid token — signature must be standard base64 with padding and no line breaks', 'INVALID_TOKEN')
  }
  // A JWT is signed over text with a dot in it, which this form never is: one cannot be passed off as the other.
  if (token.payload.includes('.')) throw new PQAuthError(BAD_SIGNATURE, 'INVALID_TOKEN')
  const message = new TextEncoder().encode(token.payload)
  if (!signedByProject(mlDsa, signature, message, keys)) {
    throw new PQAuthError(BAD_SIGNATURE, 'INVALID_SIGNATURE')
  }
  let payload: TokenPayload
  try {
    payload = JSON.parse(decodePayloadJson(token.payload))
  } catch {
    throw new PQAuthError('Invalid token payload — not valid UTF-8 JSON', 'INVALID_PAYLOAD')
  }
  return acceptClaims(payload, payload._iss === expectedProjectId)
}

// ─── Local certificate verification ──────────────────────────────────────────

// Canonical form of an object for signing: keys sorted recursively, then JSON.
// Must produce the same bytes as the FIPSign service.
function canonicalizeForSigning(obj: unknown): string {
  function sortedKeys(o: unknown): unknown {
    if (Array.isArray(o)) return o.map(sortedKeys)
    if (o !== null && typeof o === 'object') {
      const sorted: Record<string, unknown> = {}
      for (const k of Object.keys(o as Record<string, unknown>).sort()) {
        sorted[k] = sortedKeys((o as Record<string, unknown>)[k])
      }
      return sorted
    }
    return o
  }
  return JSON.stringify(sortedKeys(obj))
}

// ML-DSA as a CA uses it: OID (RFC 9881) and sizes in bytes.
const CA_ALGORITHMS: Record<CaAlgorithm, { oid: string; publicKey: number; signature: number; secretKey: number }> = {
  'ML-DSA-65': { oid: '2.16.840.1.101.3.4.3.18', publicKey: 1952, signature: 3309, secretKey: 4032 },
  'ML-DSA-87': { oid: '2.16.840.1.101.3.4.3.19', publicKey: 2592, signature: 4627, secretKey: 4896 },
}
const isCaAlgorithm = (value: unknown): value is CaAlgorithm => value === 'ML-DSA-65' || value === 'ML-DSA-87'
const caAlgorithmOfOid = (oid: string): CaAlgorithm | undefined =>
  (Object.keys(CA_ALGORITHMS) as CaAlgorithm[]).find(name => CA_ALGORITHMS[name].oid === oid)
const EXPECTED_ALGORITHMS = 'ML-DSA-65 or ML-DSA-87'

function verifyCertLocally(cert: PQCert, rootCert: PQCert): void {
  if (cert.type !== 'CA_CERT') {
    throw new PQAuthError('Expected a CA_CERT, got ' + cert.type, 'INVALID_CERT_TYPE')
  }
  if (rootCert.type !== 'CA_ROOT') {
    throw new PQAuthError('Expected a CA_ROOT, got ' + rootCert.type, 'INVALID_CERT_TYPE')
  }
  if (cert.caId !== rootCert.id) {
    throw new PQAuthError('Certificate was not issued by this CA', 'CA_MISMATCH')
  }

  const now = Math.floor(Date.now() / 1000)

  if (rootCert.expiresAt !== undefined && rootCert.expiresAt < now) {
    throw new PQAuthError(
      `Root CA certificate expired ${now - rootCert.expiresAt} seconds ago`,
      'ROOT_CERT_EXPIRED'
    )
  }

  if (cert.expiresAt !== undefined && cert.expiresAt < now) {
    throw new PQAuthError(
      `Certificate expired ${now - cert.expiresAt} seconds ago`,
      'CERT_EXPIRED'
    )
  }

  const { signature, ...certWithoutSig } = cert
  const canonical = canonicalizeForSigning(certWithoutSig)
  const msgBytes  = new TextEncoder().encode(canonical)
  const sigBytes  = fromBase64(signature)
  const pubKey    = fromBase64(rootCert.publicKey)

  if (!isCaAlgorithm(rootCert.algorithm) || !isCaAlgorithm(cert.algorithm)) {
    throw new PQAuthError(`Unsupported certificate algorithm. Expected ${EXPECTED_ALGORITHMS}`, 'UNSUPPORTED_ALGORITHM')
  }
  const isValid = getMlDsa(rootCert.algorithm).verify(sigBytes, msgBytes, pubKey)
  if (!isValid) {
    throw new PQAuthError(
      'Invalid certificate signature — not issued by this CA',
      'INVALID_CERT_SIGNATURE'
    )
  }
}

// What a verified certificate says about its holder.
interface CertificateHolder {
  certId:    string
  serial?:   string   // X.509
  subject:   string
  publicKey: string
  algorithm: CaAlgorithm   // of the holder's key
  expiresAt: number
  meta?:     Record<string, unknown>
}

// The serial number of an X.509 certificate as the revocation list writes it (lowercase hex, no leading zeros), read
// straight from the DER: Certificate → TBSCertificate → [0] version → serialNumber. FIPSign issues each certificate with
// certId = "cert_" + serial.
function x509Serial(pem: string): string {
  const reader = derReader(pem)
  reader.enterCertificate()
  const serial = reader.read(0x02)
  return Array.from(serial, b => b.toString(16).padStart(2, '0')).join('').replace(/^0+/, '')
}

// The kind of key a certificate holds: TBSCertificate → … → subjectPublicKeyInfo → algorithm → OID.
function x509KeyAlgorithm(pem: string): CaAlgorithm {
  const reader = derReader(pem)
  reader.enterCertificate()
  reader.read(0x02)                                     // serialNumber
  for (let i = 0; i < 4; i++) reader.read(0x30)         // signature, issuer, validity, subject
  reader.open(0x30)                                     // subjectPublicKeyInfo
  reader.open(0x30)                                     // algorithm
  // 2.16.840.1.101.3.4.3.18 (ML-DSA-65) and .19 (ML-DSA-87) as DER writes them.
  const oid = Array.from(reader.read(0x06), b => b.toString(16).padStart(2, '0')).join('')
  if (oid === '608648016503040312') return 'ML-DSA-65'
  if (oid === '608648016503040313') return 'ML-DSA-87'
  throw new PQAuthError(`The certificate does not hold an ${EXPECTED_ALGORITHMS} key`, 'UNSUPPORTED_ALGORITHM')
}

// Just enough DER to take a field out of a certificate without loading an ASN.1 library.
function derReader(pem: string) {
  const bad = (): never => { throw new PQAuthError('Not an X.509 certificate in PEM form', 'INVALID_CERT') }
  let der: Uint8Array
  try {
    der = fromBase64(pem.replace(/-----[^-]+-----/g, '').replace(/\s/g, ''))
  } catch {
    return bad()
  }
  let at = 0
  // Reads a tag and its length and leaves `at` on the first byte of the content.
  const open = (tag: number): number => {
    if (der[at++] !== tag) bad()
    let length = der[at++] ?? bad()
    if (length & 0x80) {
      let size = length & 0x7f
      length = 0
      while (size--) length = length * 256 + (der[at++] ?? bad())
    }
    if (at + length > der.length) bad()
    return length
  }
  // The content of the next element, which is left behind.
  const read = (tag: number): Uint8Array => {
    const length = open(tag)
    at += length
    return der.subarray(at - length, at)
  }
  // Into Certificate → TBSCertificate, past the optional [0] version.
  const enterCertificate = (): void => {
    open(0x30)
    open(0x30)
    if (der[at] === 0xa0) read(0xa0)
  }
  return { open, read, enterCertificate }
}

const OID_COMMON_NAME      = '2.5.4.3'
const OID_BASIC_CONSTRAINT = '2.5.29.19'
const CLOCK_SKEW_SECONDS   = 300   // a verifier whose clock is a little behind still takes a certificate just issued

// Checks an X.509 certificate against the root of its CA and returns what it says about its holder.
async function verifyX509Locally(certPem: string, rootPem: string): Promise<CertificateHolder> {
  const { AsnConvert }  = await import('@peculiar/asn1-schema')
  const { Certificate, BasicConstraints } = await import('@peculiar/asn1-x509')
  const fail = (message: string, code = 'INVALID_CERT'): never => { throw new PQAuthError(message, code) }

  const parse = (pem: string) => {
    const der = fromBase64(pem.replace(/-----[^-]+-----/g, '').replace(/\s/g, ''))
    return AsnConvert.parse(der.buffer.slice(der.byteOffset, der.byteOffset + der.byteLength) as ArrayBuffer, Certificate)
  }
  const cert = parse(certPem)
  let root: ReturnType<typeof parse>
  try {
    root = parse(rootPem)
  } catch {
    return fail('rootCertificate is not a certificate in PEM form', 'INVALID_ARGUMENT')
  }
  const isCa = (c: typeof cert): boolean => {
    const extension = c.tbsCertificate.extensions?.find(e => e.extnID === OID_BASIC_CONSTRAINT)
    return extension ? AsnConvert.parse(extension.extnValue.buffer as ArrayBuffer, BasicConstraints).cA === true : false
  }
  const time = (t: { utcTime?: Date; generalTime?: Date }) => Math.floor(((t.utcTime ?? t.generalTime) as Date).getTime() / 1000)

  const now       = Math.floor(Date.now() / 1000)
  const expiresAt = time(cert.tbsCertificate.validity.notAfter)
  if (expiresAt < now) fail('Certificate has expired', 'CERT_EXPIRED')
  if (time(root.tbsCertificate.validity.notAfter) < now) fail('Root CA certificate has expired', 'ROOT_CERT_EXPIRED')
  if (time(cert.tbsCertificate.validity.notBefore) > now + CLOCK_SKEW_SECONDS) fail('Certificate is not valid yet', 'CERT_NOT_YET_VALID')

  const certAlg   = cert.signatureAlgorithm.algorithm
  const signedBy  = caAlgorithmOfOid(certAlg)
  if (!signedBy) fail(`Unsupported signature algorithm: ${certAlg}. Expected ${EXPECTED_ALGORITHMS}`)
  const rootAlg   = root.signatureAlgorithm.algorithm
  const rootKeyIs = caAlgorithmOfOid(root.tbsCertificate.subjectPublicKeyInfo.algorithm.algorithm)
  if (!rootKeyIs || caAlgorithmOfOid(rootAlg) !== rootKeyIs) fail(`Unsupported root CA algorithm: ${rootAlg}. Expected ${EXPECTED_ALGORITHMS}`)
  if (signedBy !== rootKeyIs) fail('Invalid certificate signature — not signed by this root CA')
  const holderKeyIs = caAlgorithmOfOid(cert.tbsCertificate.subjectPublicKeyInfo.algorithm.algorithm)
  if (!holderKeyIs) fail(`The certificate does not hold an ${EXPECTED_ALGORITHMS} key`)

  if (!isCa(root)) fail('The root certificate is not a CA certificate')
  if (isCa(cert))  fail('This is a CA certificate, not a certificate issued to a device')

  // The BIT STRING may or may not come with its "unused bits" byte.
  const bits = (buffer: ArrayBuffer, size: number, what: string): Uint8Array => {
    const bytes = new Uint8Array(buffer)
    if (bytes.length === size) return bytes
    if (bytes.length === size + 1 && bytes[0] === 0x00) return bytes.slice(1)
    return fail(`Unexpected ${what} size: ${bytes.length} bytes (expected ${size} or ${size + 1})`)
  }
  const caSizes   = CA_ALGORITHMS[rootKeyIs as CaAlgorithm]
  const rootKey   = bits(root.tbsCertificate.subjectPublicKeyInfo.subjectPublicKey, caSizes.publicKey, 'public key')
  const signature = bits(cert.signatureValue, caSizes.signature, 'signature')
  // The signed message is the DER of the TBSCertificate.
  const signed    = new Uint8Array(AsnConvert.serialize(cert.tbsCertificate))
  if (!getMlDsa(rootKeyIs as CaAlgorithm).verify(signature, signed, rootKey)) fail('Invalid certificate signature — not signed by this root CA')

  const name  = (n: typeof cert.tbsCertificate.issuer) => toBase64(new Uint8Array(AsnConvert.serialize(n)))
  if (name(cert.tbsCertificate.issuer) !== name(root.tbsCertificate.subject)) fail('Certificate was not issued by this CA')

  let subject = ''
  for (const rdn of cert.tbsCertificate.subject) {
    for (const attribute of rdn) if (attribute.type === OID_COMMON_NAME) subject = attribute.value.toString()
  }
  const serial = x509Serial(certPem)
  return {
    certId:    `cert_${serial}`,
    serial,
    subject,
    publicKey: toBase64(bits(cert.tbsCertificate.subjectPublicKeyInfo.subjectPublicKey, CA_ALGORITHMS[holderKeyIs as CaAlgorithm].publicKey, 'public key')),
    algorithm: holderKeyIs as CaAlgorithm,
    expiresAt,
  }
}

// The same for a PQCert certificate.
function verifyPqCertHolder(cert: PQCert, rootCert: PQCert): CertificateHolder {
  verifyCertLocally(cert, rootCert)
  return {
    certId:    cert.id,
    subject:   cert.subject,
    publicKey: cert.publicKey,
    algorithm: cert.algorithm,
    expiresAt: cert.expiresAt as number,
    ...(cert.meta !== undefined ? { meta: cert.meta } : {}),
  }
}

// ─── Which of the accepted roots issued a certificate ────────────────────────

// The issuer and subject names of a PEM certificate, as they are written in it.
async function x509Names(pem: string): Promise<{ issuer: string; subject: string }> {
  const { AsnConvert }  = await import('@peculiar/asn1-schema')
  const { Certificate } = await import('@peculiar/asn1-x509')
  const der = fromBase64(pem.replace(/-----[^-]+-----/g, '').replace(/\s/g, ''))
  const { tbsCertificate } = AsnConvert.parse(der.buffer.slice(der.byteOffset, der.byteOffset + der.byteLength) as ArrayBuffer, Certificate)
  const name = (n: typeof tbsCertificate.issuer) => toBase64(new Uint8Array(AsnConvert.serialize(n)))
  return { issuer: name(tbsCertificate.issuer), subject: name(tbsCertificate.subject) }
}

// The roots, among several, that could have issued this certificate: same format, and the CA it names.
async function possibleIssuers(certificate: PQCert | string, roots: (PQCert | string)[]): Promise<(PQCert | string)[]> {
  if (typeof certificate !== 'string') {
    return roots.filter(root => typeof root === 'object' && root !== null && root.id === certificate?.caId)
  }
  const { issuer } = await x509Names(certificate)
  const found: string[] = []
  for (const root of roots) {
    if (typeof root !== 'string') continue
    let subject: string
    try {
      subject = (await x509Names(root)).subject
    } catch {
      throw new PQAuthError('rootCertificate is not a certificate in PEM form', 'INVALID_ARGUMENT')
    }
    if (subject === issuer) found.push(root)
  }
  return found
}

async function checkAgainstRoot(certificate: PQCert | string, root: PQCert | string): Promise<CertificateHolder> {
  if (typeof certificate === 'string') {
    requireText(root, 'rootCertificate')
    return verifyX509Locally(certificate, root)
  }
  if (!certificate || !root || typeof root !== 'object') {
    throw new PQAuthError('"certificate" and "rootCertificate" are required, both of the same format', 'INVALID_ARGUMENT')
  }
  return verifyPqCertHolder(certificate, root)
}

// Checks a certificate against whichever of the roots issued it. After a CA is replaced there are two, maybe with the
// same name: each one that could be is tried.
async function checkCertificate(
  certificate: PQCert | string, roots: (PQCert | string)[],
): Promise<{ holder: CertificateHolder; root: PQCert | string }> {
  if (roots.length === 0) throw new PQAuthError('"rootCertificate" is required', 'INVALID_ARGUMENT')
  const candidates = roots.length === 1 ? roots : await possibleIssuers(certificate, roots)
  let failure: unknown = new PQAuthError('Certificate was not issued by any of these CAs', 'CA_MISMATCH')
  for (const root of candidates) {
    try {
      return { holder: await checkAgainstRoot(certificate, root), root }
    } catch (err) {
      failure = err
    }
  }
  throw failure
}

// ─── Proof that the holder of a certificate has its private key ──────────────

/** A new challenge: 32 random bytes, in hex. Make one for every attempt and accept it only once. */
export function createChallenge(): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(32)), b => b.toString(16).padStart(2, '0')).join('')
}

// What a device signs. It says what the signature is for, so that it cannot be taken for a signature of anything else.
function challengeMessage(certId: string, audience: string, challenge: string): Uint8Array {
  return new TextEncoder().encode(canonicalizeForSigning({ type: 'fipsign-cert-auth', certId, audience, challenge }))
}

function requireText(value: unknown, name: string): asserts value is string {
  if (typeof value !== 'string' || value === '') throw new PQAuthError(`"${name}" is required`, 'INVALID_ARGUMENT')
}

/**
 * On the device: answer the challenge of a service, to prove that it holds the private key of its certificate.
 * Offline, no API key needed, and the private key never leaves the device.
 *
 * @example
 * const signature = signChallenge({ certificate, secretKey, challenge, audience: 'doors.example.com' })
 */
export function signChallenge(options: SignChallengeOptions): string {
  const { certificate, secretKey, challenge, audience } = options
  requireText(challenge, 'challenge')
  requireText(audience, 'audience')
  requireText(secretKey, 'secretKey')
  const certId = typeof certificate === 'string' ? `cert_${x509Serial(certificate)}` : certificate?.id
  requireText(certId, 'certificate')

  // The certificate says what kind of key goes with it.
  const algorithm = typeof certificate === 'string' ? x509KeyAlgorithm(certificate) : certificate.algorithm ?? 'ML-DSA-65'
  if (!isCaAlgorithm(algorithm)) throw new PQAuthError(`Unsupported certificate algorithm. Expected ${EXPECTED_ALGORITHMS}`, 'UNSUPPORTED_ALGORITHM')
  const mlDsa = getMlDsa(algorithm)
  const size  = CA_ALGORITHMS[algorithm].secretKey

  let key: Uint8Array
  try {
    key = fromBase64(secretKey)
  } catch {
    throw new PQAuthError('"secretKey" is not valid base64', 'INVALID_SECRET_KEY')
  }
  // 32 bytes is what generateKeyPair() returns (here and in the Python SDK); the whole key is what it returned until 0.38.0.
  if (key.length === SEED_BYTES) key = keyFromSeed(mlDsa, key)
  if (key.length !== size) {
    throw new PQAuthError(`"secretKey" is not an ${algorithm} private key (${key.length} bytes; expected 32)`, 'INVALID_SECRET_KEY')
  }
  try {
    return toBase64(mlDsa.sign(challengeMessage(certId, audience, challenge), key))
  } finally {
    key.fill(0)
  }
}

// ─── The revocation list that ca.authenticate() keeps ────────────────────────

const CRL_RENEW_MS                = 5 * 60_000   // ask for the list again after this
const CRL_ASK_GAP_MS              = 30_000       // while there is a list to work with, the least time between two requests for it
const DEFAULT_MAX_CRL_AGE_SECONDS = 3_600
// FIPSign serves a signed list for up to 5 minutes: asking for a younger one refuses certificates that are good.
const MIN_MAX_CRL_AGE_SECONDS     = 360

function requireCrlAge(value: unknown): void {
  if (value !== undefined && !(typeof value === 'number' && value >= MIN_MAX_CRL_AGE_SECONDS)) {
    throw new PQAuthError(`"maxCrlAgeSeconds" must be ${MIN_MAX_CRL_AGE_SECONDS} or more: a revocation list is up to 5 minutes old when it is downloaded`, 'INVALID_ARGUMENT')
  }
}

// The list of one CA.
class RevocationListCache {
  private list?:    CaGetCrlResult
  private loadedAt  = 0
  private askedAt   = 0
  private request?: Promise<CaGetCrlResult>
  private compromised?: PQAuthError   // final: a CA does not stop being compromised

  constructor(private readonly load: () => Promise<CaGetCrlResult>) {}

  async get(maxAgeSeconds: number): Promise<CaGetCrlResult> {
    if (this.compromised) throw this.compromised
    const list   = this.list
    const usable = list !== undefined && Date.now() / 1000 - list.generatedAt <= maxAgeSeconds
    // No need to ask: it was just loaded, or a renewal was just tried and nothing is on its way.
    if (usable && !this.request && (Date.now() - this.loadedAt < CRL_RENEW_MS || Date.now() - this.askedAt < CRL_ASK_GAP_MS)) return list
    if (!usable) return this.ask()
    // Due for renewal and still young enough: a renewal that fails keeps it, unless it says the CA is compromised.
    return this.ask().catch(err => { if (this.compromised) throw err; return list })
  }

  // One request at a time, shared by everyone waiting for it.
  private ask(): Promise<CaGetCrlResult> {
    if (!this.request) {
      this.askedAt = Date.now()
      this.request = this.load()
        .then(list => { this.list = list; this.loadedAt = Date.now(); return list })
        .catch(err => {
          if (err instanceof PQAuthError && err.serverCode === 'ca_compromised') {
            this.compromised = err
            this.list        = undefined
          }
          throw err
        })
        .finally(() => { this.request = undefined })
    }
    return this.request
  }
}

// ─── Local revocation list verification ──────────────────────────────────────

function crlFail(message: string, code: string): never {
  throw new PQAuthError(message, code)
}

// The public key inside the PEM root certificate of an X.509 CA.
async function x509RootPublicKey(rootPem: string): Promise<Uint8Array> {
  const { AsnConvert }  = await import('@peculiar/asn1-schema')
  const { Certificate } = await import('@peculiar/asn1-x509')
  const der  = fromBase64(rootPem.replace(/-----[^-]+-----/g, '').replace(/\s/g, ''))
  const root = AsnConvert.parse(der.buffer.slice(der.byteOffset, der.byteOffset + der.byteLength), Certificate)

  const algorithm = caAlgorithmOfOid(root.signatureAlgorithm.algorithm)
  if (!algorithm) {
    crlFail(`Unsupported root CA algorithm: ${root.signatureAlgorithm.algorithm}. Expected ${EXPECTED_ALGORITHMS}`, 'UNSUPPORTED_ALGORITHM')
  }
  const size    = CA_ALGORITHMS[algorithm].publicKey
  const spkiRaw = new Uint8Array(root.tbsCertificate.subjectPublicKeyInfo.subjectPublicKey)
  if (spkiRaw.length === size) return spkiRaw
  if (spkiRaw.length === size + 1 && spkiRaw[0] === 0x00) return spkiRaw.slice(1)  // skip the unused-bits byte
  return crlFail(`Unexpected public key size: ${spkiRaw.length} bytes (expected ${size} or ${size + 1})`, 'INVALID_ROOT')
}

// How FIPSign names a CA (the Subject Key Identifier of its X.509 root): the first 20 bytes of SHA-256 of its public key.
async function caKeyId(root: PQCert | string): Promise<string> {
  const publicKey = typeof root === 'string' ? await x509RootPublicKey(root) : fromBase64(root.publicKey)
  const digest    = await crypto.subtle.digest('SHA-256', publicKey as BufferSource)
  return toHex(new Uint8Array(digest).subarray(0, 20))
}

// Throws a PQAuthError unless `input` is a list signed by the CA whose root is `root`. Returns the signed generatedAt.
async function verifyCrlLocally(input: CaGetCrlResult | SignedCrl, root: PQCert | string): Promise<number> {
  if (input === null || typeof input !== 'object') {
    crlFail('Expected the result of ca.getCrl() or the signed list (the crl object of GET /ca/crl)', 'INVALID_CRL')
  }
  const obj = input as unknown as Record<string, unknown>

  // The signed object: the list itself (the REST answer's `crl` field), or the `raw` of a ca.getCrl() result.
  let signed: Record<string, unknown>
  if (typeof obj.signature === 'string') {
    signed = obj
  } else if (obj.raw !== null && typeof obj.raw === 'object' && typeof (obj.raw as Record<string, unknown>).signature === 'string') {
    signed = obj.raw as Record<string, unknown>
    // What the caller reads from the result (crl, caId, subject, generatedAt) has to be what was signed.
    if (
      obj.caId !== signed.caId || obj.subject !== signed.subject || obj.generatedAt !== signed.generatedAt ||
      !Array.isArray(obj.crl) || canonicalizeForSigning(obj.crl) !== canonicalizeForSigning(signed.revokedCerts)
    ) {
      crlFail('The entries of this result (crl, caId, subject, generatedAt) are not the signed ones (raw)', 'CRL_MISMATCH')
    }
  } else {
    return crlFail('This list is not signed: pass the result of ca.getCrl() or the signed crl object, from a FIPSign that signs the list', 'CRL_NOT_SIGNED')
  }

  if (typeof signed.caId !== 'string' || typeof signed.generatedAt !== 'number' || !Array.isArray(signed.revokedCerts)) {
    crlFail('Malformed list: caId, generatedAt and revokedCerts are required', 'INVALID_CRL')
  }
  if (!isCaAlgorithm(signed.algorithm)) {
    crlFail(`Unsupported algorithm: ${String(signed.algorithm)}. Expected ${EXPECTED_ALGORITHMS}`, 'UNSUPPORTED_ALGORITHM')
  }

  let publicKey: Uint8Array
  if (signed.format === 'pqcert') {
    if (root === null || typeof root !== 'object' || root.type !== 'CA_ROOT') {
      crlFail('This list is from a PQCert CA: pass its CA_ROOT certificate (the object returned when the CA was created)', 'INVALID_ROOT')
    }
    if (signed.caId !== root.id) {
      crlFail('This list was not issued by this CA', 'CA_MISMATCH')
    }
    try {
      publicKey = fromBase64(root.publicKey)
    } catch {
      return crlFail('The CA_ROOT certificate has a publicKey that is not valid base64', 'INVALID_ROOT')
    }
  } else if (signed.format === 'x509') {
    if (typeof root !== 'string') {
      crlFail('This list is from an X.509 CA: pass its root certificate in PEM form (a string)', 'INVALID_ROOT')
    }
    try {
      publicKey = await x509RootPublicKey(root)
    } catch (err) {
      if (err instanceof PQAuthError) throw err
      return crlFail('The root certificate could not be read: pass the PEM of the CA root certificate', 'INVALID_ROOT')
    }
  } else {
    return crlFail(`Unknown list format: ${String(signed.format)}`, 'INVALID_CRL')
  }

  const { signature, ...unsigned } = signed
  let isValid = false
  try {
    isValid = getMlDsa(signed.algorithm as CaAlgorithm).verify(fromBase64(signature as string), new TextEncoder().encode(canonicalizeForSigning(unsigned)), publicKey)
  } catch {
    isValid = false   // a signature or key of the wrong size or encoding is simply not a valid signature
  }
  if (!isValid) {
    crlFail('Invalid list signature — not signed by this CA', 'INVALID_CRL_SIGNATURE')
  }
  return signed.generatedAt as number
}

// ─── generateKeyPair ──────────────────────────────────────────────────────────

/**
 * Generate the key pair of a device or entity that will get a certificate.
 *
 * The entity keeps the secretKey private and passes the publicKey to pqauth.ca.issue(). The kind of key has to be the
 * one of your CA: ML-DSA-65 (default) or ML-DSA-87.
 *
 * For the key pair of a Mandate agent use generateAgentKeyPair() instead.
 *
 * @example
 * const { publicKey, secretKey } = await generateKeyPair()                          // for an ML-DSA-65 CA
 * const keys = await generateKeyPair({ algorithm: 'ML-DSA-87' })                    // for an ML-DSA-87 CA
 * // store secretKey securely on the device
 * const { certificate } = await pqauth.ca.issue({
 *   subject:          'device-serial-00123',
 *   publicKey,
 *   expiresInSeconds: 365 * 24 * 60 * 60,
 * })
 */
export async function generateKeyPair(options: { algorithm?: CaAlgorithm } = {}): Promise<{ publicKey: string; secretKey: string }> {
  const algorithm = options?.algorithm ?? 'ML-DSA-65'
  if (!isCaAlgorithm(algorithm)) throw new PQAuthError(`A CA certifies ${EXPECTED_ALGORITHMS} keys`, 'UNSUPPORTED_ALGORITHM')
  return newKeyPair(getMlDsa(algorithm))
}

// ─── Private keys ─────────────────────────────────────────────────────────────
//
// A private key is handed out as the 32-byte seed it is made from: the same form the Python SDK uses. The whole ML-DSA key
// is built from it when it is time to sign. Until 0.38.0 generateKeyPair() and generateAgentKeyPair() handed out the whole
// ("expanded") key, so both signing functions still take those.

const SEED_BYTES = 32

function newKeyPair(mlDsa: ReturnType<typeof getMlDsa>): { publicKey: string; secretKey: string } {
  const seed = new Uint8Array(SEED_BYTES)
  crypto.getRandomValues(seed)
  const keys = mlDsa.keygen(seed)
  const pair = { publicKey: toBase64(keys.publicKey), secretKey: toBase64(seed) }
  keys.secretKey.fill(0)
  seed.fill(0)
  return pair
}

// The key to sign with, from its seed. The seed is wiped: the caller only has the result to take care of.
function keyFromSeed(mlDsa: ReturnType<typeof getMlDsa>, seed: Uint8Array): Uint8Array {
  try {
    return mlDsa.keygen(seed).secretKey
  } finally {
    seed.fill(0)
  }
}

// ─── generateAgentKeyPair (Mandate proof of possession) ───────────────────────

export type MlDsaVariant = 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87'

export interface GenerateAgentKeyPairOptions {
  /** ML-DSA variant of the key pair. Default 'ML-DSA-65'. FIPSign accepts any of the three for a Mandate agent. */
  algorithm?: MlDsaVariant
}

export interface AgentKeyPair {
  /** Base64 public key. Pass it as `agentPublicKey` to pqauth.mandate.emit(). */
  publicKey: string
  /**
   * Base64 private key: a 32-byte seed. Keep it on the agent and never send it anywhere. Pass it to signAgentCall(),
   * together with `algorithm`.
   */
  secretKey: string
  /** The ML-DSA variant of this key pair. Store it next to secretKey: the seed does not say which one it is. */
  algorithm: MlDsaVariant
}

/**
 * Generate the key pair of a Mandate agent (proof of possession).
 *
 * The agent keeps the secretKey; only the publicKey goes to FIPSign, as `agentPublicKey` of
 * pqauth.mandate.emit(). The variant can be ML-DSA-44, ML-DSA-65 (default) or ML-DSA-87. For the key of a device that
 * gets a certificate use generateKeyPair().
 *
 * @example
 * const { publicKey, secretKey, algorithm } = await generateAgentKeyPair({ algorithm: 'ML-DSA-87' })
 * const { mandate } = await pqauth.mandate.emit({ ..., agentPublicKey: publicKey })
 * // later, on the agent: signAgentCall({ mandate: mandate.token, action, cost, secretKey, algorithm })
 */
export async function generateAgentKeyPair(options: GenerateAgentKeyPairOptions = {}): Promise<AgentKeyPair> {
  const algorithm = options?.algorithm ?? 'ML-DSA-65'
  return { ...newKeyPair(getMlDsa(algorithm)), algorithm }   // anything else fails with UNSUPPORTED_ALGORITHM
}

// Size in bytes of the expanded ML-DSA private key (the form handed out until 0.38.0), per variant. The three sizes are
// different, so the size of one tells which variant it is. A seed is 32 bytes for all three.
const AGENT_SECRET_KEY_VARIANT: Record<number, MlDsaVariant | undefined> = {
  2560: 'ML-DSA-44',
  4032: 'ML-DSA-65',
  4896: 'ML-DSA-87',
}

// ─── signAgentCall (Mandate proof of possession) ──────────────────────────────

// Default life of an agent signature. The server accepts at most 60 seconds and rejects anything longer
// as agent_signature_invalid; half of that leaves room for clock differences between agent and server.
const DEFAULT_AGENT_SIGNATURE_LIFETIME_SECONDS = 30

export interface SignAgentCallOptions {
  /**
   * The mandate token itself (recommended: the id and the variant of the agent's key are read from it), or only its id
   * (`mandate.id`), in which case `algorithm` is needed.
   */
  mandate:           string | PQToken
  /** The action being requested: exactly what will be passed to mandate.verify(). */
  action:            string
  /**
   * The cost being requested: exactly what will be passed to mandate.verify(), written the same way (for a mandate with
   * decimals, "12.50" and "12.5" are not the same signed text).
   */
  cost:              MandateAmount
  /** The `resource` that will be passed to mandate.verify(), when the call names one. */
  resource?:         string
  /**
   * The agent's base64 private key, as returned by generateAgentKeyPair() (of this SDK or of the Python SDK). It is never
   * sent anywhere.
   */
  secretKey:         string
  /**
   * ML-DSA variant of the key. Not needed when `mandate` is the token: it says which variant the key of its agent is.
   * Needed with only the mandate id, or with a mandate issued before its token said it: pass the `algorithm` that
   * generateAgentKeyPair() returned. One that does not match the mandate fails with INVALID_ARGUMENT.
   */
  algorithm?:        MlDsaVariant
  /** Life of the signature in seconds. Default 30. The server rejects anything above its maximum (60). */
  expiresInSeconds?: number
}

/**
 * Sign one Mandate call with the agent's private key (proof of possession).
 *
 * Use it on the agent's side; no API key is needed and the private key never leaves the agent.
 * The result goes to the service that calls `pqauth.mandate.verify(token, action, cost, { agentSignature })`.
 *
 * The signature covers this exact mandate, action, cost and resource, lives a few seconds and can be used
 * ONCE (the server remembers it): make a new one for every call. The one exception is repeating a call with its
 * `idempotencyKey`, which takes the same signature while it has not expired.
 *
 * @example
 * const { publicKey, secretKey } = await generateAgentKeyPair()   // once; keep secretKey
 * // ...emit the mandate with agentPublicKey: publicKey...
 * const agentSignature = await signAgentCall({ mandate: mandate.token, action: 'send_reply', cost: 1, secretKey })
 * const check = await pqauth.mandate.verify(mandate.token, 'send_reply', 1, { agentSignature })
 */
export async function signAgentCall(options: SignAgentCallOptions): Promise<PQToken> {
  const { mandate, secretKey } = options
  const lifetime  = options.expiresInSeconds ?? DEFAULT_AGENT_SIGNATURE_LIFETIME_SECONDS

  let mandateId: unknown = mandate
  let recorded: unknown                     // the variant of the agent's key, when the token says it
  if (typeof mandate === 'object' && mandate !== null) {
    try {
      const claims = JSON.parse(decodePayloadJson(mandate.payload)) as { sub?: unknown; agentKeyAlgorithm?: unknown }
      mandateId = claims.sub
      recorded  = claims.agentKeyAlgorithm
    } catch {
      throw new PQAuthError('"mandate" is not a valid Mandate token', 'INVALID_ARGUMENT')
    }
  }
  if (typeof mandateId !== 'string' || mandateId.trim() === '') {
    throw new PQAuthError('"mandate" must be the mandate id or the mandate token', 'INVALID_ARGUMENT')
  }
  if (typeof options.action !== 'string' || options.action.trim() === '') {
    throw new PQAuthError('"action" must be a non-empty string', 'INVALID_ARGUMENT')
  }
  const { cost, resource } = options
  const costFits = typeof cost === 'number'
    ? Number.isSafeInteger(cost) && cost >= 0
    : typeof cost === 'string' && /^(0|[1-9]\d*)(\.\d+)?$/.test(cost)
  if (!costFits) {
    throw new PQAuthError('"cost" must be a non-negative integer, or a decimal string such as "12.5" for a mandate with decimals', 'INVALID_ARGUMENT')
  }
  if (resource !== undefined && (typeof resource !== 'string' || resource.trim() === '')) {
    throw new PQAuthError('"resource" must be a non-empty string', 'INVALID_ARGUMENT')
  }
  if (!Number.isInteger(lifetime) || lifetime < 1) {
    throw new PQAuthError('"expiresInSeconds" must be a positive integer', 'INVALID_ARGUMENT')
  }
  if (typeof secretKey !== 'string' || secretKey === '') {
    throw new PQAuthError('"secretKey" is required', 'INVALID_ARGUMENT')
  }

  if (options.algorithm !== undefined) getMlDsa(options.algorithm)   // an unknown name fails with UNSUPPORTED_ALGORITHM
  if (recorded !== undefined && options.algorithm !== undefined && options.algorithm !== recorded) {
    throw new PQAuthError(
      `"algorithm" is ${options.algorithm} but this mandate was issued for an ${String(recorded)} agent key. Leave "algorithm" out`,
      'INVALID_ARGUMENT'
    )
  }
  const algorithm = options.algorithm ?? (recorded as MlDsaVariant | undefined)
  const now     = Math.floor(Date.now() / 1000)
  const payload = encodePayloadJson(JSON.stringify({
    sub:    mandateId.trim(),
    action: options.action.trim(),
    cost,
    // FIPSign compares it with the resource of the call, without the spaces around it.
    ...(resource !== undefined ? { resource: resource.trim() } : {}),
    iat:    now,
    exp:    now + lifetime,
  }))

  let secret: Uint8Array | undefined
  try {
    try {
      secret = fromBase64(secretKey)
    } catch {
      throw new PQAuthError('"secretKey" is not valid base64', 'INVALID_SECRET_KEY')
    }
    let variant: MlDsaVariant
    if (secret.length === SEED_BYTES) {
      if (algorithm === undefined) {
        throw new PQAuthError(
          '"algorithm" is required here: pass the mandate token instead of its id, or the algorithm that ' +
          'generateAgentKeyPair() returned with the key',
          'INVALID_ARGUMENT'
        )
      }
      variant = algorithm
      secret  = keyFromSeed(getMlDsa(variant), secret)
    } else {
      // A key made before 0.39.0. Its size tells the variant (2560, 4032 or 4896 bytes).
      const detected = AGENT_SECRET_KEY_VARIANT[secret.length]
      if (detected === undefined) {
        throw new PQAuthError(
          `"secretKey" is not an ML-DSA private key (${secret.length} bytes; expected 32). ` +
          'Use the secretKey returned by generateAgentKeyPair()',
          'INVALID_SECRET_KEY'
        )
      }
      if (algorithm !== undefined && algorithm !== detected) {
        throw new PQAuthError(`The secretKey is an ${detected} key, not an ${algorithm} one`, 'INVALID_SECRET_KEY')
      }
      variant = detected
    }
    const signature = getMlDsa(variant).sign(new TextEncoder().encode(payload), secret)
    return { payload, signature: toBase64(signature), algorithm: variant, issuedAt: now }
  } catch (err) {
    if (err instanceof PQAuthError) throw err
    throw new PQAuthError('"secretKey" is not a valid ML-DSA private key', 'INVALID_SECRET_KEY')
  } finally {
    secret?.fill(0)
  }
}

// ─── Mandate audit: check receipts and exports on your own machine ────────────
//
// FIPSign signs what it records about a mandate (see MandateReceipt). The functions below check those signatures and the hash
// chain locally, with the same library that checks the other signatures of this SDK: nothing is sent anywhere and no API key is
// needed. verifyMandateReceipt() and verifyMandateExport() never throw: whatever is wrong is listed in `problems`.
//
// A signature is only as trustworthy as the key it is checked with. Give them a key you already trusted (`publicKey`, the key
// GET /public-key returned when you integrated) or its fingerprint (`pinFingerprint`, from publicKeyFingerprint()); the keys of a
// project that has rotated its keys come with the export or from mandate.publicKeys(), and are accepted only if their own
// fingerprint is the pinned one.

const MANDATE_SIGNING_DOMAIN = 'FIPSIGN-MANDATE-v1\n'
const MANDATE_GENESIS_HASH   = '0'.repeat(64)

type JsonObject = Record<string, unknown>

function isJsonObject(value: unknown): value is JsonObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function isMandateEventShape(value: unknown): value is MandateEvent {
  return isJsonObject(value) &&
    Number.isSafeInteger(value.seq) && Number.isSafeInteger(value.at) &&
    typeof value.type === 'string' && typeof value.prevHash === 'string' &&
    typeof value.hash === 'string' && typeof value.body === 'string'
}

function toList<T>(value: T | T[] | undefined): T[] {
  return value === undefined ? [] : Array.isArray(value) ? value : [value]
}

/**
 * The fingerprint of a public key: SHA-256, lowercase hex, of the key bytes. It is the value a receipt carries as
 * `keyFingerprint`. Keep the fingerprint of your project's key (GET /public-key, the day you integrate) and pass it as
 * `pinFingerprint` when you check a receipt or an export: the check then does not depend on FIPSign's word about which key is yours.
 *
 * @example
 * const { publicKey } = await (await fetch('https://api.fipsign.dev/public-key', { headers: { 'X-API-Key': apiKey } })).json()
 * console.log(await publicKeyFingerprint(publicKey))   // save this value
 */
export async function publicKeyFingerprint(publicKey: string): Promise<string> {
  let bytes: Uint8Array
  try {
    if (typeof publicKey !== 'string' || publicKey.trim() === '') throw new Error('empty')
    bytes = fromBase64(publicKey.trim())
  } catch {
    throw new PQAuthError('"publicKey" is not a valid base64 public key', 'INVALID_PUBLIC_KEY')
  }
  const digest = await crypto.subtle.digest('SHA-256', new Uint8Array(bytes))
  return Array.from(new Uint8Array(digest)).map(b => b.toString(16).padStart(2, '0')).join('')
}

// The keys a check trusts: Map fingerprint -> public key (base64).
interface MandateTrust {
  trusted:  Map<string, string>
  problems: string[]
  keyTrust: MandateKeyTrust
}

// From what the caller gave: `publicKey` is trusted as it is; of the candidate keys (`keys`, plus those that come with the thing
// being checked), only those whose own fingerprint is pinned. Without `publicKey` or `pinFingerprint`: nothing is trusted
// (strict) or every candidate is (`fipsign`: the answer then says keyTrust 'fipsign').
async function resolveMandateTrust(
  options:    MandateKeyOptions | undefined,
  candidates: unknown[],
  fallback:   'strict' | 'fipsign'
): Promise<MandateTrust> {
  const opts     = options ?? {}
  const given    = toList<unknown>(opts.publicKey).length > 0 || toList<unknown>(opts.pinFingerprint).length > 0
  const problems: string[] = []
  const trusted  = new Map<string, string>()

  // Every key that could be used, as base64 text, with its own fingerprint (never the one a list claims for it).
  const pool = new Map<string, string>()
  for (const c of [...toList<unknown>(opts.keys), ...candidates]) {
    const key = typeof c === 'string' ? c : isJsonObject(c) && typeof c.publicKey === 'string' ? c.publicKey : undefined
    if (key === undefined || key.trim() === '') continue
    try { pool.set(await publicKeyFingerprint(key), key.trim()) } catch { /* not a key: ignored */ }
  }

  if (!given) {
    if (fallback === 'strict') {
      return { trusted, keyTrust: 'pinned', problems: ['no key to trust: pass `publicKey` (the key you saved) or `pinFingerprint` (its fingerprint): a list of keys that comes from FIPSign is not trusted by itself'] }
    }
    return { trusted: pool, problems, keyTrust: 'fipsign' }
  }

  for (const k of toList<unknown>(opts.publicKey)) {
    if (typeof k !== 'string' || k.trim() === '') { problems.push('`publicKey` must be a base64 public key'); continue }
    try { trusted.set(await publicKeyFingerprint(k), k.trim()) } catch { problems.push('`publicKey` is not valid base64') }
  }
  const pins: string[] = []
  for (const p of toList<unknown>(opts.pinFingerprint)) {
    if (typeof p !== 'string' || !/^[0-9a-fA-F]{64}$/.test(p.trim())) {
      problems.push('`pinFingerprint` must be 64 hexadecimal characters (SHA-256 of the public key)')
      continue
    }
    pins.push(p.trim().toLowerCase())
  }
  for (const pin of pins) {
    const key = pool.get(pin)
    if (key !== undefined) trusted.set(pin, key)
    else if (!trusted.has(pin)) problems.push(`no key with fingerprint ${pin} among the keys given`)
  }
  return { trusted, problems, keyTrust: 'pinned' }
}

// Does the signature of `seal` verify, with the key named by its fingerprint, among the trusted keys? null if it does.
function checkMandateSeal(seal: JsonObject, trusted: Map<string, string>): string | null {
  const { signed, signature, algorithm, keyFingerprint } = seal
  if (typeof signed !== 'string' || typeof signature !== 'string' || typeof algorithm !== 'string' || typeof keyFingerprint !== 'string') {
    return 'the signature is not complete: signed, signature, algorithm and keyFingerprint are needed'
  }
  const publicKey = trusted.get(keyFingerprint)
  if (publicKey === undefined) return `the signing key ${keyFingerprint.slice(0, 16)}… is not one of the keys you trust`
  let mlDsa: ReturnType<typeof getMlDsa>
  try { mlDsa = getMlDsa(algorithm) } catch { return `unknown algorithm ${algorithm}` }
  let ok = false
  try {
    ok = mlDsa.verify(fromBase64(signature), new TextEncoder().encode(MANDATE_SIGNING_DOMAIN + signed), fromBase64(publicKey))
  } catch {
    ok = false
  }
  return ok ? null : 'the signature does not verify'
}

// The statement that was signed, as an object. It must be exactly the canonical text, of the expected kind.
function parseMandateStatement(signed: unknown, kind: string): { statement: JsonObject } | { error: string } {
  if (typeof signed !== 'string') return { error: 'the signed statement is missing' }
  let statement: unknown
  try { statement = JSON.parse(signed) } catch { return { error: 'the signed statement is not JSON' } }
  if (!isJsonObject(statement) || canonicalizeForSigning(statement) !== signed) return { error: 'the signed statement is not in canonical form' }
  if (statement.v !== 1 || statement.kind !== kind) return { error: `the statement is not of kind ${kind}` }
  return { statement }
}

// One event on its own: its hash is sha256(prevHash + "\n" + body) and its body says the same as its fields.
async function checkMandateEvent(e: MandateEvent, mandateId: string | undefined): Promise<string[]> {
  const bad: string[] = []
  if (await sha256Hex(`${e.prevHash}\n${e.body}`) !== e.hash) bad.push(`event ${e.seq}: hash is not sha256(prevHash + "\\n" + body)`)
  let body: unknown
  try { body = JSON.parse(e.body) } catch { bad.push(`event ${e.seq}: body is not JSON`); return bad }
  if (!isJsonObject(body)) { bad.push(`event ${e.seq}: body is not a JSON object`); return bad }
  if (canonicalizeForSigning(body) !== e.body) bad.push(`event ${e.seq}: body is not canonical JSON`)
  if (body.v !== 1 || body.seq !== e.seq || body.type !== e.type || body.at !== e.at || (mandateId && body.mandateId !== mandateId)) {
    bad.push(`event ${e.seq}: body does not match the event`)
  }
  return bad
}

async function checkMandateReceipt(
  input:   unknown,
  trusted: Map<string, string>,
  expect:  { projectId?: string; mandateId?: string }
): Promise<{ problems: string[]; projectId?: string; mandateId?: string; event?: MandateEvent }> {
  const raw = isJsonObject(input) && isJsonObject(input.receipt) ? input.receipt : input
  if (!isJsonObject(raw) || !isMandateEventShape(raw.event)) {
    return { problems: ['this is not a receipt: it needs signed, signature, algorithm, keyFingerprint and event'] }
  }
  const event    = raw.event
  const problems: string[] = []
  const sealErr  = checkMandateSeal(raw, trusted)
  if (sealErr) problems.push(sealErr)
  const parsed = parseMandateStatement(raw.signed, 'mandate.receipt')
  if ('error' in parsed) { problems.push(parsed.error); return { problems, event } }
  const s = parsed.statement
  if (s.seq !== event.seq || s.hash !== event.hash || s.at !== event.at) problems.push('the signed statement is not about the event the receipt carries')
  let body: unknown
  try { body = JSON.parse(event.body) } catch { /* reported by checkMandateEvent */ }
  if (!isJsonObject(body) || body.mandateId !== s.mandateId) problems.push('the event belongs to another mandate than the one signed')
  const mandateId = typeof s.mandateId === 'string' ? s.mandateId : undefined
  const projectId = typeof s.projectId === 'string' ? s.projectId : undefined
  problems.push(...await checkMandateEvent(event, mandateId))
  if (expect.projectId !== undefined && projectId !== expect.projectId) problems.push(`the receipt is for project ${String(s.projectId)}, not ${expect.projectId}`)
  if (expect.mandateId !== undefined && mandateId !== expect.mandateId) problems.push(`the receipt is for mandate ${String(s.mandateId)}, not ${expect.mandateId}`)
  return { problems, ...(projectId !== undefined ? { projectId } : {}), ...(mandateId !== undefined ? { mandateId } : {}), event }
}

// The receipts the caller kept, against the events of the export. A receipt holds the hash of its event, and that hash contains
// the one of the event before it: if the log holds the same hash at that seq, nothing up to there was changed since the receipt.
async function compareMandateReceipts(
  receipts: unknown[],
  trusted:  Map<string, string>,
  log:      { projectId: string; mandateId: string; events: MandateEvent[]; bySeq: Map<number, MandateEvent>; allPages: boolean }
): Promise<{ problems: string[]; notes: string[]; matched: number }> {
  const problems: string[] = []
  const notes:    string[] = []
  let matched = 0
  const first = log.events[0]
  const last  = log.events[log.events.length - 1]?.seq ?? 0
  for (let i = 0; i < receipts.length; i++) {
    const label = `receipt ${i + 1}`
    const found = await checkMandateReceipt(receipts[i], trusted, { projectId: log.projectId, mandateId: log.mandateId })
    if (found.problems.length > 0 || !found.event) {
      problems.push(...found.problems.map(p => `${label}: ${p}`))
      continue   // a receipt that does not check out says nothing about the log
    }
    const { seq, hash } = found.event
    if (seq > last) {
      if (log.allPages) problems.push(`${label} is of event ${seq}, but the log ends at event ${last}: events are missing, or this export was made before the receipt (export again)`)
      else notes.push(`${label} is of event ${seq}, which is after the pages you passed: not compared`)
      continue
    }
    // The event just before the first one of the export is still named by it, in prevHash.
    const logged = first && seq === first.seq - 1 ? first.prevHash : log.bySeq.get(seq)?.hash
    if (logged === undefined) {
      if (first && seq < first.seq) notes.push(`${label} is of event ${seq}, which is older than this export: not compared`)
      else problems.push(`${label} is of event ${seq}, which the export does not hold`)
      continue
    }
    if (logged !== hash) problems.push(`${label}: event ${seq} in the log is not the one the receipt is of (the history was changed)`)
    else matched++
  }
  return { problems, notes, matched }
}

async function checkMandateExport(pages: unknown, trust: MandateTrust, receipts: unknown[]): Promise<MandateExportCheck> {
  const empty = (problems: string[]): MandateExportCheck => ({
    valid: false, problems, notes: [], keyTrust: trust.keyTrust, projectId: '', mandateId: '',
    events: 0, lastSeq: 0, checkpoints: 0, sealedThrough: 0, headChecked: false, complete: false, final: false, receiptsMatched: 0,
  })
  const list = Array.isArray(pages) ? pages : [pages]
  if (list.length === 0 || !list.every(pg => isJsonObject(pg) && Array.isArray(pg.events) && typeof pg.projectId === 'string' && typeof pg.mandateId === 'string')) {
    return empty([...trust.problems, 'an export must be the pages returned by mandate.export(), in order: { projectId, mandateId, events, ... }'])
  }
  const exportPages = list as MandateExportPage[]
  if (!exportPages.every(pg => pg.events.every(isMandateEventShape))) {
    return empty([...trust.problems, 'the export holds an entry that is not an event'])
  }

  const problems = [...trust.problems]
  const notes:    string[] = []
  const { projectId, mandateId } = exportPages[0]
  const events: MandateEvent[] = []
  for (const pg of exportPages) {
    if (pg.projectId !== projectId || pg.mandateId !== mandateId) problems.push('the pages are not all of the same mandate')
    events.push(...pg.events)
  }
  if (events.length === 0) notes.push('the export holds no events')

  // 1. the chain: every event follows the one before it, and is what it says it is
  let prev = events[0]?.seq === 1 ? MANDATE_GENESIS_HASH : events[0]?.prevHash
  if (events[0] && events[0].seq !== 1) notes.push(`the export starts at event ${events[0].seq}: the events before it are not checked`)
  for (let i = 0; i < events.length; i++) {
    const e = events[i]
    if (i > 0 && e.seq !== events[i - 1].seq + 1) problems.push(`event ${e.seq} does not follow event ${events[i - 1].seq}: events are missing`)
    if (e.prevHash !== prev) problems.push(`event ${e.seq}: prevHash is not the hash of the event before it`)
    problems.push(...await checkMandateEvent(e, mandateId))
    prev = e.hash
  }
  const bySeq = new Map(events.map(e => [e.seq, e]))

  // 2. the checkpoints: FIPSign's signature over an event in the middle of the chain
  let sealedThrough = 0
  let checkpoints   = 0
  for (const e of events.filter(x => x.type === 'checkpoint')) {
    let b: unknown
    try { b = JSON.parse(e.body) } catch { continue }   // reported by checkMandateEvent
    if (!isJsonObject(b)) continue
    if (typeof b.coversSeq !== 'number' || typeof b.coversHash !== 'string') { problems.push(`checkpoint ${e.seq}: it is not well formed`); continue }
    const covered = bySeq.get(b.coversSeq)
    if (!covered) { notes.push(`checkpoint ${e.seq} covers event ${b.coversSeq}, which is not in this export`); continue }
    if (covered.hash !== b.coversHash) { problems.push(`checkpoint ${e.seq}: the event ${b.coversSeq} is not the one FIPSign sealed (the history was changed)`); continue }
    if (b.projectId !== projectId) { problems.push(`checkpoint ${e.seq}: it is for another project`); continue }
    const signed = canonicalizeForSigning({ v: 1, kind: 'mandate.checkpoint', projectId, mandateId, seq: b.coversSeq, hash: b.coversHash, at: b.at })
    const err = checkMandateSeal({ signed, signature: b.signature, algorithm: b.alg, keyFingerprint: b.keyFp }, trust.trusted)
    if (err) { problems.push(`checkpoint ${e.seq}: ${err}`); continue }
    checkpoints++
    sealedThrough = Math.max(sealedThrough, b.coversSeq)
  }

  // 3. the signed head: the end of the chain, as it was when the export was made or when the log was closed
  let headChecked = false
  let headIsFinal = false
  const head = [...exportPages].reverse().find(pg => pg.head)?.head ?? null
  if (head) {
    const err    = checkMandateSeal(head as unknown as JsonObject, trust.trusted)
    const parsed = parseMandateStatement(head.signed, 'mandate.export')
    if (err) problems.push(`head: ${err}`)
    else if ('error' in parsed) problems.push(`head: ${parsed.error}`)
    else {
      const s = parsed.statement
      const about = s.projectId === projectId && s.mandateId === mandateId && s.seq === head.seq && s.hash === head.hash && s.at === head.at
      if (!about) problems.push('head: the signed statement is not about this mandate and this head')
      const at = bySeq.get(head.seq)
      if (!at) notes.push(`the signed head is event ${head.seq}, which is not in this export`)
      else if (at.hash !== head.hash) problems.push(`head: the event ${head.seq} in the export is not the one FIPSign holds (the history was changed)`)
      else if (about) {
        headChecked = true
        headIsFinal = s.final === true
      }
    }
  }

  const lastSeq          = events[events.length - 1]?.seq ?? 0
  const lastIsCheckpoint = events[events.length - 1]?.type === 'checkpoint'
  const lastPage         = exportPages[exportPages.length - 1]
  // The last page says there is nothing after it, but the signed head is further on: the end of the chain was cut off.
  if (head && lastPage.nextAfter === null && head.seq > lastSeq) {
    problems.push(`head: FIPSign holds events up to ${head.seq}, the export ends at ${lastSeq}: events are missing at the end`)
  }
  // 4. the receipts the caller kept
  // Where the log ends is proven only by the signed head. Without it what was passed can be right and still not be all.
  if (lastPage.nextAfter !== null) notes.push(`these are not all the pages: the log goes on after event ${lastSeq}`)
  else if (!head) notes.push(`there is no signed head: nothing proves that the log ends at event ${lastSeq}`)
  const compared = await compareMandateReceipts(receipts, trust.trusted, { projectId, mandateId, events, bySeq, allPages: lastPage.nextAfter === null })
  problems.push(...compared.problems)
  notes.push(...compared.notes)

  // Only something signed can say that nothing follows: nextAfter is not.
  const endsAtHead = headChecked && head?.seq === lastSeq && lastPage.nextAfter === null

  return {
    valid: problems.length === 0, problems, notes, keyTrust: trust.keyTrust,
    projectId, mandateId, events: events.length, lastSeq, checkpoints, sealedThrough, headChecked,
    complete: events[0]?.seq === 1 && lastIsCheckpoint && sealedThrough === lastSeq - 1 && endsAtHead,
    final: endsAtHead && headIsFinal,
    receiptsMatched: compared.matched,
  }
}

// What the pages of an export say about their keys: the candidates a pinned fingerprint can be found among.
function exportKeyCandidates(pages: unknown): unknown[] {
  return (Array.isArray(pages) ? pages : [pages]).flatMap(pg => (isJsonObject(pg) && Array.isArray(pg.publicKeys) ? pg.publicKeys : []))
}

// The two checks behind the public functions. `candidates` are the keys that come from FIPSign (mandate.publicKeys(), the pages of
// an export); `fallback` says what happens when the caller gave neither `publicKey` nor `pinFingerprint`.
async function runReceiptCheck(
  receipt: unknown, options: MandateReceiptCheckOptions, candidates: unknown[], fallback: 'strict' | 'fipsign'
): Promise<MandateReceiptCheck> {
  let keyTrust: MandateKeyTrust = 'pinned'
  try {
    options = options ?? {}
    const trust = await resolveMandateTrust(options, candidates, fallback)
    keyTrust = trust.keyTrust
    if (trust.trusted.size === 0) {
      return { valid: false, keyTrust, problems: trust.problems.length > 0 ? trust.problems : ['there is no key to check the receipt with'] }
    }
    const found    = await checkMandateReceipt(receipt, trust.trusted, options.expect ?? {})
    const problems = [...trust.problems, ...found.problems]
    return {
      valid: problems.length === 0, problems, keyTrust,
      ...(found.projectId !== undefined ? { projectId: found.projectId } : {}),
      ...(found.mandateId !== undefined ? { mandateId: found.mandateId } : {}),
      ...(found.event     !== undefined ? { event:     found.event }     : {}),
    }
  } catch (err) {
    return { valid: false, keyTrust, problems: [`the receipt could not be checked: ${err instanceof Error ? err.message : 'unknown error'}`] }
  }
}

async function runRevocationCheck(
  receipt: unknown, options: MandateRevocationCheckOptions, candidates: unknown[], fallback: 'strict' | 'fipsign'
): Promise<MandateRevocationCheck> {
  let keyTrust: MandateKeyTrust = 'pinned'
  try {
    options = options ?? {}
    const trust = await resolveMandateTrust(options, candidates, fallback)
    keyTrust = trust.keyTrust
    if (trust.trusted.size === 0) {
      return { valid: false, keyTrust, problems: trust.problems.length > 0 ? trust.problems : ['there is no key to check the receipt with'] }
    }
    const raw = isJsonObject(receipt) && isJsonObject(receipt.receipt) ? receipt.receipt : receipt
    if (!isJsonObject(raw)) {
      return { valid: false, keyTrust, problems: ['this is not the receipt of a revocation: it needs signed, signature, algorithm and keyFingerprint'] }
    }
    const problems = [...trust.problems]
    const sealErr  = checkMandateSeal(raw, trust.trusted)
    if (sealErr) problems.push(sealErr)
    const parsed = parseMandateStatement(raw.signed, 'mandate.revocation')
    if ('error' in parsed) return { valid: false, keyTrust, problems: [...problems, parsed.error] }

    const { projectId, by, value, at, revokedBeforeMs } = parsed.statement
    if ((by !== 'agentId' && by !== 'issuedBy') || typeof value !== 'string' || typeof projectId !== 'string' ||
        typeof at !== 'number' || typeof revokedBeforeMs !== 'number') {
      return { valid: false, keyTrust, problems: [...problems, 'the signed statement is not a revocation'] }
    }
    const expect = options.expect ?? {}
    if (expect.projectId !== undefined && projectId !== expect.projectId) problems.push(`the revocation is of project ${projectId}, not ${expect.projectId}`)
    if (expect.agentId  !== undefined && !(by === 'agentId'  && value === expect.agentId))  problems.push(`the revocation is not of agent ${expect.agentId}`)
    if (expect.issuedBy !== undefined && !(by === 'issuedBy' && value === expect.issuedBy)) problems.push(`the revocation is not of issuer ${expect.issuedBy}`)
    return { valid: problems.length === 0, problems, keyTrust, projectId, by, value, revokedAt: at, revokedBeforeMs }
  } catch (err) {
    return { valid: false, keyTrust, problems: [`the receipt could not be checked: ${err instanceof Error ? err.message : 'unknown error'}`] }
  }
}

async function runExportCheck(
  pages: unknown, options: MandateExportCheckOptions, fallback: 'strict' | 'fipsign'
): Promise<MandateExportCheck> {
  const failed = (keyTrust: MandateKeyTrust, problems: string[]): MandateExportCheck => ({
    valid: false, problems, notes: [], keyTrust, projectId: '', mandateId: '',
    events: 0, lastSeq: 0, checkpoints: 0, sealedThrough: 0, headChecked: false, complete: false, final: false, receiptsMatched: 0,
  })
  let keyTrust: MandateKeyTrust = 'pinned'
  try {
    options = options ?? {}
    const trust = await resolveMandateTrust(options, exportKeyCandidates(pages), fallback)
    keyTrust = trust.keyTrust
    if (trust.trusted.size === 0) {
      return failed(keyTrust, trust.problems.length > 0 ? trust.problems : ['there is no key to check the export with'])
    }
    return await checkMandateExport(pages, trust, toList<unknown>(options.receipts))
  } catch (err) {
    return failed(keyTrust, [`the export could not be checked: ${err instanceof Error ? err.message : 'unknown error'}`])
  }
}

/**
 * Check a Mandate receipt on your own machine: the signature, the event it covers and its hash. Never throws and sends nothing
 * anywhere: `valid` is true only if everything checks out, and `problems` says what did not.
 *
 * `receipt` is what mandate.emit(), the PATCH methods or mandate.verify(..., { receipt: true }) returned: the `receipt` field, or
 * the whole answer. Keep the receipts you care about: each one commits to the whole history of the mandate up to its event, so
 * the history cannot be rewritten later without the receipt showing it.
 *
 * Say which key to trust with `publicKey` (the key you saved) or with `pinFingerprint` (its fingerprint) together with `keys`
 * (for example `(await pqauth.mandate.publicKeys()).keys`: it lists the keys the project had before a rotation too). A receipt
 * made with a key you did not give fails. Without either, nothing is trusted and the check fails: mandate.verifyReceipt() checks
 * against the keys FIPSign lists when you give nothing.
 *
 * @example
 * const { receipt } = await pqauth.mandate.suspend(id, { correlationId: 'ticket-4821' })
 * // later, wherever you keep it:
 * const check = await verifyMandateReceipt(receipt, { publicKey: SAVED_PUBLIC_KEY })
 * if (!check.valid) console.error(check.problems)
 */
export function verifyMandateReceipt(receipt: unknown, options: MandateReceiptCheckOptions = {}): Promise<MandateReceiptCheck> {
  return runReceiptCheck(receipt, options, [], 'strict')
}

/**
 * Check the receipt of a mandate.revokeAll() on your own machine: FIPSign's signature over what was revoked and until when.
 * Never throws and sends nothing anywhere. The keys are given as for verifyMandateReceipt().
 *
 * @example
 * const check = await verifyMandateRevocation(receipt, { publicKey: SAVED_PUBLIC_KEY, expect: { agentId: 'payer' } })
 * if (!check.valid) console.error(check.problems)
 */
export function verifyMandateRevocation(receipt: unknown, options: MandateRevocationCheckOptions = {}): Promise<MandateRevocationCheck> {
  return runRevocationCheck(receipt, options, [], 'strict')
}

/**
 * Check the audit log of a mandate, as mandate.exportAll() returns it, on your own machine: every event follows the one before
 * it and is what it says it is; the checkpoints (FIPSign's signature over an event in the middle of the chain) and the signed
 * head of the log verify; and no event was left out or changed. Never throws and sends nothing anywhere.
 *
 * `pages` are the pages of the export, in order (one page, or an array). Say which key to trust with `publicKey` or with
 * `pinFingerprint`: the keys then come from the export itself (`publicKeys`: it lists the keys the project had before a
 * rotation too) and a key is accepted only if its own fingerprint is the one you pinned. Without either, nothing is trusted and
 * the check fails: mandate.verifyExport() checks against the keys of the export when you give nothing.
 *
 * Pass the `receipts` you kept: each is compared with the log, and `receiptsMatched` says how many it holds as they say. This is
 * what shows a history that was rewritten after you got them.
 *
 * `complete` says whether the log starts at event 1 and ends in a checkpoint that seals everything before it. A log that is
 * `valid` but not `complete` has events at its end that only the signed head (or a receipt you hold) protects.
 *
 * @example
 * const pages = await pqauth.mandate.exportAll(id)
 * const check = await verifyMandateExport(pages, { pinFingerprint: SAVED_FINGERPRINT, receipts: savedReceipts })
 * if (!check.valid) console.error(check.problems)
 */
export function verifyMandateExport(pages: unknown, options: MandateExportCheckOptions = {}): Promise<MandateExportCheck> {
  return runExportCheck(pages, options, 'strict')
}

// ─── Public keys for local verification ──────────────────────────────────────

// The keys of the project, as GET /public-key lists them.
interface ProjectKeys {
  current: string
  /** Retired by a rotation and still accepted, until `expiresAt` (Unix seconds). */
  retired: { publicKey: string; expiresAt: number }[]
  /** The project's algorithm and the `iss` of its JWTs. */
  algorithm?: string
  issuer?:    string
}

function isRetiredKey(key: unknown): key is ProjectKeys['retired'][number] {
  const k = key as { publicKey?: unknown; expiresAt?: unknown } | null
  return typeof k?.publicKey === 'string' && typeof k.expiresAt === 'number'
}

const KEY_RENEW_MS   = 5 * 60_000    // ask for the keys again after this
const KEY_MAX_AGE_MS = 60 * 60_000   // never verify with keys older than this, even if FIPSign does not answer
const KEY_ASK_GAP_MS = 30_000        // the least time between two requests made while there are keys to work with

/**
 * Keeps the keys local verification trusts. Anyone can send a token with a bad signature, so nothing a token says may
 * throw the keys away or cause one request per token: that uses up the rate limit of /public-key and leaves the
 * application unable to verify anything.
 */
class ProjectKeyCache {
  private keys?:    ProjectKeys
  private loadedAt  = 0           // when the request that brought `keys` started
  private askedAt   = 0           // when the last request started
  private failure?: unknown       // why the last request failed, until one works
  private request?: Promise<ProjectKeys>

  constructor(private readonly load: () => Promise<ProjectKeys>) {}

  /** The keys to verify with now. Throws when there are none that can be trusted. */
  async get(): Promise<ProjectKeys> {
    const keys = this.keys
    const age  = Date.now() - this.loadedAt
    if (!keys || age >= KEY_MAX_AGE_MS) return this.ask()
    // Due for renewal and still good: a renewal that fails keeps them.
    if (age >= KEY_RENEW_MS && this.mayAsk()) return this.ask().catch(() => keys)
    return keys
  }

  /**
   * For a signature that matches none of `tried`: newer keys, or undefined when `tried` was asked for too recently to
   * ask again. Throws when the keys could not be confirmed, because then it is not known that the token is bad.
   */
  async newerThan(tried: ProjectKeys): Promise<ProjectKeys | undefined> {
    if (this.keys !== tried) return this.keys     // renewed while this token was being checked
    if (this.request || this.mayAsk()) return this.ask()
    if (this.failure) throw this.failure
    return undefined
  }

  private mayAsk(): boolean {
    return Date.now() - this.askedAt >= KEY_ASK_GAP_MS
  }

  // One request at a time, shared by everyone waiting for it.
  private ask(): Promise<ProjectKeys> {
    if (!this.request) {
      const startedAt = Date.now()
      this.askedAt = startedAt
      this.request = this.load()
        .then(
          keys => {
            this.keys     = keys
            this.loadedAt = startedAt
            this.failure  = undefined
            return keys
          },
          err => {
            this.failure = err
            throw err
          }
        )
        .finally(() => { this.request = undefined })
    }
    return this.request
  }
}

// ─── Revocations, for local verification ─────────────────────────────────────

// What GET /revocations answers, a page at a time.
interface RevocationPage {
  asOf:       number   // the server's time in ms: what to ask "since" next time
  tokens:     { tokenHash: string; expiresAt: number }[]
  subjects:   { subHash: string; revokedBeforeMs: number; expiresAt: number | null }[]
  nextCursor: string | null
}

interface Revocations {
  tokens:   Map<string, number>                                        // tokenHash → when the token expires (s)
  subjects: Map<string, { before: number; expiresAt: number | null }>  // subHash → issued up to this (ms) is revoked
  asOf:     number
}

const REVOCATIONS_RENEW_MS        = 60_000
const REVOCATIONS_ASK_GAP_MS      = 10_000   // after a request that failed, while there is a list to work with
const DEFAULT_MAX_REVOCATION_AGE  = 3_600
const REVOCATIONS_MAX_PAGES       = 1_000

function isRevocationPage(value: unknown): value is RevocationPage {
  const page = value as Partial<Record<keyof RevocationPage, unknown>> | null
  return typeof page?.asOf === 'number' && Array.isArray(page.tokens) && Array.isArray(page.subjects)
    && (page.nextCursor === null || typeof page.nextCursor === 'string')
}

// The list of the project. It is asked for in full once, then only for what is new. Entries are only ever added (and
// dropped once no token they cover can still be alive), so a list is never less strict than the one before it.
class RevocationCache {
  private list?:     Revocations
  private loadedAt   = 0     // when the request that brought the list up to date started
  private askedAt    = 0
  private retryAt    = 0     // no new request before this, after one that failed
  private dueSince   = 0     // a request started before this does not know of something this client revoked
  private request?:  Promise<Revocations>

  constructor(private readonly load: (since: number | undefined, cursor: string | undefined) => Promise<RevocationPage>) {}

  /** This client revoked something: the list it has does not say so yet. */
  outdate(): void {
    this.dueSince = Date.now()
    this.retryAt  = 0
  }

  /** The list to check against. Throws when there is none that can be trusted. */
  async get(maxAgeSeconds: number): Promise<Revocations> {
    // A request that was already on its way when this client revoked something may not bring it.
    if (this.request && this.askedAt < this.dueSince) await this.request.catch(() => {})
    const list = this.list
    const age  = Date.now() - this.loadedAt
    if (!list || age > maxAgeSeconds * 1000) return this.ask()
    const due = age >= REVOCATIONS_RENEW_MS || this.loadedAt < this.dueSince
    if (!due || Date.now() < this.retryAt) return list
    return this.ask().catch(() => list)   // still young enough: a renewal that fails keeps it
  }

  // One request at a time, shared by everyone waiting for it.
  private ask(): Promise<Revocations> {
    if (!this.request) {
      const startedAt = Date.now()
      this.askedAt = startedAt
      this.request = this.refresh()
        .then(list => { this.list = list; this.loadedAt = startedAt; return list })
        .catch(err => {
          const wait = err instanceof PQAuthError && err.retryAfter !== undefined ? err.retryAfter * 1000 : 0
          this.retryAt = Date.now() + Math.max(REVOCATIONS_ASK_GAP_MS, wait)
          throw err
        })
        .finally(() => { this.request = undefined })
    }
    return this.request
  }

  private async refresh(): Promise<Revocations> {
    const old = this.list
    // A first list is only used whole; what is added to one already in use can only make it stricter.
    const list: Revocations = old ?? { tokens: new Map(), subjects: new Map(), asOf: 0 }
    let cursor: string | undefined
    let asOf: number | undefined
    for (let pages = 0; ; pages++) {
      const page = await this.load(old?.asOf, cursor)
      asOf ??= page.asOf
      for (const t of page.tokens) list.tokens.set(t.tokenHash, t.expiresAt)
      for (const s of page.subjects) {
        const before = Math.max(s.revokedBeforeMs, list.subjects.get(s.subHash)?.before ?? 0)
        list.subjects.set(s.subHash, { before, expiresAt: s.expiresAt })
      }
      if (page.nextCursor === null) break
      if (page.nextCursor === cursor || pages >= REVOCATIONS_MAX_PAGES) {
        throw new PQAuthError('The revocation list does not end', 'NETWORK_ERROR')
      }
      cursor = page.nextCursor
    }
    list.asOf = asOf
    const over = Math.floor(Date.now() / 1000) - 60
    for (const [hash, expiresAt] of list.tokens) if (expiresAt < over) list.tokens.delete(hash)
    for (const [hash, s] of list.subjects) if (s.expiresAt !== null && s.expiresAt < over) list.subjects.delete(hash)
    return list
  }
}

// The same two checks as POST /verify, on a token whose signature was already found good.
async function isRevokedBy(list: Revocations, token: PQToken | string, payload: TokenPayload): Promise<boolean> {
  if (list.tokens.size > 0 && list.tokens.has(await tokenHash(token))) return true
  if (list.subjects.size === 0 || typeof payload.sub !== 'string') return false
  const cut = list.subjects.get(await sha256Hex(payload.sub))
  if (!cut) return false
  const issuedAt = typeof payload._iatms === 'number' ? payload._iatms : payload.iat * 1000
  return issuedAt <= cut.before
}

// ─── Document seals ───────────────────────────────────────────────────────────
// A seal says "this document, exactly so, was sealed by this project at this time". It does not expire. What is signed is
// SEAL_DOMAIN + the canonical JSON in `signed`: the SHA-512 of the document, the project, the key and the time.

const SEAL_DOMAIN = 'FIPSIGN-SEAL-v1\n'

/** The seal file: keep it next to the document. */
export interface FipsignSeal {
  fipsignSeal: 1
  /** The signed statement, as JSON text. Do not rewrite it: the signature is over these exact characters. */
  signed:      string
  signature:   string
  algorithm:   'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87'
  /** The public key that signed it, for checking without FIPSign. */
  publicKey:   string
}

/**
 * What is sealed or checked: the bytes of the document (for a file, `readFileSync(path)`), or its SHA-512 in hex when you
 * have hashed it yourself (a very large file). A text is not taken, so that a file path is never sealed for the file.
 */
export type SealDocument = Uint8Array | ArrayBuffer | { sha512: string }

export interface SealCreateResult {
  success:        boolean
  seal:           FipsignSeal
  sealId:         string
  sealedAt:       number
  /** SHA-512 (hex) of the document. */
  hash:           string
  keyFingerprint: string
  reference:      string | null
  meta:           { projectId: string; tokenCost: number; source: string }
  usage:          { freeRemaining: number; packRemaining: number; totalRemaining: number; month: string }
}

/** Why a seal is not good. */
export type SealInvalidReason = 'document_changed' | 'annulled' | 'not_on_record' | 'bad_signature' | 'untrusted_key' | 'not_a_seal'

export interface SealCheck {
  valid:           boolean
  reason?:         SealInvalidReason
  sealId?:         string
  projectId?:      string
  /** Unix seconds. */
  sealedAt?:       number
  annulledAt?:     number
  keyFingerprint?: string
  /** What whoever sealed it wrote about it. Their words, not checked by FIPSign. */
  reference?:      string | null
  /** When not valid: 'rejected' the seal was checked and is not good; 'unavailable' or 'rate_limited' it could not be checked. */
  failure?:        'rejected' | 'rate_limited' | 'unavailable'
  retryAfter?:     number
  error?:          string
}

export interface SealSummary {
  sealId:         string
  hash:           string
  reference:      string | null
  /** Name of the API key that made it, or 'dashboard'. */
  sealedBy:       string | null
  sealedAt:       number
  annulledAt:     number | null
  keyFingerprint: string
}

export interface SealListOptions {
  /** Only the seals of one document. */
  document?: SealDocument
  limit?:    number
  /** `nextCursor` of the page before. */
  cursor?:   string
}

async function sealHash(document: SealDocument): Promise<string> {
  if (document instanceof Uint8Array || document instanceof ArrayBuffer) {
    const digest = await crypto.subtle.digest('SHA-512', document as BufferSource)
    return Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('')
  }
  const hash = (document as { sha512?: unknown } | null)?.sha512
  if (typeof hash === 'string' && /^[0-9a-f]{128}$/i.test(hash)) return hash.toLowerCase()
  throw new PQAuthError(
    'Pass the bytes of the document (for a file: readFileSync(path)) or { sha512 } with its SHA-512 in hex',
    'INVALID_DOCUMENT'
  )
}

function isSealFile(seal: unknown): seal is FipsignSeal {
  const s = seal as Partial<FipsignSeal> | null
  return !!s && typeof s === 'object' && s.fipsignSeal === 1
    && typeof s.signed === 'string' && typeof s.signature === 'string' && typeof s.publicKey === 'string'
}

/**
 * Asks FIPSign whether this seal is good for this document. No API key and no tokens: whoever receives a document can
 * check it. Never throws for a seal that is not good or could not be checked: read `valid` and `failure`.
 *
 * @example
 * const check = await verifySeal(JSON.parse(readFileSync('contract.pdf.seal.json', 'utf8')), readFileSync('contract.pdf'))
 * if (!check.valid) console.log(check.reason ?? check.error)
 */
export async function verifySeal(
  seal: FipsignSeal, document: SealDocument, options: { baseUrl?: string; timeout?: number } = {}
): Promise<SealCheck> {
  const hash = await sealHash(document)
  if (!isSealFile(seal)) return { valid: false, reason: 'not_a_seal', failure: 'rejected' }

  const controller = new AbortController()
  const timer      = setTimeout(() => controller.abort(), options.timeout ?? 10_000)
  try {
    const res = await fetch(`${options.baseUrl ?? 'https://api.fipsign.dev'}/seal/verify`, {
      method:  'POST',
      headers: { 'Content-Type': 'application/json' },
      body:    JSON.stringify({ seal, hash }),
      signal:  controller.signal,
    })
    const data = await res.json() as SealCheck & { success?: boolean; error?: string }
    if (res.ok && data?.success === true && typeof data.valid === 'boolean') {
      const { success: _success, ...check } = data
      return check.valid ? check : { ...check, failure: 'rejected' }
    }
    if (res.status === 429) {
      const retryAfter = parseRetryAfter(res.headers?.get?.('Retry-After'))
      return { valid: false, failure: 'rate_limited', error: data?.error, ...(retryAfter === undefined ? {} : { retryAfter }) }
    }
    // 400: what was sent is not a seal FIPSign can read. Anything else: it did not check it.
    if (res.status === 400) return { valid: false, reason: 'not_a_seal', failure: 'rejected', error: data?.error }
    return { valid: false, failure: 'unavailable', error: data?.error ?? `Request failed with status ${res.status}` }
  } catch (err) {
    return { valid: false, failure: 'unavailable', error: err instanceof Error ? err.message : 'unknown error' }
  } finally {
    clearTimeout(timer)
  }
}

/**
 * Checks a seal on your own machine, without asking FIPSign. Give the fingerprint of the project's key
 * (publicKeyFingerprint()), or several if it has been rotated: without it anyone could make a "seal" with a key of theirs.
 *
 * It cannot see what only FIPSign knows: whether the seal was annulled, or whether FIPSign has it on record (which is what
 * tells a seal made with a stolen signing key apart). Use verifySeal() whenever FIPSign can be reached.
 */
export async function verifySealOffline(
  seal: FipsignSeal, document: SealDocument, options: { pinFingerprint: string | string[] }
): Promise<SealCheck> {
  const pins = toList(options?.pinFingerprint).map(pin => String(pin).trim().toLowerCase())
  if (pins.length === 0 || !pins.every(pin => /^[0-9a-f]{64}$/.test(pin))) {
    throw new PQAuthError('"pinFingerprint" is required: the 64 hexadecimal characters of publicKeyFingerprint()', 'INVALID_OPTIONS')
  }
  const hash = await sealHash(document)
  const no   = (reason: SealInvalidReason): SealCheck => ({ valid: false, reason, failure: 'rejected' })

  if (!isSealFile(seal)) return no('not_a_seal')
  let statement: Record<string, unknown>
  try { statement = JSON.parse(seal.signed) } catch { return no('not_a_seal') }
  if (!isJsonObject(statement) || statement.v !== 1 || statement.kind !== 'seal' || statement.hashAlg !== 'SHA-512'
    || typeof statement.hash !== 'string' || typeof statement.sealId !== 'string' || typeof statement.projectId !== 'string'
    || typeof statement.keyFingerprint !== 'string' || !Number.isSafeInteger(statement.at)) return no('not_a_seal')

  let fingerprint: string
  try { fingerprint = await publicKeyFingerprint(seal.publicKey) } catch { return no('not_a_seal') }
  if (!pins.includes(fingerprint) || statement.keyFingerprint !== fingerprint) return no('untrusted_key')

  const variant = { 'ML-DSA-44': ml_dsa44, 'ML-DSA-65': ml_dsa65, 'ML-DSA-87': ml_dsa87 }[seal.algorithm]
  let signed = false
  try {
    signed = !!variant && variant.verify(fromBase64(seal.signature), new TextEncoder().encode(SEAL_DOMAIN + seal.signed), fromBase64(seal.publicKey))
  } catch { /* not base64, or not the size of a signature or a key of that algorithm */ }
  if (!signed) return no('bad_signature')

  const about = {
    sealId: statement.sealId, projectId: statement.projectId, sealedAt: statement.at as number, keyFingerprint: fingerprint,
    reference: typeof statement.reference === 'string' ? statement.reference : null,
  }
  return statement.hash === hash ? { valid: true, ...about } : { valid: false, reason: 'document_changed', failure: 'rejected', ...about }
}

// ─── Batch seals ──────────────────────────────────────────────────────────────
// Many records under one seal, each of them provable on its own. The records are the leaves of a Merkle tree, in the
// shape of RFC 6962 (a node without a pair goes up a level as it is), and what FIPSign seals is a short text with the
// number of records and the root. Every record is hashed with a salt of its own, made from a secret of the batch: the
// proof of one record carries hashes of others, and without a salt records that are short and predictable (a meter, a
// time, a value) could be guessed from them. The Python SDK and fipsign.dev/seal compute the same: change them together.

const BATCH_DOMAIN    = 'FIPSIGN-BATCH-v1\n'
const MAX_BATCH_COUNT = 2 ** 32
const MAX_PROOF_PATH  = 32

/** One record of a batch. A text is sealed as it is (UTF-8); for a file, pass its bytes. */
export type BatchRecord = string | Uint8Array | ArrayBuffer

/** Keep it next to the records, to prove any of them later. `secret` is private: what you hand out is a proof. */
export interface SealBatch {
  fipsignBatch: 1
  secret: string
  count:  number
  root:   string
  seal:   FipsignSeal
}

/** The proof of one record: it carries the record and the seal, and nothing of the other records. */
export interface SealProof {
  fipsignProof:  1
  /** A text record. A record of bytes is in `recordBase64` instead. */
  record?:       string
  recordBase64?: string
  index:         number
  count:         number
  salt:          string
  path:          string[]
  seal:          FipsignSeal
}

export interface SealBatchResult extends SealCreateResult {
  batch: SealBatch
}

export interface ProofCheck extends Omit<SealCheck, 'reason'> {
  /** 'document_changed': the record, or its proof, is not what was sealed. */
  reason?: SealInvalidReason | 'not_a_proof'
  /** The record that was proved, its place and how many were sealed with it: only when `valid`. */
  record?: string | Uint8Array
  index?:  number
  count?:  number
}

const fromHex = (hex: string): Uint8Array =>
  Uint8Array.from({ length: hex.length / 2 }, (_, i) => parseInt(hex.slice(2 * i, 2 * i + 2), 16))

function recordBytes(record: unknown): Uint8Array {
  if (record instanceof Uint8Array) return record
  if (record instanceof ArrayBuffer) return new Uint8Array(record)
  if (typeof record === 'string') {
    const bytes = new TextEncoder().encode(record)
    if (new TextDecoder('utf-8', { ignoreBOM: true }).decode(bytes) === record) return bytes
  }
  throw new PQAuthError(
    'A record is a text or bytes. Turn an object into a text once, and keep that exact text', 'INVALID_DOCUMENT'
  )
}

function sha512Of(...parts: Uint8Array[]): Uint8Array {
  const hash = sha512.create()
  for (const part of parts) hash.update(part)
  return hash.digest()
}

// The first byte keeps a record from ever passing for a node of the tree, and a node for a record.
const leafHash = (salt: Uint8Array, record: Uint8Array) => sha512Of(Uint8Array.of(0), salt, record)
const nodeHash = (left: Uint8Array, right: Uint8Array) => sha512Of(Uint8Array.of(1), left, right)
const saltOf   = (secret: Uint8Array, index: number) => hmac(sha512, secret, new TextEncoder().encode(String(index))).slice(0, 32)

// The levels of the tree: the leaves first, the root last.
function batchTree(records: BatchRecord[], secret: Uint8Array): Uint8Array[][] {
  let level = Array.from(records, (record, i) => leafHash(saltOf(secret, i), recordBytes(record)))
  const levels = [level]
  while (level.length > 1) {
    const below = level
    level = Array.from({ length: Math.ceil(below.length / 2) }, (_, i) =>
      2 * i + 1 < below.length ? nodeHash(below[2 * i], below[2 * i + 1]) : below[2 * i])
    levels.push(level)
  }
  return levels
}

const batchDocument = (count: number, root: string): Uint8Array =>
  new TextEncoder().encode(`${BATCH_DOMAIN}count=${count}\nroot=${root}\n`)

function isBatch(batch: unknown): batch is SealBatch {
  const b = batch as Partial<SealBatch> | null
  return !!b && typeof b === 'object' && b.fipsignBatch === 1
    && typeof b.secret === 'string' && /^[0-9a-f]{64}$/.test(b.secret)
    && typeof b.root === 'string' && /^[0-9a-f]{128}$/.test(b.root)
    && Number.isSafeInteger(b.count) && (b.count as number) >= 1 && isSealFile(b.seal)
}

/**
 * The proof of one record of a batch made with pq.seal.createBatch(). No network and no tokens. `records` are all of
 * them, in the order they were sealed, exactly as they were.
 *
 * @example
 * const proof = await batchProof(batch, records, 41)
 * writeFileSync('reading-41.proof.json', JSON.stringify(proof))
 */
export async function batchProof(batch: SealBatch, records: BatchRecord[], index: number): Promise<SealProof> {
  if (!isBatch(batch)) throw new PQAuthError('That is not the "batch" that pq.seal.createBatch() returned', 'INVALID_BATCH')
  if (!Array.isArray(records) || records.length !== batch.count) {
    throw new PQAuthError(`This batch has ${batch.count} records: pass all of them, in the order they were sealed`, 'INVALID_BATCH')
  }
  if (!Number.isInteger(index) || index < 0 || index >= batch.count) {
    throw new PQAuthError(`"index" goes from 0 to ${batch.count - 1}`, 'INVALID_OPTIONS')
  }
  const secret = fromHex(batch.secret)
  const levels = batchTree(records, secret)
  if (toHex(levels[levels.length - 1][0]) !== batch.root) {
    throw new PQAuthError(
      'These are not the records that were sealed: the same ones, in the same order, exactly as they were', 'INVALID_BATCH'
    )
  }

  const path: string[] = []
  for (let level = 0, i = index; level < levels.length - 1; level++, i = Math.floor(i / 2)) {
    const sibling = i % 2 === 0 ? i + 1 : i - 1
    if (sibling < levels[level].length) path.push(toHex(levels[level][sibling]))
  }
  const record = records[index]
  return {
    fipsignProof: 1,
    ...(typeof record === 'string' ? { record } : { recordBase64: toBase64(recordBytes(record)) }),
    index,
    count: batch.count,
    salt:  toHex(saltOf(secret, index)),
    path,
    seal:  batch.seal,
  }
}

// What a proof claims: its record, and the text that must have been sealed for it to be true. Null when it is not a proof.
function openProof(proof: unknown) {
  if (!isJsonObject(proof) || proof.fipsignProof !== 1) return null
  const { record, recordBase64, index, count, salt, path, seal } = proof as unknown as SealProof
  if (!Number.isSafeInteger(count) || !Number.isSafeInteger(index) || index < 0 || index >= count || count > MAX_BATCH_COUNT) return null
  if (typeof salt !== 'string' || !/^[0-9a-f]{64}$/.test(salt)) return null
  if (!Array.isArray(path) || path.length > MAX_PROOF_PATH) return null
  if (!path.every(hash => typeof hash === 'string' && /^[0-9a-f]{128}$/.test(hash))) return null
  if ((record === undefined) === (recordBase64 === undefined)) return null
  if (record !== undefined ? typeof record !== 'string' : typeof recordBase64 !== 'string') return null

  try {
    const value = record !== undefined ? record : fromBase64(recordBase64 as string)
    let hash = leafHash(fromHex(salt), recordBytes(value))
    let used = 0
    for (let i = index, width = count; width > 1; i = Math.floor(i / 2), width = Math.ceil(width / 2)) {
      const sibling = i % 2 === 0 ? i + 1 : i - 1
      if (sibling >= width) continue                 // no pair on this level: it went up as it is
      if (used === path.length) return null
      const other = fromHex(path[used++])
      hash = i % 2 === 0 ? nodeHash(hash, other) : nodeHash(other, hash)
    }
    if (used !== path.length) return null
    return { record: value, index, count, seal, document: batchDocument(count, toHex(hash)) }
  } catch {
    return null                                      // not base64, or not a text
  }
}

const withRecord = (check: SealCheck, opened: NonNullable<ReturnType<typeof openProof>>): ProofCheck =>
  check.valid ? { ...check, record: opened.record, index: opened.index, count: opened.count } : check

/**
 * Asks FIPSign whether this proof is good: that the record it carries was sealed, and when. No API key and no tokens.
 * Never throws for a proof that is not good or could not be checked: read `valid` and `failure`.
 */
export async function verifyProof(proof: SealProof, options: { baseUrl?: string; timeout?: number } = {}): Promise<ProofCheck> {
  const opened = openProof(proof)
  if (!opened) return { valid: false, reason: 'not_a_proof', failure: 'rejected' }
  return withRecord(await verifySeal(opened.seal, opened.document, options), opened)
}

/** The same without asking FIPSign, with the limits of verifySealOffline(): read what it cannot see there. */
export async function verifyProofOffline(proof: SealProof, options: { pinFingerprint: string | string[] }): Promise<ProofCheck> {
  const opened = openProof(proof)
  if (!opened) return { valid: false, reason: 'not_a_proof', failure: 'rejected' }
  return withRecord(await verifySealOffline(opened.seal, opened.document, options), opened)
}

// ─── PQAuth client ────────────────────────────────────────────────────────────

const OPTION_NAMES = ['apiKey', 'baseUrl', 'timeout', 'localVerify', 'projectId', 'checkRevocations', 'maxRevocationAgeSeconds']

export class PQAuth {
  private readonly apiKey:      string
  private readonly baseUrl:     string
  private readonly timeout:     number
  private readonly localVerify: boolean
  private readonly projectId?:  string  // ← NUEVO
  private readonly checkRevocations:  boolean
  private readonly maxRevocationAge:  number
  private readonly publicKeys = new ProjectKeyCache(() => this.fetchPublicKeys())
  private readonly revocations = new RevocationCache((since, cursor) => this.fetchRevocations(since, cursor))
  private readonly revocationLists = new Map<string, RevocationListCache>()   // one per CA, by its keyId

  constructor(options: PQAuthOptions | string, ...extra: never[]) {
    // An option that is not read is worse than an error: a misspelled baseUrl sends the calls to production.
    if (extra.length > 0) {
      throw new PQAuthError('new PQAuth() takes one argument: the API key, or one object with all the options: new PQAuth({ apiKey, baseUrl })', 'INVALID_OPTIONS')
    }
    const unknown = typeof options === 'object' && options !== null ? Object.keys(options).find(name => !OPTION_NAMES.includes(name)) : undefined
    if (unknown !== undefined) {
      throw new PQAuthError(`Unknown option "${unknown}". The options are: ${OPTION_NAMES.join(', ')}`, 'INVALID_OPTIONS')
    }
    if (typeof options !== 'string') {
      const { checkRevocations, maxRevocationAgeSeconds: age } = options
      if (checkRevocations !== undefined && typeof checkRevocations !== 'boolean') {
        throw new PQAuthError('"checkRevocations" must be true or false', 'INVALID_OPTIONS')
      }
      if (age !== undefined && !(typeof age === 'number' && age >= 60)) {
        throw new PQAuthError('"maxRevocationAgeSeconds" must be a number of seconds, 60 or more', 'INVALID_OPTIONS')
      }
    }
    this.checkRevocations = typeof options !== 'string' && options.checkRevocations === true
    this.maxRevocationAge = (typeof options !== 'string' ? options.maxRevocationAgeSeconds : undefined) ?? DEFAULT_MAX_REVOCATION_AGE
    if (typeof options === 'string') {
      this.apiKey      = options
      this.baseUrl     = 'https://api.fipsign.dev'
      this.timeout     = 10_000
      this.localVerify = false
      this.projectId   = undefined
    } else {
      this.apiKey      = options.apiKey
      this.baseUrl     = options.baseUrl     ?? 'https://api.fipsign.dev'
      this.timeout     = options.timeout     ?? 10_000
      this.localVerify = options.localVerify ?? false
      this.projectId   = options.projectId
    }
    
    if (this.localVerify && !this.projectId) {
      throw new PQAuthError(
        'projectId is required when localVerify is true — get it from the dashboard or the meta.projectId field of /sign response',
        'MISSING_PROJECT_ID'
      )
    }
    if (!/^pqa_[0-9a-f]{64}$/.test(this.apiKey ?? '')) {
      throw new PQAuthError(
        'Invalid API key format — expected "pqa_" followed by 64 hex characters. Get one at https://app.fipsign.dev',
        'INVALID_API_KEY'
      )
    }
  }

  // ── Private: fetch wrapper ──────────────────────────────────────────────────

  // One call to the API. Resolves with whatever the server answered, whatever the status. Rejects only when
  // no usable answer arrived: PQAuthError TIMEOUT or NETWORK_ERROR (a body that is not JSON counts as that).
  private async send<T>(
    path: string,
    options: RequestInit = {}
  ): Promise<{ ok: boolean; status: number; data: T; retryAfter?: number }> {
    const controller = new AbortController()
    const timer      = setTimeout(() => controller.abort(), this.timeout)

    try {
      const res = await fetch(`${this.baseUrl}${path}`, {
        ...options,
        signal: controller.signal,
        headers: {
          'Content-Type': 'application/json',
          'X-API-Key':    this.apiKey,
          ...options.headers,
        },
      })

      const data = await res.json() as T
      return {
        ok:         res.ok,
        status:     res.status,
        data,
        retryAfter: parseRetryAfter(res.headers?.get?.('Retry-After')),
      }
    } catch (err) {
      if (err instanceof Error && err.name === 'AbortError') {
        throw new PQAuthError('Request timed out', 'TIMEOUT')
      }
      throw new PQAuthError(
        `Network error: ${err instanceof Error ? err.message : 'unknown'}`,
        'NETWORK_ERROR'
      )
    } finally {
      clearTimeout(timer)
    }
  }

  // `carries` names what the caller is going to use from the answer. An answer that says success without it did not
  // come from FIPSign (a wrong baseUrl, something in between): it is an error, not a result.
  private async request<T>(path: string, options: RequestInit = {}, carries: (keyof T & string)[] = []): Promise<T> {
    const { ok, status, data, retryAfter } =
      await this.send<{ success: boolean; error?: string; code?: unknown } & T>(path, options)

    if (!ok || !data?.success) throw apiError(status, data, retryAfter)

    const missing = carries.find((field) => data[field] === undefined || data[field] === null)
    if (missing !== undefined) throw new PQAuthError(incompleteAnswer(missing), 'API_ERROR', status)

    return data
  }

  // ── Private: the project's revocations ─────────────────────────────────────

  private async fetchRevocations(since: number | undefined, cursor: string | undefined): Promise<RevocationPage> {
    const query = new URLSearchParams()
    if (since !== undefined) query.set('since', String(since))
    if (cursor !== undefined) query.set('cursor', cursor)
    const search = query.toString()
    const { ok, status, data, retryAfter } = await this.send<unknown>(`/revocations${search ? `?${search}` : ''}`)
    // An answer that is not the list is not an empty list: whatever it is, nothing was checked.
    if (!ok || !isRevocationPage(data)) {
      throw new PQAuthError(`Failed to fetch the revocation list: ${status}`, 'NETWORK_ERROR', status, { retryAfter })
    }
    return data
  }

  // ── Private: the project's public keys ─────────────────────────────────────

  private async fetchPublicKeys(): Promise<ProjectKeys> {
    const controller = new AbortController()
    const timer      = setTimeout(() => controller.abort(), this.timeout)

    try {
      const res  = await fetch(`${this.baseUrl}/public-key`, { signal: controller.signal, headers: { 'X-API-Key': this.apiKey } })
      if (!res.ok) {
        throw new PQAuthError(
          `Failed to fetch public key: ${res.status}`, 'NETWORK_ERROR', res.status,
          { retryAfter: parseRetryAfter(res.headers?.get?.('Retry-After')) }
        )
      }
      const data = await res.json() as { publicKey: string; retiredKeys?: unknown; algorithm?: unknown; issuer?: unknown }
      if (!data.publicKey) throw new PQAuthError('Public key response missing publicKey field', 'NETWORK_ERROR')

      return {
        current:   data.publicKey,
        retired:   Array.isArray(data.retiredKeys) ? data.retiredKeys.filter(isRetiredKey) : [],
        algorithm: typeof data.algorithm === 'string' ? data.algorithm : undefined,
        issuer:    typeof data.issuer === 'string' ? data.issuer : undefined,
      }
    } catch (err) {
      if (err instanceof PQAuthError && err.status !== undefined) throw err   // the failed answer above, as it is
      if (err instanceof Error && err.name === 'AbortError') {
        throw new PQAuthError('Public key fetch timed out', 'TIMEOUT')
      }
      throw new PQAuthError(
        `Failed to fetch public key: ${err instanceof Error ? err.message : 'unknown'}`,
        'NETWORK_ERROR'
      )
    } finally {
      clearTimeout(timer)
    }
  }

  // ── sign() ──────────────────────────────────────────────────────────────────

  /**
   * Sign any payload with ML-DSA-65.
   *
   * The only required field is `sub` — any string identifying the entity:
   * a user, an order, a document, a device, an event, anything.
   * All other fields are stored in the payload and returned on verify.
   *
   * Each call counts against your monthly token quota.
   *
   * @example
   * const { token } = await pqauth.sign({ sub: 'user_123', role: 'admin' })
   * const { token } = await pqauth.sign({ sub: 'order_456', amount: 299.99 })
   * const { token } = await pqauth.sign({ sub: 'doc_789', hash: 'sha256:abc...' })
   */
  async sign(options: SignOptions): Promise<SignResult> {
    if (!options.sub) throw new PQAuthError('"sub" is required', 'MISSING_SUB')
    return this.request<SignResult>('/sign', { method: 'POST', body: JSON.stringify(options) }, ['token', 'meta', 'usage'])
  }

  // ── signJwt() ───────────────────────────────────────────────────────────────

  /**
   * The same as sign(), with the token written as a JWT (RFC 7515, ML-DSA names of RFC 9964), for software that
   * expects one. Same cost. verify() and revoke() take it as it is, and middleware() reads it from
   * `Authorization: Bearer`.
   *
   * The claims carry `iss`, `jti`, `iat` and `exp`, set by FIPSign: sending one of them, or `nbf`, is an HTTP 400.
   * `aud` may be sent (a string or a list of strings). verify() does not check it: compare `payload.aud` yourself.
   *
   * To verify without this SDK you need a JOSE library that knows ML-DSA and the project's public keys: publish them
   * from the dashboard. Whoever verifies on their own does not learn about revoked tokens.
   *
   * @example
   * const { token } = await pqauth.signJwt({ sub: 'user_123', aud: 'billing-api' })
   * res.json({ accessToken: token })
   */
  async signJwt(options: SignOptions): Promise<JwtSignResult> {
    if (!options.sub) throw new PQAuthError('"sub" is required', 'MISSING_SUB')
    return this.request<JwtSignResult>('/sign?format=jwt', { method: 'POST', body: JSON.stringify(options) }, ['token', 'meta', 'usage'])
  }

  // ── verify() ────────────────────────────────────────────────────────────────

  /**
   * Verify a PQAuth token: the object sign() returns, or the JWT string signJwt() returns.
   *
   * Never throws — returns { valid: false, error, failure } on failure.
   *
   * `failure` tells a token that was refused ('rejected') from a check that could not be done
   * ('rate_limited', 'quota_exhausted', 'unavailable'; see VerifyFailure). Decide on `failure`, not on
   * the text of `error`. Only 'rejected' means the token is bad.
   *
   * If localVerify: true, verification happens in memory, without an API call per token. The project's public keys are
   * fetched from FIPSign, renewed every 5 minutes and never used more than 1 hour after the last successful fetch.
   * After a key rotation, tokens signed with the previous key keep verifying for as long as the server accepts them.
   * Local verification checks the revocation list only with `checkRevocations: true`, and then learns of a revocation
   * within about a minute. Use remote verification where it has to be at once, such as payments or admin actions.
   *
   * A Mandate token is never a valid session token: verify() rejects it in both modes.
   * Use mandate.verify() for those.
   *
   * @example
   * const { valid, payload, failure, retryAfter } = await pqauth.verify(token)
   * if (!valid && failure === 'rejected') return res.status(401).json({ error: 'Unauthorized' })
   * if (!valid) return res.status(503).set('Retry-After', String(retryAfter ?? 5)).json({ error: 'Try again' })
   */
  async verify(token: PQToken | string): Promise<VerifyResult> {
    return this.localVerify ? this.verifyLocal(token) : this.verifyRemote(token)
  }

  private async verifyRemote(token: PQToken | string): Promise<VerifyResult> {
    try {
      const { ok, status, data, retryAfter } = await this.send<{
        success?: boolean; valid?: boolean; error?: string; code?: unknown; payload?: TokenPayload
      } | null>('/verify', {
        method: 'POST',
        body:   JSON.stringify({ token }),
      })
      // Valid only when the answer says so and brings the token's data: see request().
      if (ok && data?.success && data.valid === true && isJsonObject(data.payload)) {
        return { valid: true, payload: data.payload as TokenPayload, local: false }
      }
      return {
        valid:   false,
        payload: null,
        error:   data?.error ?? (ok && data?.success ? incompleteAnswer('payload') : `Request failed with status ${status}`),
        local:   false,
        ...classifyVerifyFailure(status, data, retryAfter),
      }
    } catch (err) {
      // No answer arrived (timeout, network, a body that is not JSON): the token was not checked.
      const message = err instanceof PQAuthError ? err.message : 'Unknown error'
      return { valid: false, payload: null, error: message, local: false, failure: 'unavailable' }
    }
  }

  private async verifyLocal(token: PQToken | string): Promise<VerifyResult> {
    try {
      const keys = await this.publicKeys.get()
      let payload: TokenPayload
      try {
        payload = verifyLocally(token, keys, this.projectId!)
      } catch (err) {
        if (!(err instanceof PQAuthError && err.code === 'INVALID_SIGNATURE')) throw err
        // The project may have rotated its keys since these were asked for.
        const newer = await this.publicKeys.newerThan(keys)
        if (!newer) throw err
        payload = verifyLocally(token, newer, this.projectId!)
      }
      if (this.checkRevocations && await isRevokedBy(await this.revocations.get(this.maxRevocationAge), token, payload)) {
        return { valid: false, payload: null, error: 'Token has been revoked', local: true, failure: 'rejected' }
      }
      return { valid: true, payload, local: true }
    } catch (err) {
      // The keys could not be fetched: nothing was checked.
      if (isNoAnswer(err)) return noAnswerResult(err)
      const message = err instanceof PQAuthError ? err.message : 'Unknown error'
      return { valid: false, payload: null, error: message, local: true, failure: 'rejected' }
    }
  }

  // ── revoke() ────────────────────────────────────────────────────────────────

  /**
   * Revoke a token immediately.
   *
   * Future verify() calls will reject it even if the signature is valid
   * and the token has not yet expired.
   *
   * Free — no token cost.
   *
   * @example
   * await pqauth.revoke(token, 'user logged out')
   */
  async revoke(token: PQToken | string, reason?: string): Promise<RevokeResult> {
    try {
      return await this.request<RevokeResult>('/revoke', {
        method: 'POST',
        body:   JSON.stringify({ token, reason }),
      }, ['message'])
    } finally {
      // Also when the answer was lost: it may have been done.
      this.revocations.outdate()
    }
  }

  // ── revokeSubject() ─────────────────────────────────────────────────────────

  /**
   * Revoke every token signed for a `sub` until now, without having any of them: sign a user out
   * of every device after a lost phone, a changed password or a closed account. Tokens signed
   * afterwards work as usual. Works for both forms, sign() and signJwt().
   *
   * verify() against the API rejects the revoked tokens, and so does local verification with
   * `checkRevocations: true`. Without it, and with the published keys of a JWT, they keep being
   * accepted until they expire. Mandates have their own: mandate.revoke().
   *
   * Needs a key with full access or with the "Tokens" permissions.
   *
   * Free — no token cost.
   *
   * @example
   * await pqauth.revokeSubject('user_123', 'password changed')
   */
  async revokeSubject(sub: string, reason?: string): Promise<RevokeSubjectResult> {
    if (!sub) throw new PQAuthError('"sub" is required', 'MISSING_SUB')
    try {
      return await this.request<RevokeSubjectResult>('/revoke-subject', {
        method: 'POST',
        body:   JSON.stringify({ sub, reason }),
      }, ['revokedAt'])
    } finally {
      this.revocations.outdate()
    }
  }

  // ── usage() ─────────────────────────────────────────────────────────────────

  /**
   * Get current token balance and 6-month usage history.
   */
  async usage(): Promise<UsageResult> {
    return this.request<UsageResult>('/usage')
  }

  private revocationListOf(keyId: string): RevocationListCache {
    let cache = this.revocationLists.get(keyId)
    if (!cache) {
      cache = new RevocationListCache(() => this.ca.getCrl({ keyId }))
      this.revocationLists.set(keyId, cache)
    }
    return cache
  }

  // ── ca ───────────────────────────────────────────────────────────────────────

  /**
   * Certificate Authority — issue and verify post-quantum certificates.
   *
   * The CA root is created once per project from the dashboard, where it can also be replaced or declared compromised.
   * Use ca.issue() to certify devices, services, or any entity at scale.
   * Use ca.verifyCert() to verify certificates entirely offline — no API call needed.
   *
   * @example — issue a certificate for a device
   * const { certificate } = await pqauth.ca.issue({
   *   subject:          'device-serial-00123',
   *   publicKey:        devicePublicKeyB64,
   *   expiresInSeconds: 365 * 24 * 60 * 60,
   *   meta:             { model: 'lock-v2', batch: '2026-05' },
   * })
   *
   * @example — verify a certificate offline
   * const result = pqauth.ca.verifyCert(deviceCert, rootCert)
   * if (!result.valid) return reject(result.error)
   *
   * @example — check revocation (and that the list was signed by the CA)
   * const list  = await pqauth.ca.getCrl()
   * const check = await pqauth.ca.verifyCrl(list, rootCert)
   * if (!check.valid) return reject(check.error)
   * const revoked = pqauth.ca.isCertRevoked(deviceCert, list.crl)
   */
  readonly ca = {

    /**
     * Issue a certificate signed by this project's CA.
     * Token cost: see https://fipsign.dev/guide#cost02
     */
    issue: (options: CaIssueCertOptions): Promise<CaIssueCertResult> =>
      this.request<CaIssueCertResult>('/ca/issue', {
        method: 'POST',
        body:   JSON.stringify(options),
      }, ['certificate', 'meta']),

    /**
     * Revoke a certificate immediately. Free — no token cost.
     */
    revokeCert: (certId: string, reason?: string): Promise<CaRevokeCertResult> =>
      this.request<CaRevokeCertResult>('/ca/revoke', {
        method: 'POST',
        body:   JSON.stringify({ certId, reason }),
      }, ['revokedAt']),

    /**
     * Get a certificate by ID.
     * Free — no token cost.
     */
    getCert: (certId: string): Promise<CaGetCertResult> =>
      this.request<CaGetCertResult>(`/ca/certificate/${encodeURIComponent(certId)}`),

    /**
     * Get the revocation list of this project's CA. Free — no token cost.
     *
     * Without options, the list of the CA that issues today. For a CA that was replaced, name it by `keyId` (from
     * ca.getRoot()) or `caId`. A CA declared compromised has no list: the call throws with serverCode `ca_compromised`.
     *
     * The list is signed by the CA (PQCert and X.509): `crl` has the entries and `raw` the whole signed object.
     * Check the signature with ca.verifyCrl() before you trust the list.
     */
getCrl: async (options: { keyId?: string; caId?: string } = {}): Promise<CaGetCrlResult> => {
  const query = new URLSearchParams()
  if (options.keyId !== undefined) query.set('keyId', options.keyId)
  if (options.caId !== undefined)  query.set('caId', options.caId)
  const asked = query.toString()
  const data = await this.request<Record<string, unknown>>(asked ? `/ca/crl?${asked}` : '/ca/crl')
  const rawCrl = data.crl

  // The answer carries `crl` as the signed object {caId, subject, format, algorithm, generatedAt, revokedCerts, signature}:
  // `crl` below is its revokedCerts, and `raw` keeps the whole object for ca.verifyCrl().
  if (rawCrl && !Array.isArray(rawCrl) && typeof rawCrl === 'object') {
    const obj = rawCrl as Record<string, unknown>
    return {
      caId:        (obj.caId        ?? data.caId        ?? '') as string,
      subject:     (obj.subject     ?? data.subject     ?? '') as string,
      crl:         (obj.revokedCerts ?? []) as CrlEntry[],
      generatedAt: (obj.generatedAt  ?? data.generatedAt ?? 0) as number,
      raw:         obj,
    }
  }

  // A plain array of entries (no signature): there is no `raw`, and ca.verifyCrl() says the list is not signed.
  return {
    caId:        (data.caId        as string) ?? '',
    subject:     (data.subject     as string) ?? '',
    crl:         (data.crl         ?? []) as CrlEntry[],
    generatedAt: (data.generatedAt as number) ?? 0,  // 0 = the service did not return the field (should not happen)
  }
},

    /**
     * The root certificate of your CA: what certificates are checked against. Free — no token cost.
     * Download it once and keep it with whoever verifies. `acceptedRoots` has the roots to accept today, more than one
     * after a CA was replaced.
     */
    getRoot: (): Promise<CaRootResult> =>
      this.request<CaRootResult>('/ca/root'),

    /**
     * Is whoever presented this certificate really its holder, and is the certificate still good? One call that checks:
     * that your CA issued it and it has not expired, that the one answering holds its private key, and that it has not
     * been revoked. Never throws — returns { valid: false, code, error } on any failure, and refuses when revocation
     * cannot be checked.
     *
     * 1. The service makes a challenge (createChallenge()) and sends it to the device.
     * 2. The device answers with signChallenge(), and sends its certificate.
     * 3. The service calls authenticate().
     *
     * @example
     * const challenge = createChallenge()                    // send it to the device, and use it only once
     * // on the device: signChallenge({ certificate, secretKey, challenge, audience: 'doors.example.com' })
     * const who = await pqauth.ca.authenticate({
     *   certificate, signature, challenge, audience: 'doors.example.com', rootCertificate,
     * })
     * if (!who.valid) return reject(who.code)
     * open(who.subject)
     */
    authenticate: async (options: CaAuthenticateOptions): Promise<CaAuthenticateResult> => {
      const refuse = (code: CaAuthenticateErrorCode, error: string): CaAuthenticateResult => ({ valid: false, code, error })
      const message = (err: unknown) => err instanceof Error ? err.message : 'Unknown error'
      let holder: CertificateHolder
      let root: PQCert | string
      try {
        const { certificate, challenge, audience, signature, rootCertificate } = options
        requireText(challenge, 'challenge')
        requireText(audience, 'audience')
        requireText(signature, 'signature')
        requireCrlAge(options.maxCrlAgeSeconds)
        const roots = Array.isArray(rootCertificate) ? rootCertificate : [rootCertificate]
        ;({ holder, root } = await checkCertificate(certificate, roots))
      } catch (err) {
        const code = err instanceof PQAuthError ? err.code : ''
        if (code === 'INVALID_ARGUMENT') return refuse('INVALID_ARGUMENT', message(err))
        if (code === 'CERT_EXPIRED' || code === 'ROOT_CERT_EXPIRED') return refuse('CERT_EXPIRED', message(err))
        if (code === 'CERT_NOT_YET_VALID') return refuse('CERT_NOT_YET_VALID', message(err))
        return refuse('INVALID_CERT', message(err))
      }

      let holds = false
      try {
        holds = getMlDsa(holder.algorithm).verify(fromBase64(options.signature), challengeMessage(holder.certId, options.audience, options.challenge), fromBase64(holder.publicKey))
      } catch {
        holds = false   // a signature of the wrong size or encoding is simply not a valid signature
      }
      if (!holds) return refuse('INVALID_SIGNATURE', 'The answer to the challenge was not signed with the private key of this certificate')

      // Last, so that nobody without a valid certificate and its key causes a request to FIPSign. The list is the one of
      // the CA that issued the certificate.
      const maxAge = options.maxCrlAgeSeconds ?? DEFAULT_MAX_CRL_AGE_SECONDS
      let lists: (CaGetCrlResult | SignedCrl)[]
      try {
        lists = options.crl === undefined ? [await this.revocationListOf(await caKeyId(root)).get(maxAge)]
          : Array.isArray(options.crl) ? options.crl : [options.crl]
      } catch (err) {
        if (err instanceof PQAuthError && err.serverCode === 'ca_compromised') return refuse('CA_COMPROMISED', message(err))
        return refuse('CRL_UNAVAILABLE', `Revocation could not be checked: ${message(err)}`)
      }
      let list: CaGetCrlResult | SignedCrl | undefined
      let generatedAt = 0
      let failure = 'No revocation list was given'
      for (const one of lists) {
        try {
          generatedAt = await verifyCrlLocally(one, root)
          list = one
          break
        } catch (err) {
          failure = message(err)
        }
      }
      if (list === undefined) return refuse('INVALID_CRL', failure)
      // A revocation is never undone, so it counts however old the list is. A closed CA's list is never signed again.
      const entries = ('signature' in list ? list.revokedCerts : (list.raw as unknown as SignedCrl).revokedCerts)
      if (entries.some(e => e.certId === holder.certId || (holder.serial !== undefined && e.serial === holder.serial))) {
        return refuse('CERT_REVOKED', 'This certificate has been revoked')
      }
      if (!(Date.now() / 1000 - generatedAt <= maxAge)) return refuse('CRL_TOO_OLD', `The revocation list is older than ${maxAge} seconds`)

      const { serial: _serial, algorithm: _algorithm, ...who } = holder
      return { valid: true, ...who }
    },

    /**
     * Verify a certificate entirely offline using the CA root certificate.
     * No API call — verifies the ML-DSA signature locally.
     * Does NOT check revocation, nor that whoever presents it holds its private key: ca.authenticate() checks all three.
     */
    verifyCert: (cert: PQCert, rootCert: PQCert): VerifyCertResult => {
      try {
        const { certId, subject, publicKey, expiresAt } = verifyPqCertHolder(cert, rootCert)
        return { valid: true, cert, certId, subject, publicKey, expiresAt }
      } catch (err) {
        const message = err instanceof PQAuthError ? err.message : 'Unknown error'
        return { valid: false, error: message }
      }
    },

    /**
     * Check if a certificate appears in a CRL.
     * Offline — pass the result of getCrl().
     *
     * Accepts the certificate itself (a PQCert object, or the PEM string of an X.509 certificate) or its certId.
     *
     * @example
     * const revoked = pqauth.ca.isCertRevoked(cert, list.crl)
     */
    isCertRevoked: (certOrId: PQCert | string, crl: CrlEntry[]): boolean => {
      if (typeof certOrId === 'string' && certOrId.includes('-----BEGIN')) {
        const serial = x509Serial(certOrId)
        return crl.some(entry => entry.serial === serial || entry.certId === `cert_${serial}`)
      }
      const id = typeof certOrId === 'string' ? certOrId : certOrId.id
      return crl.some(entry => entry.certId === id)
    },

    /**
     * Check that a revocation list was signed by this CA. Offline: no API call.
     *
     * Pass the result of ca.getCrl() (or the signed `crl` object of the REST answer) and the root certificate of the CA:
     * the CA_ROOT object of a PQCert CA, or the PEM string of an X.509 CA. When `valid` is true, the list is exactly what
     * the CA signed at `generatedAt`: nobody hid, added or changed a revocation, and it is not a list of another CA.
     * When you pass the result of ca.getCrl(), it also has to be the signed list (what you read from `crl` is what was signed).
     *
     * The signature covers `generatedAt`, so an old list cannot pass as a new one, but an old list that was signed is
     * still valid: decide how old a list you accept (`Date.now() / 1000 - result.generatedAt`).
     * It does not check the expiry of the root: ca.verifyCert() and ca.verifyX509Cert() do that for certificates.
     *
     * Never throws — returns { valid: false, error } on any failure.
     *
     * @example
     * const list  = await pqauth.ca.getCrl()
     * const check = await pqauth.ca.verifyCrl(list, rootCert)
     * if (!check.valid) return reject(check.error)
     * const revoked = pqauth.ca.isCertRevoked(deviceCert, list.crl)
     */
    verifyCrl: async (crl: CaGetCrlResult | SignedCrl, root: PQCert | string): Promise<VerifyCrlResult> => {
      try {
        return { valid: true, generatedAt: await verifyCrlLocally(crl, root) }
      } catch (err) {
        return { valid: false, error: err instanceof Error ? err.message : 'Unknown error' }
      }
    },

    /**
     * Verify an X.509 ML-DSA certificate entirely offline.
     * No API call — parses the PEM locally and verifies the ML-DSA signature.
     *
     * Only for X.509 format CAs. For PQCert format use ca.verifyCert() instead.
     * Does NOT check revocation, nor that whoever presents it holds its private key: ca.authenticate() checks all three.
     *
     * Never throws — returns { valid: false, error } on any failure.
     *
     * @example
     * const result = await pqauth.ca.verifyX509Cert(deviceCertPem, rootCertPem)
     * if (!result.valid) return reject(result.error)
     */
    verifyX509Cert: async (certPem: string, rootPem: string): Promise<VerifyCertResult> => {
      try {
        const { certId, subject, publicKey, expiresAt } = await verifyX509Locally(certPem, rootPem)
        return { valid: true, cert: certPem, certId, subject, publicKey, expiresAt }
      } catch (err) {
        return {
          valid: false,
          error: err instanceof Error ? err.message : 'Unknown error during X.509 verification',
        }
      }
    },
  }

  // ── mandate ──────────────────────────────────────────────────────────────────

  /**
   * Mandate — bounded, revocable authorization for AI agents and automated
   * services. A mandate defines what an agent can do (scope), for how long,
   * and under what usage limit (budget) — signed with ML-DSA so the agent
   * can carry proof of its own authorization.
   *
   * REST-only on the backend today — this namespace is a thin typed wrapper
   * over POST/PATCH/GET /mandate, same shape as `ca` above.
   *
   * @example — emit a mandate for an agent
   * const { mandate } = await pqauth.mandate.emit({
   *   agentId:          'agent_support_bot',
   *   issuedBy:         'user_42',
   *   scope:            ['read_tickets', 'send_reply'],
   *   budgetTotal:      100,
   *   expiresInSeconds: 3600,
   *   agentPublicKey:   agentKeys.publicKey,   // from generateAgentKeyPair(), where the agent lives
   * })
   *
   * @example — check authorization before the agent acts
   * const agentSignature = await signAgentCall({ mandate: mandate.token, action: 'send_reply', cost: 1, secretKey: agentKeys.secretKey })
   * const check = await pqauth.mandate.verify(mandate.token, 'send_reply', 1, { agentSignature })
   * if (check.result !== 'granted') return reject(check.reason)
   *
   * @example — narrow, suspend, resume, revoke
   * await pqauth.mandate.narrow(mandate.id, ['read_tickets'])
   * await pqauth.mandate.suspend(mandate.id)
   * await pqauth.mandate.resume(mandate.id)
   * await pqauth.mandate.revoke(mandate.id)
   */
  readonly mandate = {

    /**
     * Emit a new mandate. Billed at the platform price of POST /mandate (see the pricing table
     * in the guide).
     *
     * `budgetTotal: null` means no limit (budgetConsumed still accumulates); `0` is a budget of nothing. The budget is in
     * your own unit (money, e-mails, records). For amounts with decimals (crypto, cents) pass `decimals` and give every amount
     * as a string; `limits` adds rules per action (fixed cost, most per call, most in total, number of calls).
     *
     * @example — a payments agent in USDC
     * const { mandate } = await pqauth.mandate.emit({
     *   agentId: 'payer', issuedBy: 'finance@acme.com', scope: ['pay'], expiresInSeconds: 3600,
     *   unit: 'USDC', decimals: 6, budgetTotal: '500', limits: { pay: { maxPerCall: '100', maxCalls: 20 } },
     *   bearer: true,   // whoever holds the token can use it; see agentPublicKey below
     * })
     * await pqauth.mandate.verify(mandate.token, 'pay', '12.5', { resource: 'invoice-4821', idempotencyKey: 'invoice-4821' })
     *
     * With `agentPublicKey` the mandate is bound to its agent: every verify() must carry an `agentSignature` made with
     * the agent's private key. The agent keeps the private key; only the public key reaches FIPSign. A mandate that
     * anyone holding the token can use has to be asked for with `bearer: true`.
     *
     * @example — mandate with proof of possession
     * // where the agent lives (keep secretKey there). Pass { algorithm: 'ML-DSA-44' | 'ML-DSA-87' } to choose the variant:
     * const { publicKey, secretKey } = await generateAgentKeyPair()
     * // where you emit the mandate:
     * const { mandate } = await pqauth.mandate.emit({ ..., agentPublicKey: publicKey })
     * // each time the agent acts (agent side, no API key needed):
     * const agentSignature = await signAgentCall({ mandate: mandate.token, action: 'send_reply', cost: 1, secretKey })
     * // each time the service checks it:
     * const check = await pqauth.mandate.verify(mandate.token, 'send_reply', 1, { agentSignature })
     */
    emit: (options: MandateEmitOptions): Promise<MandateEmitResult> =>
      this.request<MandateEmitResult>('/mandate', {
        method: 'POST',
        body:   JSON.stringify(options),
      }, ['mandate']),

    /**
     * Verify a mandate token and check whether `action` is authorized
     * right now — signature, expiry, status, scope, and remaining budget,
     * all in one atomic server-side check.
     *
     * Never throws — returns { result: 'denied', reason, failure } on any failure
     * (invalid signature, expired, suspended, revoked, action not in
     * scope, budget exhausted, a missing/invalid agent signature, or a call that got no
     * usable answer). Billed (at the platform price of POST /mandate/verify) only when the
     * result is 'granted' — a denial from FIPSign is always free. `reason` is one of
     * MandateDenyReason, or the real error message for failures that never reach the mandate
     * checks (invalid API key, rate limit, network).
     *
     * `failure` tells a denial FIPSign decided ('rejected', 'rate_limited', 'quota_exhausted',
     * 'unavailable': nothing was consumed, repeating the call is safe) from
     * 'outcome_unknown' (timeout, network, server error: the call MAY have been granted and
     * charged; see MandateVerifyFailure for what to do). Decide on `failure`, not on `reason`.
     * The SDK never repeats a call by itself. To make repeating it safe, pass `options.idempotencyKey`: the same call with
     * the same key returns the same authorization (`replayed: true`) and spends nothing. If the action authorized did not
     * happen, mandate.void() gives it back.
     *
     * If the mandate was emitted with `agentPublicKey`, pass the agent's signature (made with
     * signAgentCall) in `options.agentSignature`. It covers this exact mandate, action, cost
     * and resource, expires within seconds and can be used once: make a new one for every call.
     *
     * Unlike pqauth.verify(), there is no local/offline mode here: budget
     * and scope are live mutable state that can only be checked against
     * the server, not the signature alone.
     *
     * @example
     * const check = await pqauth.mandate.verify(token, 'send_email', 1)
     * if (check.result !== 'granted') return reject(check.reason)
     */
    verify: async (token: PQToken, action: string, cost: MandateAmount, options?: MandateVerifyOptions): Promise<MandateVerifyResult> => {
      // Built before anything is sent: a value that cannot be written as JSON (a BigInt amount) means no call was made, which
      // is a refusal and never an unknown outcome.
      let body: string
      try {
        body = JSON.stringify({
          token, action, cost,
          ...(options?.resource !== undefined ? { resource: options.resource } : {}),
          ...(options?.idempotencyKey !== undefined ? { idempotencyKey: options.idempotencyKey } : {}),
          ...(options?.agentSignature ? { agentSignature: options.agentSignature } : {}),
          // Anything but false goes as it is: a value that is not a boolean is refused, never taken as "not required".
          ...(options?.requireAgentSignature !== undefined && options.requireAgentSignature !== false
            ? { requireAgentSignature: options.requireAgentSignature } : {}),
          ...(options?.receipt === true ? { receipt: true } : {}),
          ...(options?.correlationId !== undefined ? { correlationId: options.correlationId } : {}),
        })
      } catch {
        return {
          result: 'denied', failure: 'rejected',
          reason: 'The call could not be written as JSON: an amount is a number, or a decimal string such as "12.5"',
        }
      }
      const controller = new AbortController()
      const timer      = setTimeout(() => controller.abort(), this.timeout)
      // Set as soon as FIPSign's answer starts to arrive: the status alone tells whether the call could have been
      // applied, even when the body that follows cannot be read.
      let status:     number | undefined
      let retryAfter: number | undefined
      try {
        const res = await fetch(`${this.baseUrl}/mandate/verify`, {
          method:  'POST',
          signal:  controller.signal,
          headers: { 'Content-Type': 'application/json', 'X-API-Key': this.apiKey },
          body,
        })
        status     = res.status
        retryAfter = parseRetryAfter(res.headers?.get?.('Retry-After'))
        // Deliberately NOT using this.request() here: a 'denied' result is
        // a normal, expected outcome carrying real data (reason,
        // authorizedScope, budgetConsumedUnits, budgetTotalUnits) in a
        // 403 response — not an error to discard. request() only forwards
        // a generic `error` field on failure, which this endpoint doesn't
        // use, so those fields would be lost if we let it throw.
        const data = await res.json() as (MandateVerifyResult & { success?: boolean; error?: string; code?: unknown }) | null
        if (data?.result === 'granted') {
          if (options?.requireAgentSignature && data.agentSignatureVerified !== true) {
            return {
              result: 'denied', failure: 'outcome_unknown',
              reason: 'Granted without saying that the agent signature was checked: do not act on it. Check baseUrl',
            }
          }
          return data
        }
        if (data?.result === 'denied')  return { ...data, failure: 'rejected' }
        // Failures that never reach mandate-specific logic (invalid/missing
        // API key, rate limit, malformed body) come back through the
        // generic errorResponse() shape — { success:false, error } — with
        // no `result` field at all. Normalize those into the same denied
        // shape instead of silently dropping the real error message.
        return {
          result: 'denied',
          reason: data?.error ?? `Request failed with status ${res.status}`,
          ...(typeof data?.code === 'string' ? { code: data.code } : {}),
          ...classifyMandateVerifyFailure(res.status, data, retryAfter),
        }
      } catch (err) {
        if (err instanceof Error && err.name === 'AbortError') {
          // No usable answer: the call may have been applied.
          return { result: 'denied', reason: 'Request timed out', failure: 'outcome_unknown' }
        }
        // `status` is set only when an answer did start to arrive (its body was not JSON, or broke off): its status
        // still tells whether the call could have been applied. Without it, no answer arrived at all.
        return {
          result: 'denied',
          reason: err instanceof SyntaxError && status !== undefined
            ? `Request failed with status ${status}`
            : `Network error: ${err instanceof Error ? err.message : 'unknown'}`,
          ...(status === undefined ? { failure: 'outcome_unknown' as const } : classifyMandateVerifyFailure(status, null, retryAfter)),
        }
      } finally {
        clearTimeout(timer)
      }
    },

    /**
     * Permanently shrink a mandate: fewer actions, a lower budget, lower maximums or a maximum where there was none. Never
     * the other way round; to widen it, emit a new mandate. Costs tokens.
     *
     * @example
     * await pqauth.mandate.narrow(id, ['read'])                                    // only the scope
     * await pqauth.mandate.narrow(id, { budgetTotal: 100, limits: { pay: { maxPerCall: 10 } } })
     */
    narrow: (mandateId: string, changes: string[] | MandateNarrowChanges, options?: MandateChangeOptions): Promise<MandatePatchResult> => {
      const { scope, budgetTotal, limits } = Array.isArray(changes) ? { scope: changes } as MandateNarrowChanges : changes
      return this.request<MandatePatchResult>(`/mandate/${encodeURIComponent(mandateId)}`, {
        method: 'PATCH',
        body:   JSON.stringify({ action: 'narrow', scope, budgetTotal, limits, ...changeFields(options) }),
      }, ['status'])
    },

    /**
     * The action a verify authorized did not happen (the payment was rejected, the job failed): give back the budget it took
     * and the call it counted. Once: asking again answers `alreadyVoided: true` and returns nothing more. Needs a key with the
     * "Executor" permissions or with full access, never the agent's. Free; the platform tokens of the verify stay charged.
     *
     * Throws a PQAuthError if there is no such authorization (`serverCode: 'authorization_not_found'`).
     *
     * @example
     * const check = await pqauth.mandate.verify(token, 'pay', 30, { idempotencyKey: 'invoice-4821' })
     * // ...the payment fails...
     * await pqauth.mandate.void(mandate.id, { idempotencyKey: 'invoice-4821' })   // or { authorizationSeq: check.authorizationSeq }
     */
    void: (mandateId: string, authorization: MandateAuthorizationRef, options?: MandateChangeOptions): Promise<MandateVoidResult> =>
      this.request<MandateVoidResult>('/mandate/void', {
        method: 'POST',
        body:   JSON.stringify({
          mandateId,
          authorizationSeq: authorization.authorizationSeq,
          idempotencyKey:   authorization.idempotencyKey,
          ...changeFields(options),
        }),
      }, ['authorizationSeq']),

    /**
     * Revoke every mandate of an agent, or emitted by one issuer, up to now: for an agent that was compromised, or a person
     * who left. It holds from the moment it answers, however many mandates there are; the ones emitted afterwards are not
     * affected. Needs a full-access API key. Free. The receipt is that of the last revoke-all of this target that ended a
     * mandate: asking again, for instance because the answer was lost, gives it again.
     *
     * @example
     * const { receipt } = await pqauth.mandate.revokeAll({ agentId: 'payer' }, { reason: 'key leaked' })
     */
    revokeAll: (target: MandateRevokeAllTarget, options?: MandateRevokeAllOptions): Promise<MandateRevokeAllResult> =>
      this.request<MandateRevokeAllResult>('/mandate/revoke-all', {
        method: 'POST',
        body:   JSON.stringify({ agentId: target.agentId, issuedBy: target.issuedBy, reason: options?.reason, ...changeFields(options) }),
      }, ['revokedAt']),

    /** Temporarily pause a mandate. verify() will deny while suspended. */
    suspend: (mandateId: string, options?: MandateChangeOptions): Promise<MandatePatchResult> =>
      this.request<MandatePatchResult>(`/mandate/${encodeURIComponent(mandateId)}`, {
        method: 'PATCH',
        body:   JSON.stringify({ action: 'suspend', ...changeFields(options) }),
      }, ['status']),

    /** Reactivate a suspended mandate. Costs tokens. */
    resume: (mandateId: string, options?: MandateChangeOptions): Promise<MandatePatchResult> =>
      this.request<MandatePatchResult>(`/mandate/${encodeURIComponent(mandateId)}`, {
        method: 'PATCH',
        body:   JSON.stringify({ action: 'resume', ...changeFields(options) }),
      }, ['status']),

    /** Permanently terminate a mandate. Irreversible. */
    revoke: (mandateId: string, options?: MandateChangeOptions): Promise<MandatePatchResult> =>
      this.request<MandatePatchResult>(`/mandate/${encodeURIComponent(mandateId)}`, {
        method: 'PATCH',
        body:   JSON.stringify({ action: 'revoke', ...changeFields(options) }),
      }, ['status']),

    /** Get a mandate's current state by id. Free — no token cost. */
    get: (mandateId: string): Promise<MandateGetResult> =>
      this.request<MandateGetResult>(`/mandate/${encodeURIComponent(mandateId)}`),

    /**
     * List one page of this project's mandates, newest first. Free — no token cost.
     *
     * A page can hold fewer than `limit` mandates (even none) while `nextCursor` is not null:
     * keep following `nextCursor` until it is null, or use listAll().
     */
    list: (options?: MandateListOptions): Promise<MandateListResult> => {
      const params = new URLSearchParams()
      if (options?.agentId  !== undefined) params.set('agentId',  options.agentId)
      if (options?.issuedBy !== undefined) params.set('issuedBy', options.issuedBy)
      if (options?.status !== undefined) params.set('status', options.status)
      if (options?.limit  !== undefined) params.set('limit',  String(options.limit))
      if (options?.cursor !== undefined) params.set('cursor', options.cursor)
      const query = params.toString()
      return this.request<MandateListResult>(query ? `/mandate?${query}` : '/mandate')
    },

    /**
     * Iterate over every mandate of this project, newest first, following nextCursor page by page.
     * Free — no token cost. Stop early with `break`: no further page is requested.
     *
     * @example
     * for await (const m of pqauth.mandate.listAll()) console.log(m.id, m.status)
     * for await (const m of pqauth.mandate.listAll({ agentId: 'payer' })) console.log(m.id)
     * for await (const m of pqauth.mandate.listAll({ status: 'active' })) console.log(m.id)
     */
    listAll: (options?: Omit<MandateListOptions, 'cursor'>): AsyncGenerator<Mandate, void, undefined> =>
      this.iterateMandates(options),

    // ── audit: events, export, receipts ────────────────────────────────────────
    // Everything FIPSign records about a mandate (who emitted it, every call it granted or denied, every change) is kept as a
    // chain of events, and FIPSign signs what it records. These calls read that log; they need the API key of the project (an
    // agent key cannot read it), cost no platform tokens and count against the read rate limit of mandate.list().

    /**
     * One page of the audit log of a mandate, oldest event first. Free — no token cost.
     *
     * Events are numbered from 1 (`seq`) and chained: each one carries the hash of the one before it. Page with `after` (the
     * `nextAfter` of the previous page) or use eventsAll(). An event shows up here a few seconds after it happened.
     *
     * @example
     * const { events, head } = await pqauth.mandate.events(mandate.id)
     * for (const e of events) console.log(e.seq, e.type, JSON.parse(e.body))
     */
    events: (mandateId: string, options?: MandateEventsOptions): Promise<MandateEventsResult> => {
      const params = new URLSearchParams()
      if (options?.after !== undefined) params.set('after', String(options.after))
      if (options?.limit !== undefined) params.set('limit', String(options.limit))
      const query = params.toString()
      return this.request<MandateEventsResult>(`/mandate/${encodeURIComponent(mandateId)}/events${query ? `?${query}` : ''}`)
    },

    /**
     * Iterate over every event of a mandate, oldest first, following nextAfter page by page. Free — no token cost.
     * Stop early with `break`: no further page is requested.
     *
     * @example
     * for await (const e of pqauth.mandate.eventsAll(mandate.id)) console.log(e.seq, e.type)
     */
    eventsAll: (mandateId: string, options?: { limit?: number }): AsyncGenerator<MandateEvent, void, undefined> =>
      this.iterateMandateEvents(mandateId, options?.limit),

    /**
     * Search the events of ALL the mandates of the project, newest first: by mandate, type, action, API key, `correlationId`,
     * `resource`, the trace id of a W3C `traceparent` header, and period. Free — no token cost.
     *
     * Without `mandateId`, `resource`, `correlationId` or `traceId` the period is the last 7 days unless you give `from`, and it may span at
     * most 90 days. Page with `cursor` (the `nextCursor` of the previous page, as received) or use queryEventsAll().
     *
     * @example — everything that happened under one of your own ids
     * const { events } = await pqauth.mandate.queryEvents({ correlationId: 'ticket-4821' })
     * @example — every denied call of the last day
     * const { events } = await pqauth.mandate.queryEvents({ type: 'verify_denied', from: Math.floor(Date.now() / 1000) - 86_400 })
     */
    queryEvents: (query?: MandateEventsQuery): Promise<MandateEventsQueryResult> => {
      const text = eventsQueryString(query)
      return this.request<MandateEventsQueryResult>(text ? `/mandate/events?${text}` : '/mandate/events')
    },

    /**
     * Iterate over every event that matches the query, newest first, following nextCursor page by page. Free — no token cost.
     *
     * @example
     * for await (const e of pqauth.mandate.queryEventsAll({ type: 'verify_denied' })) console.log(e.mandateId, e.at)
     */
    queryEventsAll: (query?: MandateEventsQuery): AsyncGenerator<MandateProjectEvent, void, undefined> =>
      this.iterateMandateEventsQuery(query),

    /**
     * One page of the export of a mandate: its events plus FIPSign's signature over the end of the chain at this moment (`head`)
     * and the public keys of the project (`publicKeys`, the retired ones too). A signed export costs tokens, once however many
     * pages it has. Once the mandate has been deleted the head is the one signed when its log was closed, and it is free.
     *
     * Use exportAll() to get every page, and verifyMandateExport() (or mandate.verifyExport()) to check them.
     */
    export: (mandateId: string, options?: MandateExportOptions): Promise<MandateExportPage> => {
      const params = new URLSearchParams()
      if (options?.after !== undefined) params.set('after', String(options.after))
      if (options?.limit !== undefined) params.set('limit', String(options.limit))
      const query = params.toString()
      return this.request<MandateExportPage>(`/mandate/${encodeURIComponent(mandateId)}/export${query ? `?${query}` : ''}`)
    },

    /**
     * Every page of the export of a mandate, in order, ready for verifyMandateExport(). It costs what one export() does.
     *
     * @example — keep the export and check it on your own machine
     * const pages = await pqauth.mandate.exportAll(mandate.id)
     * const check = await verifyMandateExport(pages, { pinFingerprint: SAVED_FINGERPRINT })
     * if (!check.valid) console.error(check.problems)
     */
    exportAll: (mandateId: string, options?: { limit?: number }): Promise<MandateExportPage[]> =>
      this.collectMandateExport(mandateId, options?.limit),

    /**
     * Every public key this project has signed with: the current one first, then the retired ones. A receipt is checked with
     * the key that made it, so after a key rotation the old key is still needed. Free — no token cost.
     *
     * The list comes from FIPSign: to be sure a key is yours, compare its fingerprint with the one you saved
     * (publicKeyFingerprint()), or pass `pinFingerprint` to verifyMandateReceipt() / verifyMandateExport().
     */
    publicKeys: (): Promise<MandatePublicKeysResult> =>
      this.request<MandatePublicKeysResult>('/public-keys'),

    /**
     * Check a receipt (see MandateReceipt) on your own machine. Same as verifyMandateReceipt(), with one difference: when you
     * give neither `publicKey` nor `pinFingerprint`, it checks with the keys FIPSign lists (`keys` if you pass them, otherwise
     * mandate.publicKeys()) and says `keyTrust: 'fipsign'`. That detects a receipt or a log that was altered; it cannot tell a
     * key that FIPSign itself replaced. Give `publicKey` or `pinFingerprint` and the answer says `keyTrust: 'pinned'`.
     *
     * Throws a PQAuthError only if it has to fetch the keys and cannot. Whatever is wrong with the receipt is in `problems`.
     *
     * @example
     * const { receipt } = await pqauth.mandate.revoke(id, { correlationId: 'ticket-4821' })
     * const check = await pqauth.mandate.verifyReceipt(receipt, { pinFingerprint: SAVED_FINGERPRINT })
     * if (!check.valid) console.error(check.problems)
     */
    verifyReceipt: async (receipt: unknown, options: MandateReceiptCheckOptions = {}): Promise<MandateReceiptCheck> => {
      const onlyPublicKey = toList<unknown>(options.publicKey).length > 0 && toList<unknown>(options.pinFingerprint).length === 0
      const listed = options.keys === undefined && !onlyPublicKey ? (await this.mandate.publicKeys()).keys : []
      return runReceiptCheck(receipt, options, listed, 'fipsign')
    },

    /**
     * Check the receipt of a revokeAll() on your own machine. Same as verifyMandateRevocation(), with the difference of
     * verifyReceipt(): when you give neither `publicKey` nor `pinFingerprint`, it checks with the keys FIPSign lists.
     */
    verifyRevocation: async (receipt: unknown, options: MandateRevocationCheckOptions = {}): Promise<MandateRevocationCheck> => {
      const onlyPublicKey = toList<unknown>(options.publicKey).length > 0 && toList<unknown>(options.pinFingerprint).length === 0
      const listed = options.keys === undefined && !onlyPublicKey ? (await this.mandate.publicKeys()).keys : []
      return runRevocationCheck(receipt, options, listed, 'fipsign')
    },

    /**
     * Check the pages of an export (see exportAll()) on your own machine. Same as verifyMandateExport(), with one difference:
     * when you give neither `publicKey` nor `pinFingerprint`, it checks with the keys the export itself carries and says
     * `keyTrust: 'fipsign'` (see verifyReceipt()). Makes no request.
     */
    verifyExport: (pages: unknown, options: MandateExportCheckOptions = {}): Promise<MandateExportCheck> =>
      runExportCheck(pages, options, 'fipsign'),
  }
  // Follows nextAfter until it is null. The loop is driven by the pagination field, never by the page size.
  private async *iterateMandateEvents(mandateId: string, limit?: number): AsyncGenerator<MandateEvent, void, undefined> {
    let after = 0
    for (;;) {
      const page = await this.mandate.events(mandateId, { after, ...(limit !== undefined ? { limit } : {}) })
      for (const e of page.events) yield e
      if (page.nextAfter === null) return
      if (page.nextAfter <= after) throw new PQAuthError('Pagination did not advance', 'API_ERROR')
      after = page.nextAfter
    }
  }

  // Follows nextCursor until it is null.
  private async *iterateMandateEventsQuery(query: MandateEventsQuery | undefined): AsyncGenerator<MandateProjectEvent, void, undefined> {
    let cursor = query?.cursor
    for (;;) {
      const page = await this.mandate.queryEvents({ ...(query ?? {}), ...(cursor !== undefined ? { cursor } : {}) })
      for (const e of page.events) yield e
      if (page.nextCursor === null) return
      if (page.nextCursor === cursor) throw new PQAuthError('Pagination cursor did not advance', 'API_ERROR')
      cursor = page.nextCursor
    }
  }

  // Every page of an export, in order.
  private async collectMandateExport(mandateId: string, limit?: number): Promise<MandateExportPage[]> {
    const pages: MandateExportPage[] = []
    let after = 0
    for (;;) {
      const page = await this.mandate.export(mandateId, { after, ...(limit !== undefined ? { limit } : {}) })
      pages.push(page)
      if (page.nextAfter === null) return pages
      if (page.nextAfter <= after) throw new PQAuthError('Pagination did not advance', 'API_ERROR')
      after = page.nextAfter
    }
  }

  // Follows nextCursor until it is null. A page can be short or empty while more pages exist, so the
  // loop is driven by the cursor, never by the page size.
  private async *iterateMandates(options?: Omit<MandateListOptions, 'cursor'>): AsyncGenerator<Mandate, void, undefined> {
    let cursor: string | undefined
    for (;;) {
      const page = await this.mandate.list({
        ...(options ?? {}),
        ...(cursor !== undefined ? { cursor } : {}),
      })
      for (const m of page.mandates) yield m
      if (page.nextCursor === null) return
      if (page.nextCursor === cursor) {
        throw new PQAuthError('Pagination cursor did not advance', 'API_ERROR')
      }
      cursor = page.nextCursor
    }
  }

  // ── zes ──────────────────────────────────────────────────────────────────────

  /**
   * Zero-Exposure Signing — hash sensitive data locally and sign only the
   * hash. The original data never reaches the API.
   *
   * The hash is salted: sign() returns a random `salt` that is not part of the
   * token and is never sent to the API. Store it next to the data and pass it to
   * verify(). Without it, whoever sees the token cannot find the data by trying
   * guesses (a name, an ID number, an amount).
   *
   * Uses the standard sign()/verify() under the hood — this is a convenience
   * wrapper, not a different endpoint. Revocation and everything else work
   * exactly like any other token: use pqauth.revoke(token) directly, there
   * is no zes.revoke().
   *
   * @example — sign
   * const order = { id: 'ord_881', account: '000123456789', amount: '1500' }
   * const { token, salt } = await pqauth.zes.sign(order)
   * // send token and salt with the order to whoever has to check it
   *
   * @example — verify
   * const { valid, dataMatches } = await pqauth.zes.verify(token, order, salt)
   * if (!valid || !dataMatches) return reject('invalid or tampered')
   */
  readonly zes = {

    /**
     * Hashes `data` locally (keys sorted recursively for a deterministic result
     * regardless of key order) and signs only the hash. Costs the same as a
     * regular sign() call.
     *
     * The result has `hash` (what was signed) and `salt`. With `salted: false`
     * the hash is a plain SHA-256 of the data and there is no salt: use it only
     * for data nobody can guess, or for verifiers on fipsign-sdk 0.21.0 or older.
     */
    sign: async (
      data: unknown,
      options?: { expiresInSeconds?: number; salted?: boolean }
    ): Promise<SignResult & { hash: string; salt?: string }> => {
      const text = zesText(data)
      const salt = options?.salted === false ? undefined : toHex(crypto.getRandomValues(new Uint8Array(ZES_SALT_BYTES)))
      const hash = salt === undefined ? await sha256Hex(text) : await zesSaltedHash(salt, text)
      const result = await this.sign({
        sub: 'zes:' + hash,
        zes: true,
        ...(salt !== undefined ? { zesAlg: ZES_SALTED_ALGORITHM } : {}),
        ...(options?.expiresInSeconds !== undefined ? { expiresInSeconds: options.expiresInSeconds } : {}),
      })
      return { ...result, hash, ...(salt !== undefined ? { salt } : {}) }
    },

    /**
     * Verifies the token and confirms that the hash inside it matches `data`.
     * `data` and `salt` are never sent to the API.
     *
     * `salt` is the one sign() returned. Unsalted tokens (signed with
     * `salted: false`, or by fipsign-sdk 0.21.0 or older) need none.
     * Throws PQAuthError `MISSING_SALT` for a valid salted token without it, and
     * `UNHASHABLE_DATA` for data JSON cannot carry. A wrong salt is just a
     * mismatch.
     */
    verify: async (token: PQToken | string, data: unknown, salt?: string): Promise<VerifyResult & { dataMatches: boolean }> => {
      const text   = zesText(data)
      const result = await this.verify(token)
      if (!result.valid) return { ...result, dataMatches: false }

      let hash: string | undefined
      const algorithm = result.payload.zesAlg
      if (algorithm === undefined) {
        hash = await sha256Hex(text)
      } else if (algorithm === ZES_SALTED_ALGORITHM) {
        if (!salt) {
          throw new PQAuthError(
            'This zes token is salted: pass the salt that zes.sign() returned, as zes.verify(token, data, salt)',
            'MISSING_SALT'
          )
        }
        if (/^[0-9a-f]{64}$/.test(salt)) hash = await zesSaltedHash(salt, text)
      } else {
        return { ...result, dataMatches: false, error: `Unknown zes algorithm "${String(algorithm)}" — update fipsign-sdk` }
      }
      return { ...result, dataMatches: hash !== undefined && result.payload.sub === 'zes:' + hash }
    },
  }

  // ── seal ────────────────────────────────────────────────────────────────────

  /**
   * Seals of documents: proof, years later, that a document has not changed since a date. The document never leaves your
   * machine; only its SHA-512 is sent. Creating one costs tokens, checking one is free.
   *
   * @example
   * const { seal } = await pq.seal.create(readFileSync('contract.pdf'), { reference: 'Contract 2027-14' })
   * writeFileSync('contract.pdf.seal.json', JSON.stringify(seal))
   *
   * const check = await pq.seal.verify(seal, readFileSync('contract.pdf'))
   */
  readonly seal = {

    /** Seals a document. Needs a full-access key or a "Seal" key. */
    create: async (document: SealDocument, options: { reference?: string } = {}): Promise<SealCreateResult> => {
      const hash = await sealHash(document)
      return this.request<SealCreateResult>('/seal', {
        method: 'POST',
        body:   JSON.stringify({ hash, ...(options.reference !== undefined ? { reference: options.reference } : {}) }),
      }, ['seal', 'sealId'])
    },

    /** The same as verifySeal(), against the server of this client. */
    verify: (seal: FipsignSeal, document: SealDocument): Promise<SealCheck> =>
      verifySeal(seal, document, { baseUrl: this.baseUrl, timeout: this.timeout }),

    /**
     * Seals many records with one seal, at the price of one. Keep the records as they are and the `batch` that comes
     * back: with them, batchProof() proves any single record later without showing the others.
     */
    createBatch: async (records: BatchRecord[], options: { reference?: string } = {}): Promise<SealBatchResult> => {
      if (!Array.isArray(records) || records.length === 0) {
        throw new PQAuthError('Pass the records to seal: a list with at least one', 'INVALID_DOCUMENT')
      }
      const secret = crypto.getRandomValues(new Uint8Array(32))
      const levels = batchTree(records, secret)
      const count  = records.length
      const root   = toHex(levels[levels.length - 1][0])
      const made: SealCreateResult = await this.seal.create(batchDocument(count, root), options)
      return { ...made, batch: { fipsignBatch: 1, secret: toHex(secret), count, root, seal: made.seal } }
    },

    /** The same as verifyProof(), against the server of this client. */
    verifyProof: (proof: SealProof): Promise<ProofCheck> =>
      verifyProof(proof, { baseUrl: this.baseUrl, timeout: this.timeout }),

    /** The seals of the project, newest first. Needs a full-access key. */
    list: async (options: SealListOptions = {}): Promise<{ success: boolean; seals: SealSummary[]; nextCursor: string | null }> => {
      const query = new URLSearchParams()
      if (options.document !== undefined) query.set('hash', await sealHash(options.document))
      if (options.limit !== undefined)    query.set('limit', String(options.limit))
      if (options.cursor !== undefined)   query.set('cursor', options.cursor)
      const search = query.toString()
      return this.request(`/seal${search ? `?${search}` : ''}`, {}, ['seals'])
    },

    /** One seal, with its file again (`seal` is null if it can no longer be given). Needs a full-access key. */
    get: (sealId: string): Promise<SealSummary & { success: boolean; seal: FipsignSeal | null }> =>
      this.request(`/seal/${encodeURIComponent(sealId)}`, {}, ['sealId']),

    /** Says that a seal no longer counts. It cannot be undone. Needs a full-access key. */
    annul: (sealId: string): Promise<{ success: boolean; sealId: string; annulledAt: number }> =>
      this.request(`/seal/${encodeURIComponent(sealId)}/annul`, { method: 'POST', body: '{}' }, ['annulledAt']),
  }

  // ── middleware() ─────────────────────────────────────────────────────────────

  /**
   * Express / Fastify middleware. Node.js only.
   *
   * Reads `Authorization: Bearer <token>`, where the token is a JWT from signJwt(), or the object from sign() as
   * `btoa(JSON.stringify(token))`.
   *
   * Answers 401 only when the token is refused (`failure: 'rejected'`), or when the Authorization
   * header is missing or not a token. When FIPSign could not check the token (rate limit, quota,
   * timeout, network, server error, invalid API key) it answers 503 with
   * `{ error: 'Authentication service temporarily unavailable' }`, plus a `Retry-After` header
   * when the wait is known, so the user is not logged out for something that is not their fault.
   * To log the real cause, call verify() yourself and read `error` and `failure`.
   *
   * A zes token (`zes: true`, or a `sub` starting with 'zes:') is refused with 401: it is a proof about data,
   * handed to whoever has to check that data, and must not work as a login. verify() does accept it, so if you
   * check logins with verify() yourself, refuse those two marks there too.
   *
   * @example
   * app.use('/api', pqauth.middleware())
   */
  middleware() {
    return async (
      req: MiddlewareRequest & { user?: TokenPayload },
      res: MiddlewareResponse,
      next: NextFunction
    ) => {
      const authHeader  = req.headers['authorization']
      const headerValue = Array.isArray(authHeader) ? authHeader[0] : authHeader

      if (!headerValue?.startsWith('Bearer ')) {
        return res.status(401).json({ error: 'Authorization header required (Bearer <token>)' })
      }

      // A JWT is sent as it is; the other token object goes as base64 of its JSON, which never has a dot.
      const bearer = headerValue.slice(7)
      let token: PQToken | string
      if (bearer.includes('.')) {
        token = bearer
      } else {
        try {
          token = JSON.parse(atob(bearer)) as PQToken
        } catch {
          return res.status(401).json({ error: 'Invalid token format' })
        }
        // A string here would be taken for a JWT.
        if (typeof token !== 'object' || token === null) return res.status(401).json({ error: 'Invalid token format' })
      }

      const result = await this.verify(token)
      if (!result.valid) {
        if (result.failure === undefined || result.failure === 'rejected') {
          return res.status(401).json({ error: result.error ?? 'Invalid token' })
        }
        // FIPSign could not check the token: it is not to blame, so not a 401 (the app would log the user out).
        if (result.retryAfter !== undefined) res.setHeader?.('Retry-After', String(result.retryAfter))
        return res.status(503).json({ error: 'Authentication service temporarily unavailable' })
      }

      if (isZesPayload(result.payload!)) {
        return res.status(401).json({ error: 'This is a zes token, not a login token. Check it with zes.verify()' })
      }

      req.user = result.payload!
      next()
    }
  }

  // ── preloadPublicKey() ───────────────────────────────────────────────────────

  /**
   * Preload and cache the server's public key at startup, and with `checkRevocations` the revocation list too.
   *
   * @example
   * const pqauth = new PQAuth({ apiKey: 'pqa_...', localVerify: true, projectId: 'proj_...' })
   * await pqauth.preloadPublicKey()
   */
  async preloadPublicKey(): Promise<void> {
    await this.publicKeys.get()
    if (this.localVerify && this.checkRevocations) await this.revocations.get(this.maxRevocationAge)
  }

  // ── health() ─────────────────────────────────────────────────────────────────

  /**
   * Check the health of the PQAuth service.
   */
async health(): Promise<HealthResult> {
  const controller = new AbortController()
  const timer      = setTimeout(() => controller.abort(), this.timeout)
  try {
    const res  = await fetch(`${this.baseUrl}/health`, { signal: controller.signal })
    const data = await res.json() as HealthResult
    if (!res.ok) throw new PQAuthError(`Health check failed: ${res.status}`, 'API_ERROR', res.status)
    return data
  } catch (err) {
    if (err instanceof Error && err.name === 'AbortError') {
      throw new PQAuthError('Request timed out', 'TIMEOUT')
    }
    throw new PQAuthError(
      `Network error: ${err instanceof Error ? err.message : 'unknown'}`,
      'NETWORK_ERROR'
    )
  } finally {
    clearTimeout(timer)
  }
}
}

export default PQAuth