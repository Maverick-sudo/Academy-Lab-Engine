import crypto from 'node:crypto'

export interface SessionTokenPayload {
  sid: string
  uid: string
  exp: number
}

function base64UrlEncode(input: string | Buffer): string {
  return Buffer.from(input)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '')
}

function base64UrlDecode(input: string): string {
  const pad = input.length % 4 === 0 ? '' : '='.repeat(4 - (input.length % 4))
  return Buffer.from(input.replace(/-/g, '+').replace(/_/g, '/') + pad, 'base64').toString('utf8')
}

export function signSessionToken(payload: SessionTokenPayload, secret: string): string {
  const encoded = base64UrlEncode(JSON.stringify(payload))
  const sig = crypto.createHmac('sha256', secret).update(encoded).digest()
  return `${encoded}.${base64UrlEncode(sig)}`
}

export function verifySessionToken(
  token: string | undefined,
  secret: string,
  nowMs = Date.now()
): SessionTokenPayload | null {
  if (!token || typeof token !== 'string') return null
  const parts = token.split('.')
  if (parts.length !== 2) return null

  const [encoded, providedSig] = parts
  const expectedSig = base64UrlEncode(
    crypto.createHmac('sha256', secret).update(encoded).digest()
  )

  const a = Buffer.from(providedSig)
  const b = Buffer.from(expectedSig)
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return null
  }

  try {
    const parsed = JSON.parse(base64UrlDecode(encoded)) as SessionTokenPayload
    if (!parsed.sid || !parsed.uid || typeof parsed.exp !== 'number') return null
    if (parsed.exp <= nowMs) return null
    return parsed
  } catch {
    return null
  }
}

export interface LearnerJwtPayload {
  sub: string
  login?: string
  aud: string
  iss?: string
  exp: number
}

/**
 * Verifies a standard HS256 JWT issued for authenticated learners (e.g., via GitHub OAuth).
 * Required (fail-closed) before launching Phase 4C MicroVM vulnerable security targets.
 */
export function verifyLearnerJwt(
  token: string | undefined,
  secret: string | undefined,
  expectedAudience = 'academy-lab-engine',
  nowSec = Math.floor(Date.now() / 1000)
): LearnerJwtPayload | null {
  if (!token || !secret || typeof token !== 'string' || secret.length < 32) return null
  const parts = token.split('.')
  if (parts.length !== 3) return null

  const [headerB64, payloadB64, providedSig] = parts
  try {
    const header = JSON.parse(base64UrlDecode(headerB64)) as { alg?: string; typ?: string }
    if (header.alg !== 'HS256') return null
  } catch {
    return null
  }

  const signingInput = `${headerB64}.${payloadB64}`
  const expectedSig = base64UrlEncode(
    crypto.createHmac('sha256', secret).update(signingInput).digest()
  )
  const a = Buffer.from(providedSig)
  const b = Buffer.from(expectedSig)
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return null
  }

  try {
    const parsed = JSON.parse(base64UrlDecode(payloadB64)) as Partial<LearnerJwtPayload>
    if (!parsed.sub || typeof parsed.sub !== 'string') return null
    if (parsed.aud !== expectedAudience) return null
    if (typeof parsed.exp !== 'number' || parsed.exp <= nowSec) return null
    return parsed as LearnerJwtPayload
  } catch {
    return null
  }
}

export function signLearnerJwt(
  payload: LearnerJwtPayload,
  secret: string
): string {
  const headerB64 = base64UrlEncode(JSON.stringify({ alg: 'HS256', typ: 'JWT' }))
  const payloadB64 = base64UrlEncode(JSON.stringify(payload))
  const signingInput = `${headerB64}.${payloadB64}`
  const sig = base64UrlEncode(
    crypto.createHmac('sha256', secret).update(signingInput).digest()
  )
  return `${signingInput}.${sig}`
}
