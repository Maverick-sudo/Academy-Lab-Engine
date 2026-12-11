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
