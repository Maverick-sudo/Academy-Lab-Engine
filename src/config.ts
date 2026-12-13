export interface EngineConfig {
  port: number
  host: string
  allowedOrigins: string[]
  sessionTokenSecret: string
  learnerJwtSecret: string
  maxGlobalSessions: number
  maxTopologySessions: number
  maxMicroVmSessions: number
  maxSessionsPerUser: number
  sessionTtlSeconds: number
  sessionIdleSeconds: number
  defaultImage: string
  memoryLimit: string
  cpuLimit: string
  pidsLimit: number
  networkMode: string
}

function parseIntEnv(name: string, fallback: number, min = 1): number {
  const raw = process.env[name]
  if (!raw) return fallback
  const parsed = Number.parseInt(raw, 10)
  return Number.isFinite(parsed) && parsed >= min ? parsed : fallback
}

export function loadConfig(): EngineConfig {
  const isProd = process.env.NODE_ENV === 'production'
  const secret = process.env.SESSION_TOKEN_SECRET || 'dev-only-change-me-in-production-32bytes'

  if (isProd && (secret.length < 32 || secret.includes('dev-only'))) {
    throw new Error('SESSION_TOKEN_SECRET must be set to a strong >=32-char secret in production.')
  }

  const allowedOrigins = (
    process.env.ALLOWED_ORIGINS || 'http://localhost:3000,https://mav-dev-docs.vercel.app'
  )
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)

  const networkMode = process.env.LAB_NETWORK_MODE || 'none'
  if (isProd && networkMode !== 'none' && process.env.ALLOW_NON_ISOLATED_NETWORK !== 'true') {
    throw new Error('LAB_NETWORK_MODE must be "none" in production unless ALLOW_NON_ISOLATED_NETWORK=true.')
  }

  return {
    port: parseIntEnv('PORT', 4100, 1),
    host: process.env.HOST || '127.0.0.1',
    allowedOrigins,
    sessionTokenSecret: secret,
    learnerJwtSecret: process.env.LEARNER_JWT_SECRET || '',
    maxGlobalSessions: parseIntEnv('MAX_GLOBAL_SESSIONS', 10, 1),
    maxTopologySessions: parseIntEnv('MAX_TOPOLOGY_SESSIONS', 3, 1),
    maxMicroVmSessions: parseIntEnv('MAX_MICROVM_SESSIONS', 2, 1),
    maxSessionsPerUser: parseIntEnv('MAX_SESSIONS_PER_USER', 1, 1),
    sessionTtlSeconds: parseIntEnv('SESSION_TTL_SECONDS', 1800, 60),
    sessionIdleSeconds: parseIntEnv('SESSION_IDLE_SECONDS', 900, 60),
    defaultImage: process.env.LAB_IMAGE || 'academy-lab-linux:latest',
    memoryLimit: process.env.LAB_MEMORY_LIMIT || '256m',
    cpuLimit: process.env.LAB_CPU_LIMIT || '0.5',
    pidsLimit: parseIntEnv('LAB_PIDS_LIMIT', 64, 16),
    networkMode,
  }
}
