import test from 'node:test'
import assert from 'node:assert/strict'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { signSessionToken, verifySessionToken } from '../src/auth.js'
import { ScenarioRegistry } from '../src/scenarios.js'
import { SessionManager, SessionQuotaError } from '../src/sessionManager.js'
import type { ContainerRuntime } from '../src/types.js'
import type { EngineConfig } from '../src/config.js'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const scenariosDir = path.resolve(__dirname, '..', 'scenarios')

function createMockRuntime(): ContainerRuntime & { destroyed: string[]; commands: string[] } {
  const destroyed: string[] = []
  const commands: string[] = []
  let seq = 0
  return {
    destroyed,
    commands,
    async ensureAvailable() {
      return true
    },
    async cleanupOrphans() {
      return 0
    },
    async spawn(opts) {
      seq++
      return { containerId: `mock-cid-${seq}`, containerName: `academy-lab-${opts.sessionId}` }
    },
    async execCommand(_cid, command) {
      commands.push(command)
      return { exitCode: 0, output: 'ok' }
    },
    async destroy(cid) {
      destroyed.push(cid)
    },
  }
}

const TEST_CONFIG: EngineConfig = {
  port: 4100,
  host: '127.0.0.1',
  allowedOrigins: ['http://localhost:3000'],
  sessionTokenSecret: 'test-secret-key-at-least-32-characters-long',
  maxGlobalSessions: 2,
  maxSessionsPerUser: 1,
  sessionTtlSeconds: 600,
  sessionIdleSeconds: 300,
  defaultImage: 'academy-lab-linux:latest',
  memoryLimit: '256m',
  cpuLimit: '0.5',
  pidsLimit: 64,
  networkMode: 'none',
}

test('HMAC session token signs, verifies, rejects tampering, and rejects expiry', () => {
  const now = 1_700_000_000_000
  const token = signSessionToken({ sid: 'abc123', uid: 'user1', exp: now + 60_000 }, TEST_CONFIG.sessionTokenSecret)

  const verified = verifySessionToken(token, TEST_CONFIG.sessionTokenSecret, now + 1000)
  assert.deepEqual(verified, { sid: 'abc123', uid: 'user1', exp: now + 60_000 })

  // Tampered token fails
  assert.equal(verifySessionToken(token + 'x', TEST_CONFIG.sessionTokenSecret, now + 1000), null)

  // Expired token fails
  assert.equal(verifySessionToken(token, TEST_CONFIG.sessionTokenSecret, now + 61_000), null)
})

test('ScenarioRegistry loads bundled Phase 4A scenarios', () => {
  const registry = new ScenarioRegistry(scenariosDir)
  const list = registry.list()
  assert.ok(list.length >= 2)
  assert.ok(registry.get('linux-networking-basics'))
  assert.ok(registry.get('linux-service-troubleshooting'))
})

test('SessionManager enforces per-user & global quotas, verifies checkpoints, and reaps expired sessions', async () => {
  const runtime = createMockRuntime()
  const registry = new ScenarioRegistry(scenariosDir)
  const manager = new SessionManager(TEST_CONFIG, runtime, registry)

  const s1 = await manager.createSession('alice', 'linux-networking-basics')
  assert.equal(s1.session.status, 'ready')

  // Per-user quota (max 1) blocks second session for alice
  await assert.rejects(
    () => manager.createSession('alice', 'linux-networking-basics'),
    (err: unknown) => err instanceof SessionQuotaError && err.statusCode === 429
  )

  // Second user succeeds (reaches global cap 2)
  const s2 = await manager.createSession('bob', 'linux-service-troubleshooting')
  assert.equal(s2.session.status, 'ready')

  // Global quota (max 2) blocks third user
  await assert.rejects(
    () => manager.createSession('charlie', 'linux-networking-basics'),
    (err: unknown) => err instanceof SessionQuotaError && err.statusCode === 503
  )

  // Server-side checkpoint verification runs scenario commands
  const results = await manager.verifyCheckpoints(s1.session.id)
  assert.equal(results.length, 2)
  assert.equal(results.every((r) => r.passed), true)

  // Reaper tears down expired sessions
  const reaped = await manager.reapExpired(s1.session.expiresAt + 1000)
  assert.equal(reaped, 2)
  assert.equal(runtime.destroyed.length, 2)
  assert.equal(manager.listActive().length, 0)
})
