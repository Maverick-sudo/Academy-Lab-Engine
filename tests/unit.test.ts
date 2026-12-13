import test from 'node:test'
import assert from 'node:assert/strict'
import path from 'node:path'
import { createRequire } from 'node:module'
import { fileURLToPath } from 'node:url'
import type WebSocketType from 'ws'
import { signSessionToken, verifySessionToken } from '../src/auth.js'
import { ScenarioRegistry } from '../src/scenarios.js'
import { SessionManager, SessionQuotaError } from '../src/sessionManager.js'
import { buildServer } from '../src/server.js'
import type { ContainerRuntime } from '../src/types.js'
import type { EngineConfig } from '../src/config.js'

const require = createRequire(import.meta.url)
const wsRequire = createRequire(require.resolve('@fastify/websocket'))
const WebSocket = wsRequire('ws') as typeof WebSocketType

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

test('HTTP server ignores spoofed body.userId, omits token from wsPath, and honors loopback X-Forwarded-For', async () => {
  const runtime = createMockRuntime()
  const { app } = await buildServer({ config: TEST_CONFIG, runtime, logger: false })

  try {
    // 1. Create session from client IP 203.0.113.10 behind loopback Caddy
    const r1 = await app.inject({
      method: 'POST',
      url: '/v1/sessions',
      remoteAddress: '127.0.0.1',
      headers: { 'x-forwarded-for': '203.0.113.10' },
      payload: { scenarioId: 'linux-networking-basics', userId: 'spoof-1' },
    })
    assert.equal(r1.statusCode, 201)
    const b1 = r1.json() as { sessionId: string; token: string; wsPath: string }
    assert.equal(b1.wsPath, `/v1/sessions/${b1.sessionId}/terminal`)
    assert.equal(b1.wsPath.includes('token'), false)

    // 2. Same IP attempting spoofed userId is still blocked by per-user quota (429) without leaking sessionId
    const r2 = await app.inject({
      method: 'POST',
      url: '/v1/sessions',
      remoteAddress: '127.0.0.1',
      headers: { 'x-forwarded-for': '203.0.113.10' },
      payload: { scenarioId: 'linux-networking-basics', userId: 'spoof-2' },
    })
    assert.equal(r2.statusCode, 429)
    const b2 = r2.json() as { error: string }
    assert.equal(b2.error.includes(b1.sessionId), false)

    // 3. Distinct client IP behind loopback Caddy succeeds
    const r3 = await app.inject({
      method: 'POST',
      url: '/v1/sessions',
      remoteAddress: '127.0.0.1',
      headers: { 'x-forwarded-for': '203.0.113.11' },
      payload: { scenarioId: 'linux-networking-basics' },
    })
    assert.equal(r3.statusCode, 201)
  } finally {
    await app.close()
  }
})

test('WebSocket terminal enforces Origin allowlist, first-frame auth, and single-attachment limit', async () => {
  const runtime = createMockRuntime()
  let attachedCount = 0
  const { app } = await buildServer({
    config: TEST_CONFIG,
    runtime,
    logger: false,
    attachTerminal: ({ socket }) => {
      attachedCount++
      socket.send('mock-pty-ready')
    },
  })

  await app.listen({ port: 0, host: '127.0.0.1' })
  const addr = app.server.address()
  assert.ok(addr && typeof addr === 'object')
  const baseUrl = `http://127.0.0.1:${addr.port}`
  const wsBase = `ws://127.0.0.1:${addr.port}`

  try {
    const createRes = await fetch(`${baseUrl}/v1/sessions`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scenarioId: 'linux-networking-basics' }),
    })
    assert.equal(createRes.status, 201)
    const { sessionId, token, wsPath } = (await createRes.json()) as {
      sessionId: string
      token: string
      wsPath: string
    }

    // 1. Disallowed Origin rejected with 4403
    const badOriginCode = await new Promise<number>((resolve) => {
      const ws = new WebSocket(`${wsBase}${wsPath}`, { headers: { Origin: 'https://evil.example' } })
      ws.on('close', (code) => resolve(code))
    })
    assert.equal(badOriginCode, 4403)
    assert.equal(attachedCount, 0)

    // 2. Bad first-frame token rejected with 4401
    const badAuthCode = await new Promise<number>((resolve) => {
      const ws = new WebSocket(`${wsBase}${wsPath}`, { headers: { Origin: 'http://localhost:3000' } })
      ws.on('open', () => ws.send(JSON.stringify({ type: 'auth', token: 'invalid.token' })))
      ws.on('close', (code) => resolve(code))
    })
    assert.equal(badAuthCode, 4401)
    assert.equal(attachedCount, 0)

    // 3. Valid first-frame auth succeeds and receives auth_ok + PTY output
    const ws1 = new WebSocket(`${wsBase}${wsPath}`, { headers: { Origin: 'http://localhost:3000' } })
    const messages: string[] = []
    await new Promise<void>((resolve, reject) => {
      ws1.on('open', () => ws1.send(JSON.stringify({ type: 'auth', token })))
      ws1.on('message', (data) => {
        messages.push(data.toString('utf8'))
        if (messages.length >= 2) resolve()
      })
      ws1.on('error', reject)
    })
    assert.equal(messages[0], JSON.stringify({ type: 'auth_ok' }))
    assert.equal(messages[1], 'mock-pty-ready')
    assert.equal(attachedCount, 1)

    // 4. Second concurrent WS to same session rejected with 4409
    const dupCode = await new Promise<number>((resolve) => {
      const ws2 = new WebSocket(`${wsBase}${wsPath}`, { headers: { Origin: 'http://localhost:3000' } })
      ws2.on('close', (code) => resolve(code))
    })
    assert.equal(dupCode, 4409)
    assert.equal(attachedCount, 1)

    // Cleanup
    ws1.close()
    const delRes = await fetch(`${baseUrl}/v1/sessions/${sessionId}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${token}` },
    })
    assert.equal(delRes.status, 200)
  } finally {
    await app.close()
  }
})
