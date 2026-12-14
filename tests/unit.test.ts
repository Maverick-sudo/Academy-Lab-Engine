import test from 'node:test'
import assert from 'node:assert/strict'
import path from 'node:path'
import { createRequire } from 'node:module'
import { fileURLToPath } from 'node:url'
import type WebSocketType from 'ws'
import { signLearnerJwt, signSessionToken, verifyLearnerJwt, verifySessionToken } from '../src/auth.js'
import { ScenarioRegistry } from '../src/scenarios.js'
import { SessionManager, SessionQuotaError } from '../src/sessionManager.js'
import { buildServer } from '../src/server.js'
import { DockerTopologyRuntime } from '../src/runtime/topology.js'
import { IncusMicroVmRuntime } from '../src/runtime/microvm.js'
import type { ContainerRuntime, MicroVmRuntime, SessionNodeInfo, TopologyRuntime } from '../src/types.js'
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

function createMockTopologyRuntime(): TopologyRuntime & {
  destroyedContainers: string[]
  destroyedNetworks: string[]
  execCalls: Array<{ cid: string; command: string; user?: string }>
} {
  const destroyedContainers: string[] = []
  const destroyedNetworks: string[] = []
  const execCalls: Array<{ cid: string; command: string; user?: string }> = []
  let seq = 0
  return {
    destroyedContainers,
    destroyedNetworks,
    execCalls,
    async ensureAvailable() {
      return true
    },
    async cleanupOrphanNetworks() {
      return 0
    },
    async spawnTopology(opts) {
      seq++
      const nodes: Record<string, SessionNodeInfo> = {}
      const nodeOrder: string[] = []
      const containerIds: string[] = []
      for (const n of opts.nodes) {
        const cid = `mock-topo-${seq}-${n.id}`
        nodes[n.id] = {
          id: n.id,
          label: n.label,
          role: n.role,
          containerId: cid,
          containerName: `academy-lab-${opts.sessionId}-${n.id}`,
          execUser: 'root',
        }
        nodeOrder.push(n.id)
        containerIds.push(cid)
      }
      const networkIds = opts.links.map((l) => `mock-net-${seq}-${l.id}`)
      return { nodes, nodeOrder, containerIds, networkIds }
    },
    async execCommand(cid, command, _timeoutMs, user) {
      execCalls.push({ cid, command, user })
      return { exitCode: 0, output: 'ok' }
    },
    async destroyTopology(containerIds, networkIds) {
      destroyedContainers.push(...containerIds)
      destroyedNetworks.push(...networkIds)
    },
  }
}

function createMockMicroVmRuntime(): MicroVmRuntime & {
  destroyedVms: string[]
  destroyedNets: string[]
} {
  const destroyedVms: string[] = []
  const destroyedNets: string[] = []
  let seq = 0
  return {
    destroyedVms,
    destroyedNets,
    async ensureAvailable() {
      return true
    },
    async cleanupOrphans() {
      return 0
    },
    async spawnMicroVmSession(opts) {
      seq++
      const nodes: Record<string, SessionNodeInfo> = {}
      const nodeOrder: string[] = []
      const containerIds: string[] = []
      for (const n of opts.nodes) {
        const vmName = `academy-vm-mock${seq}-${n.id}`
        nodes[n.id] = {
          id: n.id,
          label: n.label,
          role: n.role,
          containerId: vmName,
          containerName: vmName,
          execUser: 'root',
        }
        nodeOrder.push(n.id)
        containerIds.push(vmName)
      }
      const networkIds = [`acvm-mock${seq}`]
      return { nodes, nodeOrder, containerIds, networkIds }
    },
    async execCommand() {
      return { exitCode: 0, output: 'ok' }
    },
    async destroyMicroVmSession(vmNames, networkNames) {
      destroyedVms.push(...vmNames)
      destroyedNets.push(...networkNames)
    },
  }
}

const TEST_CONFIG: EngineConfig = {
  port: 4100,
  host: '127.0.0.1',
  allowedOrigins: ['http://localhost:3000'],
  sessionTokenSecret: 'test-secret-key-at-least-32-characters-long',
  learnerJwtSecret: 'learner-jwt-test-secret-at-least-32-chars!!',
  maxGlobalSessions: 2,
  maxTopologySessions: 1,
  maxMicroVmSessions: 1,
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

test('ScenarioRegistry loads bundled Phase 4A, 4B, and 4C scenarios', () => {
  const registry = new ScenarioRegistry(scenariosDir)
  const list = registry.list()
  assert.ok(list.length >= 8)
  assert.ok(registry.get('linux-networking-basics'))
  assert.ok(registry.get('linux-service-troubleshooting'))
  assert.equal(registry.get('ospf-dual-router-lab')?.mode, 'topology')
  assert.equal(registry.get('bgp-dual-as-peering')?.mode, 'topology')
  assert.equal(registry.get('vlan-inter-vlan-routing')?.mode, 'topology')
  assert.equal(registry.get('sec-linux-privesc-basics')?.mode, 'microvm')
  assert.equal(registry.get('sec-web-sqli-ssrf')?.mode, 'microvm')
  assert.equal(registry.get('sec-network-pivoting')?.mode, 'microvm')
})

test('ScenarioRegistry loads all 6 protocol-split CCNA topology scenarios', () => {
  const registry = new ScenarioRegistry(scenariosDir)
  const ccnaIds = [
    'ccna-vlan-trunking',
    'ccna-stp-etherchannel',
    'ccna-intervlan-hsrp',
    'ccna-ospf-multiarea',
    'ccna-nat-pat',
    'ccna-acl-hardening',
  ]
  for (const id of ccnaIds) {
    const sc = registry.get(id)
    assert.ok(sc, `Missing CCNA scenario: ${id}`)
    assert.equal(sc.mode, 'topology')
    assert.ok(sc.nodes && sc.nodes.length >= 3, `${id} should have >= 3 nodes`)
    assert.ok(sc.links && sc.links.length >= 1, `${id} should have >= 1 link`)
    assert.ok(sc.checkpoints.length >= 2, `${id} should have >= 2 checkpoints`)
    for (const node of sc.nodes) {
      for (const cap of node.capabilities || []) {
        assert.ok(cap === 'NET_ADMIN' || cap === 'NET_RAW', `Unexpected capability ${cap} on ${id}/${node.id}`)
      }
    }
  }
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
    assert.equal(messages[0], JSON.stringify({ type: 'auth_ok', node: 'main' }))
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

test('DockerTopologyRuntime rejects disallowed capabilities fail-closed before touching Docker', async () => {
  const runtime = new DockerTopologyRuntime()
  await assert.rejects(
    () =>
      runtime.spawnTopology({
        sessionId: 'cap-test',
        nodes: [
          {
            id: 'r1',
            label: 'Router 1',
            role: 'router',
            image: 'academy-lab-frr:latest',
            capabilities: ['NET_ADMIN', 'SYS_ADMIN'],
          },
        ],
        links: [],
        pidsLimit: 64,
      }),
    /Disallowed capability/
  )
})

test('Phase 4B topology sessions enforce topology quota, per-node checkpoints, node switching, and clean teardown', async () => {
  const runtime = createMockRuntime()
  const topoRuntime = createMockTopologyRuntime()
  const attachedContainers: string[] = []

  const { app } = await buildServer({
    config: TEST_CONFIG,
    runtime,
    topologyRuntime: topoRuntime,
    logger: false,
    attachTerminal: ({ containerId, socket }) => {
      attachedContainers.push(containerId)
      socket.send(`attached:${containerId}`)
    },
  })

  await app.listen({ port: 0, host: '127.0.0.1' })
  const addr = app.server.address()
  assert.ok(addr && typeof addr === 'object')
  const baseUrl = `http://127.0.0.1:${addr.port}`
  const wsBase = `ws://127.0.0.1:${addr.port}`

  try {
    // 1. Launch 4-node OSPF topology
    const r1 = await fetch(`${baseUrl}/v1/sessions`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-forwarded-for': '198.51.100.1' },
      body: JSON.stringify({ scenarioId: 'ospf-dual-router-lab' }),
    })
    assert.equal(r1.status, 201)
    const body = (await r1.json()) as {
      sessionId: string
      mode: string
      token: string
      wsPath: string
      nodes: Array<{ id: string; wsPath: string }>
      links: Array<{ id: string }>
    }
    assert.equal(body.mode, 'topology')
    assert.equal(body.nodes.length, 4)
    assert.equal(body.links.length, 3)
    assert.equal(body.wsPath, `/v1/sessions/${body.sessionId}/nodes/r1/terminal`)
    assert.equal(body.wsPath.includes('token'), false)

    // 2. Second topology user blocked by maxTopologySessions=1 (503)
    const r2 = await fetch(`${baseUrl}/v1/sessions`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-forwarded-for': '198.51.100.2' },
      body: JSON.stringify({ scenarioId: 'bgp-dual-as-peering' }),
    })
    assert.equal(r2.status, 503)

    // 3. Unknown node ID and prototype property names rejected with 4404
    for (const badId of ['nonexistent', 'constructor', 'toString']) {
      const badNodeCode = await new Promise<number>((resolve) => {
        const ws = new WebSocket(`${wsBase}/v1/sessions/${body.sessionId}/nodes/${badId}/terminal`, {
          headers: { Origin: 'http://localhost:3000' },
        })
        ws.on('close', (code) => resolve(code))
      })
      assert.equal(badNodeCode, 4404)
    }

    // 4. Attach to r1 with first-frame auth
    const wsR1 = new WebSocket(`${wsBase}${body.wsPath}`, {
      headers: { Origin: 'http://localhost:3000' },
    })
    const r1Msgs: string[] = []
    await new Promise<void>((resolve, reject) => {
      wsR1.on('open', () => wsR1.send(JSON.stringify({ type: 'auth', token: body.token })))
      wsR1.on('message', (data) => {
        r1Msgs.push(data.toString('utf8'))
        if (r1Msgs.length >= 2) resolve()
      })
      wsR1.on('error', reject)
    })
    assert.equal(r1Msgs[0], JSON.stringify({ type: 'auth_ok', node: 'r1' }))
    assert.equal(r1Msgs[1], 'attached:mock-topo-1-r1')

    // 5. Concurrent attach to pc1 while r1 is open rejected with 4409
    const pc1Node = body.nodes.find((n) => n.id === 'pc1')!
    const dupCode = await new Promise<number>((resolve) => {
      const ws = new WebSocket(`${wsBase}${pc1Node.wsPath}`, {
        headers: { Origin: 'http://localhost:3000' },
      })
      ws.on('close', (code) => resolve(code))
    })
    assert.equal(dupCode, 4409)

    // 6. Close r1 and switch cleanly to pc1
    await new Promise<void>((resolve) => {
      wsR1.once('close', () => resolve())
      wsR1.close()
    })
    const wsPc1 = new WebSocket(`${wsBase}${pc1Node.wsPath}`, {
      headers: { Origin: 'http://localhost:3000' },
    })
    const pc1Msgs: string[] = []
    await new Promise<void>((resolve, reject) => {
      wsPc1.on('open', () => wsPc1.send(JSON.stringify({ type: 'auth', token: body.token })))
      wsPc1.on('message', (data) => {
        pc1Msgs.push(data.toString('utf8'))
        if (pc1Msgs.length >= 2) resolve()
      })
      wsPc1.on('error', reject)
    })
    assert.equal(pc1Msgs[0], JSON.stringify({ type: 'auth_ok', node: 'pc1' }))
    assert.equal(pc1Msgs[1], 'attached:mock-topo-1-pc1')

    // 7. Verify checkpoints route to target nodes (r1 and pc1)
    const verRes = await fetch(`${baseUrl}/v1/sessions/${body.sessionId}/verify`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${body.token}` },
    })
    assert.equal(verRes.status, 200)
    assert.ok(topoRuntime.execCalls.some((c) => c.cid === 'mock-topo-1-r1'))
    assert.ok(topoRuntime.execCalls.some((c) => c.cid === 'mock-topo-1-pc1'))

    // 8. Destroy tears down all 4 containers and all 3 --internal networks
    wsPc1.close()
    const delRes = await fetch(`${baseUrl}/v1/sessions/${body.sessionId}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${body.token}` },
    })
    assert.equal(delRes.status, 200)
    assert.equal(topoRuntime.destroyedContainers.length, 4)
    assert.equal(topoRuntime.destroyedNetworks.length, 3)
  } finally {
    await app.close()
  }
})

test('Phase 4C MicroVM scenarios enforce HS256 learner JWT gate, fail-closed secret check, image allowlist, and MicroVM quota', async () => {
  const runtime = createMockRuntime()
  const microVmRuntime = createMockMicroVmRuntime()

  // 1. IncusMicroVmRuntime rejects disallowed image alias fail-closed
  const realVm = new IncusMicroVmRuntime()
  await assert.rejects(
    () =>
      realVm.spawnMicroVmSession({
        sessionId: 'img-test',
        nodes: [{ id: 't1', label: 'Bad', role: 'host', image: 'images:ubuntu/24.04' }],
        links: [],
      }),
    /Disallowed MicroVM image alias/
  )

  // 2. Fail-closed 503 when LEARNER_JWT_SECRET is unset
  const noSecretServer = await buildServer({
    config: { ...TEST_CONFIG, learnerJwtSecret: '' },
    runtime,
    microVmRuntime,
    logger: false,
  })
  try {
    const res503 = await noSecretServer.app.inject({
      method: 'POST',
      url: '/v1/sessions',
      payload: { scenarioId: 'sec-linux-privesc-basics' },
    })
    assert.equal(res503.statusCode, 503)
  } finally {
    await noSecretServer.app.close()
  }

  // 3. Enforce 401 without JWT, 201 with valid HS256 JWT, and 503 on MicroVM capacity
  const { app } = await buildServer({
    config: TEST_CONFIG,
    runtime,
    microVmRuntime,
    logger: false,
  })
  try {
    const res401 = await app.inject({
      method: 'POST',
      url: '/v1/sessions',
      payload: { scenarioId: 'sec-linux-privesc-basics' },
    })
    assert.equal(res401.statusCode, 401)

    const validJwt = signLearnerJwt(
      {
        sub: 'github:12345',
        login: 'maverick',
        aud: 'academy-lab-engine',
        exp: Math.floor(Date.now() / 1000) + 600,
      },
      TEST_CONFIG.learnerJwtSecret
    )
    assert.equal(verifyLearnerJwt(validJwt, TEST_CONFIG.learnerJwtSecret)?.sub, 'github:12345')

    // Negative JWT verification cases (tampered, expired, wrong aud, alg:none, short secret)
    assert.equal(verifyLearnerJwt(validJwt + 'x', TEST_CONFIG.learnerJwtSecret), null)
    const expiredJwt = signLearnerJwt(
      { sub: 'github:1', aud: 'academy-lab-engine', exp: Math.floor(Date.now() / 1000) - 10 },
      TEST_CONFIG.learnerJwtSecret
    )
    assert.equal(verifyLearnerJwt(expiredJwt, TEST_CONFIG.learnerJwtSecret), null)
    const wrongAudJwt = signLearnerJwt(
      { sub: 'github:1', aud: 'other-service', exp: Math.floor(Date.now() / 1000) + 600 },
      TEST_CONFIG.learnerJwtSecret
    )
    assert.equal(verifyLearnerJwt(wrongAudJwt, TEST_CONFIG.learnerJwtSecret), null)
    const algNoneHeader = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url')
    const algNonePayload = Buffer.from(
      JSON.stringify({ sub: 'github:1', aud: 'academy-lab-engine', exp: Math.floor(Date.now() / 1000) + 600 })
    ).toString('base64url')
    assert.equal(verifyLearnerJwt(`${algNoneHeader}.${algNonePayload}.`, TEST_CONFIG.learnerJwtSecret), null)
    assert.equal(verifyLearnerJwt(validJwt, 'too-short-secret'), null)
    // Raw token without 'Bearer ' prefix rejected with 401
    const resNoBearer = await app.inject({
      method: 'POST',
      url: '/v1/sessions',
      headers: { authorization: validJwt },
      payload: { scenarioId: 'sec-linux-privesc-basics' },
    })
    assert.equal(resNoBearer.statusCode, 401)

    const res201 = await app.inject({
      method: 'POST',
      url: '/v1/sessions',
      headers: { authorization: `Bearer ${validJwt}` },
      payload: { scenarioId: 'sec-linux-privesc-basics' },
    })
    assert.equal(res201.statusCode, 201)
    const body = res201.json() as { sessionId: string; mode: string; token: string }
    assert.equal(body.mode, 'microvm')

    // Second authenticated user blocked by maxMicroVmSessions=1 (503)
    const jwt2 = signLearnerJwt(
      {
        sub: 'github:67890',
        aud: 'academy-lab-engine',
        exp: Math.floor(Date.now() / 1000) + 600,
      },
      TEST_CONFIG.learnerJwtSecret
    )
    const resCap = await app.inject({
      method: 'POST',
      url: '/v1/sessions',
      headers: { authorization: `Bearer ${jwt2}` },
      payload: { scenarioId: 'sec-web-sqli-ssrf' },
    })
    assert.equal(resCap.statusCode, 503)

    // Teardown cleans up VMs & networks
    const delRes = await app.inject({
      method: 'DELETE',
      url: `/v1/sessions/${body.sessionId}`,
      headers: { authorization: `Bearer ${body.token}` },
    })
    assert.equal(delRes.statusCode, 200)
    assert.equal(microVmRuntime.destroyedVms.length, 1)
    assert.equal(microVmRuntime.destroyedNets.length, 1)
  } finally {
    await app.close()
  }
})
