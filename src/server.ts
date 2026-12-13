import path from 'node:path'
import { fileURLToPath } from 'node:url'
import Fastify, { type FastifyRequest } from 'fastify'
import cors from '@fastify/cors'
import rateLimit from '@fastify/rate-limit'
import websocket from '@fastify/websocket'
import type { WebSocket } from 'ws'
import { loadConfig, type EngineConfig } from './config.js'
import { verifyLearnerJwt, verifySessionToken } from './auth.js'
import { ScenarioRegistry } from './scenarios.js'
import { DockerContainerRuntime } from './runtime/docker.js'
import { DockerTopologyRuntime } from './runtime/topology.js'
import { IncusMicroVmRuntime } from './runtime/microvm.js'
import { attachContainerTerminal, type BridgeOptions } from './runtime/ptyBridge.js'
import { SessionManager, SessionQuotaError } from './sessionManager.js'
import type { ContainerRuntime, MicroVmRuntime, TopologyRuntime } from './types.js'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const scenariosDir = path.resolve(__dirname, '..', 'scenarios')
const WS_AUTH_TIMEOUT_MS = 5000
const WS_MAX_PAYLOAD_BYTES = 64 * 1024

const SAFE_NODE_ID_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/i

export interface BuildServerOptions {
  config?: EngineConfig
  runtime?: ContainerRuntime
  topologyRuntime?: TopologyRuntime
  microVmRuntime?: MicroVmRuntime
  attachTerminal?: (opts: BridgeOptions) => unknown
  logger?: boolean
}

export async function buildServer(options: BuildServerOptions = {}) {
  const config = options.config ?? loadConfig()
  const runtime = options.runtime ?? new DockerContainerRuntime()
  const topologyRuntime = options.topologyRuntime ?? new DockerTopologyRuntime()
  const microVmRuntime = options.microVmRuntime ?? new IncusMicroVmRuntime()
  const attachTerminal = options.attachTerminal ?? attachContainerTerminal
  const scenarios = new ScenarioRegistry(scenariosDir)
  const manager = new SessionManager(config, runtime, scenarios, topologyRuntime, microVmRuntime)
  const activeSockets = new Map<string, WebSocket>()

  const app = Fastify({
    trustProxy: 'loopback',
    logger:
      options.logger === false
        ? false
        : {
            redact: ['req.headers.authorization', 'req.headers.cookie'],
            serializers: {
              req(request) {
                return {
                  method: request.method,
                  url: request.url ? request.url.split('?')[0] : '',
                  remoteAddress: request.socket?.remoteAddress ? request.ip : undefined,
                }
              },
            },
          },
  })

  await app.register(cors, {
    origin: config.allowedOrigins,
    methods: ['GET', 'POST', 'DELETE', 'OPTIONS'],
  })

  await app.register(rateLimit, {
    max: 60,
    timeWindow: '1 minute',
  })

  await app.register(websocket, {
    options: {
      maxPayload: WS_MAX_PAYLOAD_BYTES,
    },
  })

  // Health & runtime status
  app.get('/health', async () => {
    const [dockerReady, microVmReady] = await Promise.all([
      runtime.ensureAvailable(),
      microVmRuntime.ensureAvailable(),
    ])
    return {
      ok: true,
      dockerReady,
      microVmReady,
      activeSessions: manager.listActive().length,
      maxGlobalSessions: config.maxGlobalSessions,
      activeTopologies: manager.listActiveTopologies().length,
      maxTopologySessions: config.maxTopologySessions,
      activeMicroVms: manager.listActiveMicroVms().length,
      maxMicroVmSessions: config.maxMicroVmSessions,
      scenarios: scenarios.list().length,
    }
  })

  // List available Stage 4A, 4B & 4C scenarios
  app.get('/v1/scenarios', async () => {
    return {
      scenarios: scenarios.list().map((s) => ({
        id: s.id,
        title: s.title,
        description: s.description,
        category: s.category,
        difficulty: s.difficulty,
        estimatedMinutes: s.estimatedMinutes,
        mode: s.mode === 'microvm' ? 'microvm' : s.mode === 'topology' ? 'topology' : 'single',
        requiresAuth: Boolean(s.requiresAuth || s.mode === 'microvm'),
        nodeCount: (s.mode === 'topology' || s.mode === 'microvm') && s.nodes ? s.nodes.length : 1,
        checkpoints: s.checkpoints.map((c) => ({
          id: c.id,
          title: c.title,
          description: c.description,
          node: c.node,
        })),
      })),
    }
  })

  // Create disposable lab session (single container, multi-node topology, or authenticated MicroVM)
  app.post<{ Body: { scenarioId?: string } }>(
    '/v1/sessions',
    {
      config: {
        rateLimit: { max: 10, timeWindow: '1 minute' },
      },
    },
    async (request, reply) => {
      const scenarioId = request.body?.scenarioId || 'linux-networking-basics'
      const scenario = scenarios.get(scenarioId)
      const needsAuth = Boolean(scenario?.requiresAuth || scenario?.mode === 'microvm')

      let userId = request.ip
      if (needsAuth) {
        if (!config.learnerJwtSecret || config.learnerJwtSecret.length < 32) {
          return reply.code(503).send({
            error: 'MicroVM security labs require learner authentication to be configured.',
          })
        }
        const authMatch = /^Bearer\s+(\S+)$/i.exec(request.headers.authorization || '')
        const learner = verifyLearnerJwt(authMatch?.[1], config.learnerJwtSecret)
        if (!learner) {
          return reply.code(401).send({
            error: 'Authentication required. Sign in with GitHub to launch MicroVM security labs.',
          })
        }
        userId = `auth:${learner.sub}`
      }

      if (scenario?.mode === 'microvm') {
        const vmReady = await microVmRuntime.ensureAvailable()
        if (!vmReady) {
          return reply.code(503).send({
            error: 'MicroVM KVM runtime is not reachable. Start the Phase 4C KVM worker.',
          })
        }
      } else {
        const dockerReady = await runtime.ensureAvailable()
        if (!dockerReady) {
          return reply.code(503).send({
            error: 'Container runtime is not reachable. Start Docker/Colima on the lab host.',
          })
        }
      }

      try {
        const { session, token } = await manager.createSession(userId, scenarioId)
        const nodes = session.nodeOrder.map((nodeId) => {
          const n = session.nodes[nodeId]
          return {
            id: n.id,
            label: n.label,
            role: n.role,
            wsPath:
              session.mode === 'topology' || session.mode === 'microvm'
                ? `/v1/sessions/${session.id}/nodes/${n.id}/terminal`
                : `/v1/sessions/${session.id}/terminal`,
          }
        })
        const primaryWsPath =
          nodes[0]?.wsPath || `/v1/sessions/${session.id}/terminal`

        return reply.code(201).send({
          sessionId: session.id,
          scenarioId: session.scenarioId,
          mode: session.mode,
          status: session.status,
          expiresAt: session.expiresAt,
          token,
          wsPath: primaryWsPath,
          nodes,
          links: session.links,
        })
      } catch (err) {
        if (err instanceof SessionQuotaError) {
          return reply.code(err.statusCode).send({ error: err.message })
        }
        request.log.error(err, 'Failed to create lab session')
        return reply.code(500).send({ error: 'Failed to provision lab sandbox.' })
      }
    }
  )

  // Session status
  app.get<{ Params: { id: string } }>('/v1/sessions/:id', async (request, reply) => {
    const authHeader = request.headers.authorization?.replace(/^Bearer\s+/i, '')
    const payload = verifySessionToken(authHeader, config.sessionTokenSecret)
    if (!payload || payload.sid !== request.params.id) {
      return reply.code(401).send({ error: 'Invalid or expired session token.' })
    }

    const session = manager.get(request.params.id)
    if (!session) {
      return reply.code(404).send({ error: 'Session not found or expired.' })
    }
    if (payload.uid !== session.userId) {
      return reply.code(401).send({ error: 'Invalid or expired session token.' })
    }

    return {
      sessionId: session.id,
      scenarioId: session.scenarioId,
      mode: session.mode,
      status: session.status,
      expiresAt: session.expiresAt,
      remainingSeconds: Math.max(0, Math.floor((session.expiresAt - Date.now()) / 1000)),
      nodes: session.nodeOrder.map((id) => ({
        id: session.nodes[id].id,
        label: session.nodes[id].label,
        role: session.nodes[id].role,
      })),
    }
  })

  // Server-side checkpoint verification
  app.post<{ Params: { id: string } }>('/v1/sessions/:id/verify', async (request, reply) => {
    const authHeader = request.headers.authorization?.replace(/^Bearer\s+/i, '')
    const payload = verifySessionToken(authHeader, config.sessionTokenSecret)
    if (!payload || payload.sid !== request.params.id) {
      return reply.code(401).send({ error: 'Invalid or expired session token.' })
    }

    const session = manager.get(request.params.id)
    if (!session) {
      return reply.code(404).send({ error: 'Session is not active.' })
    }
    if (payload.uid !== session.userId) {
      return reply.code(401).send({ error: 'Invalid or expired session token.' })
    }

    try {
      const results = await manager.verifyCheckpoints(request.params.id)
      return {
        sessionId: request.params.id,
        allPassed: results.every((r) => r.passed),
        checkpoints: results,
      }
    } catch (err) {
      if (err instanceof SessionQuotaError) {
        return reply.code(err.statusCode).send({ error: err.message })
      }
      request.log.error(err, 'Checkpoint verification failed')
      return reply.code(500).send({ error: 'Verification failed.' })
    }
  })

  // Teardown session
  app.delete<{ Params: { id: string } }>('/v1/sessions/:id', async (request, reply) => {
    const authHeader = request.headers.authorization?.replace(/^Bearer\s+/i, '')
    const payload = verifySessionToken(authHeader, config.sessionTokenSecret)
    if (!payload || payload.sid !== request.params.id) {
      return reply.code(401).send({ error: 'Invalid or expired session token.' })
    }

    const session = manager.get(request.params.id)
    if (!session) {
      return reply.code(404).send({ error: 'Session not found.' })
    }
    if (payload.uid !== session.userId) {
      return reply.code(401).send({ error: 'Invalid or expired session token.' })
    }

    const existingSocket = activeSockets.get(session.id)
    if (existingSocket) {
      activeSockets.delete(session.id)
      try {
        existingSocket.close(1000, 'Session destroyed')
      } catch {
        // ignore close errors
      }
    }

    const destroyed = await manager.destroySession(request.params.id)
    if (!destroyed) {
      return reply.code(404).send({ error: 'Session not found.' })
    }
    return { ok: true, sessionId: request.params.id }
  })

  // Shared WebSocket PTY terminal bridge (Origin-checked + first-frame auth + 1 socket per session)
  function handleTerminalSocket(
    socket: WebSocket,
    request: FastifyRequest,
    sessionId: string,
    requestedNodeId?: string
  ) {
    const origin = request.headers.origin
    if (!origin || !config.allowedOrigins.includes(origin)) {
      socket.close(4403, 'Forbidden origin')
      return
    }

    const initialSession = manager.get(sessionId)
    if (!initialSession || initialSession.status !== 'ready') {
      socket.close(4404, 'Not found')
      return
    }

    if (requestedNodeId && !SAFE_NODE_ID_RE.test(requestedNodeId)) {
      socket.close(4404, 'Node not found')
      return
    }

    const targetNodeId = requestedNodeId || initialSession.nodeOrder[0]
    if (!targetNodeId || !Object.hasOwn(initialSession.nodes, targetNodeId)) {
      socket.close(4404, 'Node not found')
      return
    }

    if (activeSockets.has(sessionId)) {
      socket.close(4409, 'Terminal already attached')
      return
    }

    let authenticated = false
    const authTimer = setTimeout(() => {
      if (!authenticated && socket.readyState === socket.OPEN) {
        socket.close(4401, 'Auth timeout')
      }
    }, WS_AUTH_TIMEOUT_MS)
    authTimer.unref()

    const handleFirstFrame = (raw: Buffer | string) => {
      clearTimeout(authTimer)
      if (authenticated) return

      const text = typeof raw === 'string' ? raw : raw.toString('utf8')
      let token: string | undefined
      try {
        const msg = JSON.parse(text) as { type?: string; token?: string }
        if (msg.type === 'auth' && typeof msg.token === 'string') {
          token = msg.token
        }
      } catch {
        // invalid JSON
      }

      const payload = verifySessionToken(token, config.sessionTokenSecret)
      const session = manager.get(sessionId)
      const node =
        session && Object.hasOwn(session.nodes, targetNodeId)
          ? session.nodes[targetNodeId]
          : undefined
      if (
        !payload ||
        !session ||
        !node ||
        session.status !== 'ready' ||
        payload.sid !== sessionId ||
        payload.uid !== session.userId
      ) {
        socket.close(4401, 'Unauthorized')
        return
      }

      if (activeSockets.has(sessionId)) {
        socket.close(4409, 'Terminal already attached')
        return
      }

      if (socket.readyState !== socket.OPEN) {
        return
      }

      authenticated = true
      activeSockets.set(sessionId, socket)

      const releaseSocket = () => {
        if (activeSockets.get(sessionId) === socket) {
          activeSockets.delete(sessionId)
        }
      }
      socket.once('close', releaseSocket)

      socket.send(JSON.stringify({ type: 'auth_ok', node: node.id }))

      attachTerminal({
        containerId: node.containerId,
        user: node.execUser,
        runtimeType: session.mode === 'microvm' ? 'microvm' : 'docker',
        socket,
        onActivity: () => manager.touch(session.id),
        onClose: releaseSocket,
      })
    }

    socket.once('message', handleFirstFrame)
    socket.once('close', () => clearTimeout(authTimer))
  }

  app.get<{ Params: { id: string } }>(
    '/v1/sessions/:id/terminal',
    { websocket: true },
    (socket, request) => {
      handleTerminalSocket(socket, request, request.params.id)
    }
  )

  app.get<{ Params: { id: string; nodeId: string } }>(
    '/v1/sessions/:id/nodes/:nodeId/terminal',
    { websocket: true },
    (socket, request) => {
      handleTerminalSocket(socket, request, request.params.id, request.params.nodeId)
    }
  )

  return { app, config, runtime, topologyRuntime, microVmRuntime, manager }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const { app, config, runtime, topologyRuntime, microVmRuntime, manager } = await buildServer()
  const orphans = await runtime.cleanupOrphans()
  const orphanNets = await topologyRuntime.cleanupOrphanNetworks()
  const orphanVms = await microVmRuntime.cleanupOrphans()
  if (orphans > 0 || orphanNets > 0 || orphanVms > 0) {
    app.log.info(
      { orphans, orphanNets, orphanVms },
      'Cleaned up orphaned lab containers/networks/microVMs on startup'
    )
  }
  manager.startReaper()

  const shutdown = async () => {
    app.log.info('Shutting down lab engine and reaping active containers/networks...')
    await manager.shutdownAll()
    await app.close()
    process.exit(0)
  }

  process.on('SIGINT', shutdown)
  process.on('SIGTERM', shutdown)

  await app.listen({ port: config.port, host: config.host })
}
