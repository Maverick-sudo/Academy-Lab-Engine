import path from 'node:path'
import { fileURLToPath } from 'node:url'
import Fastify from 'fastify'
import cors from '@fastify/cors'
import rateLimit from '@fastify/rate-limit'
import websocket from '@fastify/websocket'
import { loadConfig } from './config.js'
import { verifySessionToken } from './auth.js'
import { ScenarioRegistry } from './scenarios.js'
import { DockerContainerRuntime } from './runtime/docker.js'
import { attachContainerTerminal } from './runtime/ptyBridge.js'
import { SessionManager, SessionQuotaError } from './sessionManager.js'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const scenariosDir = path.resolve(__dirname, '..', 'scenarios')

export async function buildServer() {
  const config = loadConfig()
  const runtime = new DockerContainerRuntime()
  const scenarios = new ScenarioRegistry(scenariosDir)
  const manager = new SessionManager(config, runtime, scenarios)

  const app = Fastify({ logger: true })

  await app.register(cors, {
    origin: config.allowedOrigins,
    methods: ['GET', 'POST', 'DELETE', 'OPTIONS'],
  })

  await app.register(rateLimit, {
    max: 60,
    timeWindow: '1 minute',
  })

  await app.register(websocket)

  // Health & runtime status
  app.get('/health', async () => {
    const dockerReady = await runtime.ensureAvailable()
    return {
      ok: true,
      dockerReady,
      activeSessions: manager.listActive().length,
      maxGlobalSessions: config.maxGlobalSessions,
      scenarios: scenarios.list().length,
    }
  })

  // List available Stage 4A scenarios
  app.get('/v1/scenarios', async () => {
    return {
      scenarios: scenarios.list().map((s) => ({
        id: s.id,
        title: s.title,
        description: s.description,
        category: s.category,
        difficulty: s.difficulty,
        estimatedMinutes: s.estimatedMinutes,
        checkpoints: s.checkpoints.map((c) => ({
          id: c.id,
          title: c.title,
          description: c.description,
        })),
      })),
    }
  })

  // Create disposable lab session
  app.post<{ Body: { scenarioId?: string; userId?: string } }>(
    '/v1/sessions',
    {
      config: {
        rateLimit: { max: 10, timeWindow: '1 minute' },
      },
    },
    async (request, reply) => {
      const scenarioId = request.body?.scenarioId || 'linux-networking-basics'
      const userId =
        request.body?.userId?.replace(/[^a-zA-Z0-9_.-]/g, '').slice(0, 64) ||
        request.ip

      const dockerReady = await runtime.ensureAvailable()
      if (!dockerReady) {
        return reply.code(503).send({
          error: 'Container runtime is not reachable. Start Docker/Colima on the lab host.',
        })
      }

      try {
        const { session, token } = await manager.createSession(userId, scenarioId)
        return reply.code(201).send({
          sessionId: session.id,
          scenarioId: session.scenarioId,
          status: session.status,
          expiresAt: session.expiresAt,
          token,
          wsPath: `/v1/sessions/${session.id}/terminal?token=${encodeURIComponent(token)}`,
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

    return {
      sessionId: session.id,
      scenarioId: session.scenarioId,
      status: session.status,
      expiresAt: session.expiresAt,
      remainingSeconds: Math.max(0, Math.floor((session.expiresAt - Date.now()) / 1000)),
    }
  })

  // Server-side checkpoint verification
  app.post<{ Params: { id: string } }>('/v1/sessions/:id/verify', async (request, reply) => {
    const authHeader = request.headers.authorization?.replace(/^Bearer\s+/i, '')
    const payload = verifySessionToken(authHeader, config.sessionTokenSecret)
    if (!payload || payload.sid !== request.params.id) {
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

    const destroyed = await manager.destroySession(request.params.id)
    if (!destroyed) {
      return reply.code(404).send({ error: 'Session not found.' })
    }
    return { ok: true, sessionId: request.params.id }
  })

  // WebSocket PTY terminal bridge
  app.get<{ Params: { id: string }; Querystring: { token?: string } }>(
    '/v1/sessions/:id/terminal',
    { websocket: true },
    (socket, request) => {
      const payload = verifySessionToken(request.query.token, config.sessionTokenSecret)
      if (!payload || payload.sid !== request.params.id) {
        socket.send('\r\n\x1b[31mUnauthorized or expired session token.\x1b[0m\r\n')
        socket.close(4401, 'Unauthorized')
        return
      }

      const session = manager.get(request.params.id)
      if (!session || session.status !== 'ready') {
        socket.send('\r\n\x1b[31mLab session is not active.\x1b[0m\r\n')
        socket.close(4404, 'Not found')
        return
      }

      attachContainerTerminal({
        containerId: session.containerId,
        socket,
        onActivity: () => manager.touch(session.id),
      })
    }
  )

  return { app, config, runtime, manager }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const { app, config, runtime, manager } = await buildServer()
  const orphans = await runtime.cleanupOrphans()
  if (orphans > 0) {
    app.log.info({ orphans }, 'Cleaned up orphaned lab containers on startup')
  }
  manager.startReaper()

  const shutdown = async () => {
    app.log.info('Shutting down lab engine and reaping active containers...')
    await manager.shutdownAll()
    await app.close()
    process.exit(0)
  }

  process.on('SIGINT', shutdown)
  process.on('SIGTERM', shutdown)

  await app.listen({ port: config.port, host: config.host })
}
