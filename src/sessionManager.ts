import crypto from 'node:crypto'
import type { EngineConfig } from './config.js'
import { signSessionToken } from './auth.js'
import type { ScenarioRegistry } from './scenarios.js'
import type {
  CheckpointVerificationResult,
  ContainerRuntime,
  LabSession,
  MicroVmRuntime,
  SessionNodeInfo,
  TopologyRuntime,
} from './types.js'

export class SessionQuotaError extends Error {
  constructor(
    message: string,
    public readonly statusCode: number = 429
  ) {
    super(message)
  }
}

export class SessionManager {
  private readonly sessions = new Map<string, LabSession>()
  private reaperTimer: ReturnType<typeof setInterval> | null = null

  constructor(
    private readonly config: EngineConfig,
    private readonly runtime: ContainerRuntime,
    private readonly scenarios: ScenarioRegistry,
    private readonly topologyRuntime?: TopologyRuntime,
    private readonly microVmRuntime?: MicroVmRuntime
  ) {}

  startReaper(intervalMs = 15_000): void {
    if (this.reaperTimer) return
    this.reaperTimer = setInterval(() => {
      void this.reapExpired()
    }, intervalMs)
    this.reaperTimer.unref()
  }

  stopReaper(): void {
    if (this.reaperTimer) {
      clearInterval(this.reaperTimer)
      this.reaperTimer = null
    }
  }

  listActive(): LabSession[] {
    return Array.from(this.sessions.values()).filter((s) => s.status === 'ready' || s.status === 'booting')
  }

  listActiveTopologies(): LabSession[] {
    return this.listActive().filter((s) => s.mode === 'topology')
  }

  listActiveMicroVms(): LabSession[] {
    return this.listActive().filter((s) => s.mode === 'microvm')
  }

  get(sessionId: string): LabSession | undefined {
    return this.sessions.get(sessionId)
  }

  touch(sessionId: string): void {
    const s = this.sessions.get(sessionId)
    if (s) s.lastActivityAt = Date.now()
  }

  async createSession(userId: string, scenarioId: string): Promise<{
    session: LabSession
    token: string
  }> {
    const scenario = this.scenarios.get(scenarioId)
    if (!scenario) {
      throw new SessionQuotaError(`Unknown scenario: ${scenarioId}`, 404)
    }

    const mode =
      scenario.mode === 'microvm'
        ? 'microvm'
        : scenario.mode === 'topology'
          ? 'topology'
          : 'single'

    const active = this.listActive()
    if (active.length >= this.config.maxGlobalSessions) {
      throw new SessionQuotaError(
        `Lab capacity reached (${this.config.maxGlobalSessions} concurrent sessions). Try again shortly.`,
        503
      )
    }

    if (mode === 'topology') {
      const activeTopologies = active.filter((s) => s.mode === 'topology')
      if (activeTopologies.length >= this.config.maxTopologySessions) {
        throw new SessionQuotaError(
          `Multi-node topology capacity reached (${this.config.maxTopologySessions} concurrent topologies). Try again shortly.`,
          503
        )
      }
      if (!this.topologyRuntime || !scenario.nodes || scenario.nodes.length === 0) {
        throw new SessionQuotaError('Topology runtime is not available for this scenario.', 503)
      }
    }

    if (mode === 'microvm') {
      const activeVms = active.filter((s) => s.mode === 'microvm')
      if (activeVms.length >= this.config.maxMicroVmSessions) {
        throw new SessionQuotaError(
          `MicroVM capacity reached (${this.config.maxMicroVmSessions} concurrent security labs). Try again shortly.`,
          503
        )
      }
      if (!this.microVmRuntime || !scenario.nodes || scenario.nodes.length === 0) {
        throw new SessionQuotaError('MicroVM runtime is not available for this scenario.', 503)
      }
    }

    const userActive = active.filter((s) => s.userId === userId)
    if (userActive.length >= this.config.maxSessionsPerUser) {
      throw new SessionQuotaError(
        'You already have an active lab session. Destroy it before starting another.',
        429
      )
    }

    const id = crypto.randomBytes(16).toString('hex')
    const now = Date.now()
    const expiresAt = now + this.config.sessionTtlSeconds * 1000

    const session: LabSession = {
      id,
      userId,
      scenarioId,
      mode,
      containerId: '',
      containerName: '',
      nodes: {},
      nodeOrder: [],
      links: scenario.links || [],
      networkIds: [],
      status: 'booting',
      createdAt: now,
      expiresAt,
      lastActivityAt: now,
    }
    this.sessions.set(id, session)

    try {
      if (mode === 'microvm' && this.microVmRuntime && scenario.nodes) {
        const spawned = await this.microVmRuntime.spawnMicroVmSession({
          sessionId: id,
          nodes: scenario.nodes,
          links: scenario.links || [],
        })
        const primaryNode = spawned.nodes[spawned.nodeOrder[0]]
        session.nodes = spawned.nodes
        session.nodeOrder = spawned.nodeOrder
        session.networkIds = spawned.networkIds
        session.containerId = primaryNode?.containerId || ''
        session.containerName = primaryNode?.containerName || ''
      } else if (mode === 'topology' && this.topologyRuntime && scenario.nodes) {
        const spawned = await this.topologyRuntime.spawnTopology({
          sessionId: id,
          nodes: scenario.nodes,
          links: scenario.links || [],
          pidsLimit: this.config.pidsLimit,
        })
        const primaryNode = spawned.nodes[spawned.nodeOrder[0]]
        session.nodes = spawned.nodes
        session.nodeOrder = spawned.nodeOrder
        session.networkIds = spawned.networkIds
        session.containerId = primaryNode?.containerId || ''
        session.containerName = primaryNode?.containerName || ''
      } else {
        const { containerId, containerName } = await this.runtime.spawn({
          sessionId: id,
          image: scenario.image || this.config.defaultImage,
          memoryLimit: this.config.memoryLimit,
          cpuLimit: this.config.cpuLimit,
          pidsLimit: this.config.pidsLimit,
          networkMode: this.config.networkMode,
          setupCommands: scenario.setupCommands,
        })
        const mainNode: SessionNodeInfo = {
          id: 'main',
          label: 'Linux Sandbox',
          role: 'host',
          containerId,
          containerName,
          execUser: 'learner',
        }
        session.containerId = containerId
        session.containerName = containerName
        session.nodes = { main: mainNode }
        session.nodeOrder = ['main']
      }

      // Guard against destroySession()/shutdownAll() running mid-spawn
      if (this.sessions.get(id) !== session || session.status !== 'booting') {
        await this.teardownSessionResources(session)
        throw new SessionQuotaError('Session was cancelled during startup.', 409)
      }

      session.status = 'ready'
      session.lastActivityAt = Date.now()

      const token = signSessionToken(
        { sid: id, uid: userId, exp: expiresAt },
        this.config.sessionTokenSecret
      )

      return { session, token }
    } catch (err) {
      this.sessions.delete(id)
      throw err
    }
  }

  async verifyCheckpoints(sessionId: string): Promise<CheckpointVerificationResult[]> {
    const session = this.sessions.get(sessionId)
    if (!session || session.status !== 'ready') {
      throw new SessionQuotaError('Session is not active.', 404)
    }

    const scenario = this.scenarios.get(session.scenarioId)
    if (!scenario) {
      throw new SessionQuotaError('Scenario manifest not found.', 404)
    }

    this.touch(sessionId)
    const results: CheckpointVerificationResult[] = []

    for (const cp of scenario.checkpoints) {
      const targetNode = cp.node
        ? Object.hasOwn(session.nodes, cp.node)
          ? session.nodes[cp.node]
          : undefined
        : session.nodes[session.nodeOrder[0]]

      if (!targetNode) {
        results.push({
          id: cp.id,
          title: cp.title,
          node: cp.node,
          passed: false,
          output: `Target node "${cp.node || 'primary'}" not found in session.`,
        })
        continue
      }

      const { exitCode, output } =
        session.mode === 'microvm' && this.microVmRuntime
          ? await this.microVmRuntime.execCommand(targetNode.containerId, cp.checkCommand, 10_000)
          : session.mode === 'topology' && this.topologyRuntime
            ? await this.topologyRuntime.execCommand(
                targetNode.containerId,
                cp.checkCommand,
                8000,
                targetNode.execUser
              )
            : await this.runtime.execCommand(
                targetNode.containerId,
                cp.checkCommand,
                8000,
                targetNode.execUser
              )
      results.push({
        id: cp.id,
        title: cp.title,
        node: cp.node,
        passed: exitCode === 0,
        output: output.slice(0, 400),
      })
    }

    return results
  }

  private async teardownSessionResources(session: LabSession): Promise<void> {
    if (session.mode === 'microvm' && this.microVmRuntime) {
      const vmNames = session.nodeOrder
        .map((id) => session.nodes[id]?.containerId)
        .filter((cid): cid is string => Boolean(cid))
      await this.microVmRuntime.destroyMicroVmSession(vmNames, session.networkIds)
      return
    }
    if (session.mode === 'topology' && this.topologyRuntime) {
      const containerIds = session.nodeOrder
        .map((id) => session.nodes[id]?.containerId)
        .filter((cid): cid is string => Boolean(cid))
      await this.topologyRuntime.destroyTopology(containerIds, session.networkIds)
      return
    }
    if (session.containerId) {
      await this.runtime.destroy(session.containerId)
    }
  }

  async destroySession(sessionId: string): Promise<boolean> {
    const session = this.sessions.get(sessionId)
    if (!session) return false
    session.status = 'terminated'
    this.sessions.delete(sessionId)
    await this.teardownSessionResources(session)
    return true
  }

  async reapExpired(nowMs = Date.now()): Promise<number> {
    const idleLimitMs = this.config.sessionIdleSeconds * 1000
    let reaped = 0

    for (const session of Array.from(this.sessions.values())) {
      const expired = session.expiresAt <= nowMs
      const idle = nowMs - session.lastActivityAt >= idleLimitMs
      if (expired || idle) {
        session.status = 'expired'
        this.sessions.delete(session.id)
        await this.teardownSessionResources(session)
        reaped++
      }
    }

    return reaped
  }

  async shutdownAll(): Promise<void> {
    this.stopReaper()
    const ids = Array.from(this.sessions.keys())
    await Promise.allSettled(ids.map((id) => this.destroySession(id)))
  }
}
