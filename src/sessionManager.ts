import crypto from 'node:crypto'
import type { EngineConfig } from './config.js'
import { signSessionToken } from './auth.js'
import type { ScenarioRegistry } from './scenarios.js'
import type {
  CheckpointVerificationResult,
  ContainerRuntime,
  LabSession,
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
    private readonly scenarios: ScenarioRegistry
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

    const active = this.listActive()
    if (active.length >= this.config.maxGlobalSessions) {
      throw new SessionQuotaError(
        `Lab capacity reached (${this.config.maxGlobalSessions} concurrent sessions). Try again shortly.`,
        503
      )
    }

    const userActive = active.filter((s) => s.userId === userId)
    if (userActive.length >= this.config.maxSessionsPerUser) {
      throw new SessionQuotaError(
        `You already have an active lab session (${userActive[0].id}). Destroy it before starting another.`,
        429
      )
    }

    const id = crypto.randomBytes(8).toString('hex')
    const now = Date.now()
    const expiresAt = now + this.config.sessionTtlSeconds * 1000

    const session: LabSession = {
      id,
      userId,
      scenarioId,
      containerId: '',
      containerName: '',
      status: 'booting',
      createdAt: now,
      expiresAt,
      lastActivityAt: now,
    }
    this.sessions.set(id, session)

    try {
      const { containerId, containerName } = await this.runtime.spawn({
        sessionId: id,
        image: scenario.image || this.config.defaultImage,
        memoryLimit: this.config.memoryLimit,
        cpuLimit: this.config.cpuLimit,
        pidsLimit: this.config.pidsLimit,
        networkMode: this.config.networkMode,
        setupCommands: scenario.setupCommands,
      })

      session.containerId = containerId
      session.containerName = containerName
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
      const { exitCode, output } = await this.runtime.execCommand(
        session.containerId,
        cp.checkCommand,
        8000
      )
      results.push({
        id: cp.id,
        title: cp.title,
        passed: exitCode === 0,
        output: output.slice(0, 400),
      })
    }

    return results
  }

  async destroySession(sessionId: string): Promise<boolean> {
    const session = this.sessions.get(sessionId)
    if (!session) return false
    session.status = 'terminated'
    this.sessions.delete(sessionId)
    if (session.containerId) {
      await this.runtime.destroy(session.containerId)
    }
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
        if (session.containerId) {
          await this.runtime.destroy(session.containerId)
        }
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
