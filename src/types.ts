export interface ScenarioCheckpoint {
  id: string
  title: string
  description: string
  /** Shell command executed inside the container; exit code 0 = passed */
  checkCommand: string
}

export interface ScenarioManifest {
  id: string
  title: string
  description: string
  category: 'linux' | 'networking'
  difficulty: 'Beginner' | 'Intermediate' | 'Advanced'
  estimatedMinutes: number
  image?: string
  /** Optional bootstrap commands executed as learner after container starts */
  setupCommands?: string[]
  checkpoints: ScenarioCheckpoint[]
}

export type SessionStatus = 'booting' | 'ready' | 'expired' | 'terminated'

export interface LabSession {
  id: string
  userId: string
  scenarioId: string
  containerId: string
  containerName: string
  status: SessionStatus
  createdAt: number
  expiresAt: number
  lastActivityAt: number
}

export interface CheckpointVerificationResult {
  id: string
  title: string
  passed: boolean
  output: string
}

export interface ContainerRuntime {
  ensureAvailable(): Promise<boolean>
  cleanupOrphans(): Promise<number>
  spawn(opts: {
    sessionId: string
    image: string
    memoryLimit: string
    cpuLimit: string
    pidsLimit: number
    networkMode: string
    setupCommands?: string[]
  }): Promise<{ containerId: string; containerName: string }>
  execCommand(containerId: string, command: string, timeoutMs?: number): Promise<{ exitCode: number; output: string }>
  destroy(containerId: string): Promise<void>
}
