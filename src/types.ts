export interface ScenarioCheckpoint {
  id: string
  title: string
  description: string
  /** Optional target node ID for multi-node topology scenarios */
  node?: string
  /** Shell command executed inside the container; exit code 0 = passed */
  checkCommand: string
}

export type TopologyNodeRole = 'router' | 'host' | 'switch'

export interface TopologyNodeSpec {
  id: string
  label: string
  role: TopologyNodeRole
  image: string
  memoryLimit?: string
  cpuLimit?: string
  /** Strictly allowlisted in runtime: only NET_ADMIN and NET_RAW */
  capabilities?: string[]
  setupCommands?: string[]
}

export interface TopologyLinkSpec {
  id: string
  endpoints: string[]
  subnet: string
  ips: Record<string, string>
}

export interface ScenarioManifest {
  id: string
  title: string
  description: string
  category: 'linux' | 'networking'
  difficulty: 'Beginner' | 'Intermediate' | 'Advanced'
  estimatedMinutes: number
  /** Defaults to 'single' for Stage 4A backwards compatibility */
  mode?: 'single' | 'topology' | 'microvm'
  /** When true (always enforced for mode === 'microvm'), requires verified learner JWT */
  requiresAuth?: boolean
  image?: string
  /** Optional bootstrap commands executed as learner after single container starts */
  setupCommands?: string[]
  /** Multi-node topology specification (required when mode === 'topology') */
  nodes?: TopologyNodeSpec[]
  links?: TopologyLinkSpec[]
  checkpoints: ScenarioCheckpoint[]
}

export type SessionStatus = 'booting' | 'ready' | 'expired' | 'terminated'

export interface SessionNodeInfo {
  id: string
  label: string
  role: TopologyNodeRole
  containerId: string
  containerName: string
  execUser: 'learner' | 'root'
}

export interface LabSession {
  id: string
  userId: string
  scenarioId: string
  mode: 'single' | 'topology' | 'microvm'
  containerId: string
  containerName: string
  nodes: Record<string, SessionNodeInfo>
  nodeOrder: string[]
  links: TopologyLinkSpec[]
  networkIds: string[]
  status: SessionStatus
  createdAt: number
  expiresAt: number
  lastActivityAt: number
}

export interface CheckpointVerificationResult {
  id: string
  title: string
  node?: string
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
  execCommand(
    containerId: string,
    command: string,
    timeoutMs?: number,
    user?: 'learner' | 'root'
  ): Promise<{ exitCode: number; output: string }>
  destroy(containerId: string): Promise<void>
}

export interface SpawnedTopology {
  nodes: Record<string, SessionNodeInfo>
  nodeOrder: string[]
  containerIds: string[]
  networkIds: string[]
}

export interface TopologyRuntime {
  ensureAvailable(): Promise<boolean>
  cleanupOrphanNetworks(): Promise<number>
  spawnTopology(opts: {
    sessionId: string
    nodes: TopologyNodeSpec[]
    links: TopologyLinkSpec[]
    pidsLimit: number
  }): Promise<SpawnedTopology>
  execCommand(
    containerId: string,
    command: string,
    timeoutMs?: number,
    user?: 'learner' | 'root'
  ): Promise<{ exitCode: number; output: string }>
  destroyTopology(containerIds: string[], networkIds: string[]): Promise<void>
}

export interface MicroVmRuntime {
  ensureAvailable(): Promise<boolean>
  cleanupOrphans(): Promise<number>
  spawnMicroVmSession(opts: {
    sessionId: string
    nodes: TopologyNodeSpec[]
    links: TopologyLinkSpec[]
  }): Promise<SpawnedTopology>
  execCommand(
    vmName: string,
    command: string,
    timeoutMs?: number
  ): Promise<{ exitCode: number; output: string }>
  destroyMicroVmSession(vmNames: string[], networkNames: string[]): Promise<void>
}
