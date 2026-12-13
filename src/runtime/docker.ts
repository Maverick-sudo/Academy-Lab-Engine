import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import type { ContainerRuntime } from '../types.js'

const execFileAsync = promisify(execFile)

const MANAGED_LABEL = 'academy.managed=true'

export class DockerContainerRuntime implements ContainerRuntime {
  async ensureAvailable(): Promise<boolean> {
    try {
      await execFileAsync('docker', ['info', '--format', '{{.ServerVersion}}'], { timeout: 5000 })
      return true
    } catch {
      return false
    }
  }

  async cleanupOrphans(): Promise<number> {
    try {
      const { stdout } = await execFileAsync(
        'docker',
        ['ps', '-aq', '--filter', `label=${MANAGED_LABEL}`],
        { timeout: 10_000 }
      )
      const ids = stdout.trim().split(/\s+/).filter(Boolean)
      if (ids.length === 0) return 0
      await execFileAsync('docker', ['rm', '-f', ...ids], { timeout: 20_000 })
      return ids.length
    } catch {
      return 0
    }
  }

  async spawn(opts: {
    sessionId: string
    image: string
    memoryLimit: string
    cpuLimit: string
    pidsLimit: number
    networkMode: string
    setupCommands?: string[]
  }): Promise<{ containerId: string; containerName: string }> {
    const safeId = opts.sessionId.replace(/[^a-zA-Z0-9_-]/g, '')
    const containerName = `academy-lab-${safeId}`

    const args = [
      'run',
      '-d',
      '--rm',
      '--name', containerName,
      '--hostname', 'academy-lab',
      '--label', MANAGED_LABEL,
      '--label', `academy.session=${safeId}`,
      // Strict isolation & resource caps
      '--cap-drop=ALL',
      '--security-opt=no-new-privileges:true',
      '--read-only',
      '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=32m',
      '--tmpfs', '/home/learner/workspace:rw,nosuid,nodev,size=64m',
      '--network', opts.networkMode,
      '--memory', opts.memoryLimit,
      '--memory-swap', opts.memoryLimit,
      '--cpus', opts.cpuLimit,
      '--pids-limit', String(opts.pidsLimit),
      '--ulimit', 'nofile=256:256',
      '--user', 'learner',
      opts.image,
    ]

    const { stdout } = await execFileAsync('docker', args, { timeout: 30_000 })
    const containerId = stdout.trim()

    if (opts.setupCommands && opts.setupCommands.length > 0) {
      for (const cmd of opts.setupCommands) {
        await this.execCommand(containerId, cmd, 15_000)
      }
    }

    return { containerId, containerName }
  }

  async execCommand(
    containerId: string,
    command: string,
    timeoutMs = 10_000,
    user: 'learner' | 'root' = 'learner'
  ): Promise<{ exitCode: number; output: string }> {
    try {
      const { stdout, stderr } = await execFileAsync(
        'docker',
        ['exec', '--user', user, containerId, 'bash', '-lc', command],
        { timeout: timeoutMs, maxBuffer: 512 * 1024 }
      )
      return { exitCode: 0, output: (stdout + stderr).trim() }
    } catch (err: unknown) {
      const e = err as { code?: number | string; stdout?: string; stderr?: string; message?: string }
      const exitCode = typeof e.code === 'number' ? e.code : 1
      const output = `${e.stdout || ''}${e.stderr || ''}`.trim() || e.message || 'Command failed'
      return { exitCode, output }
    }
  }

  async destroy(containerId: string): Promise<void> {
    try {
      await execFileAsync('docker', ['rm', '-f', containerId], { timeout: 15_000 })
    } catch {
      // already stopped or removed
    }
  }
}
