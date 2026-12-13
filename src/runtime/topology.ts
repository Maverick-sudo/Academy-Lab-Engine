import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import type {
  SessionNodeInfo,
  SpawnedTopology,
  TopologyLinkSpec,
  TopologyNodeSpec,
  TopologyRuntime,
} from '../types.js'

const execFileAsync = promisify(execFile)

const MANAGED_LABEL = 'academy.managed=true'
const ALLOWED_TOPOLOGY_CAPS = new Set(['NET_ADMIN', 'NET_RAW'])
const SAFE_IDENT_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/i

function pickBridgeGateway(link: TopologyLinkSpec): string | null {
  const match = /^(\d+\.\d+\.\d+)\.0\/(\d+)$/.exec(link.subnet)
  if (!match) return null
  const prefix = match[1]
  const cidr = Number(match[2])
  const usedIps = new Set(Object.values(link.ips))
  // If a node explicitly claims .1 (e.g. classic router gateway), move Docker's bridge IP to .254 (for /24)
  if (usedIps.has(`${prefix}.1`) && cidr <= 24) {
    return `${prefix}.254`
  }
  return null
}

export class DockerTopologyRuntime implements TopologyRuntime {
  async ensureAvailable(): Promise<boolean> {
    try {
      await execFileAsync('docker', ['info', '--format', '{{.ServerVersion}}'], { timeout: 5000 })
      return true
    } catch {
      return false
    }
  }

  async cleanupOrphanNetworks(): Promise<number> {
    try {
      const { stdout } = await execFileAsync(
        'docker',
        ['network', 'ls', '-q', '--filter', `label=${MANAGED_LABEL}`],
        { timeout: 10_000 }
      )
      const ids = stdout.trim().split(/\s+/).filter(Boolean)
      if (ids.length === 0) return 0
      let removed = 0
      for (const id of ids) {
        try {
          await execFileAsync('docker', ['network', 'rm', id], { timeout: 10_000 })
          removed++
        } catch {
          // network may still be attached to a live container
        }
      }
      return removed
    } catch {
      return 0
    }
  }

  async spawnTopology(opts: {
    sessionId: string
    nodes: TopologyNodeSpec[]
    links: TopologyLinkSpec[]
    pidsLimit: number
  }): Promise<SpawnedTopology> {
    const safeSession = opts.sessionId.replace(/[^a-zA-Z0-9_-]/g, '')
    const createdNetworks: Array<{ link: TopologyLinkSpec; networkId: string; networkName: string }> = []
    const createdContainerIds: string[] = []
    const spawnedNodes: Record<string, SessionNodeInfo> = {}
    const nodeOrder: string[] = []

    // Validate manifests fail-closed before touching Docker
    for (const node of opts.nodes) {
      if (!SAFE_IDENT_RE.test(node.id)) {
        throw new Error(`Invalid topology node ID: ${node.id}`)
      }
      for (const cap of node.capabilities || []) {
        if (!ALLOWED_TOPOLOGY_CAPS.has(cap)) {
          throw new Error(`Disallowed capability requested for topology node ${node.id}: ${cap}`)
        }
      }
    }
    for (const link of opts.links) {
      if (!SAFE_IDENT_RE.test(link.id)) {
        throw new Error(`Invalid topology link ID: ${link.id}`)
      }
    }

    try {
      // 1. Create per-session --internal Docker networks (zero internet / zero IMDS egress)
      for (const link of opts.links) {
        const networkName = `academy-net-${safeSession}-${link.id}`
        const args = [
          'network',
          'create',
          '--driver', 'bridge',
          '--internal',
          '--subnet', link.subnet,
          '--label', MANAGED_LABEL,
          '--label', `academy.session=${safeSession}`,
          '--label', `academy.link=${link.id}`,
        ]
        const gateway = pickBridgeGateway(link)
        if (gateway) {
          args.push('--gateway', gateway)
        }
        args.push(networkName)

        const { stdout } = await execFileAsync('docker', args, { timeout: 15_000 })
        createdNetworks.push({ link, networkId: stdout.trim(), networkName })
      }

      // 2. Spawn each node attached to its primary --internal network (or 'none' if isolated)
      for (const node of opts.nodes) {
        const nodeLinks = createdNetworks.filter((n) => n.link.endpoints.includes(node.id))
        const primaryLink = nodeLinks[0]
        const containerName = `academy-lab-${safeSession}-${node.id}`
        const memLimit = node.memoryLimit || (node.role === 'router' ? '128m' : '96m')
        const cpuLimit = node.cpuLimit || (node.role === 'router' ? '0.25' : '0.2')

        const args = [
          'run',
          '-d',
          '--rm',
          '--name', containerName,
          '--hostname', node.id,
          '--label', MANAGED_LABEL,
          '--label', `academy.session=${safeSession}`,
          '--label', `academy.node=${node.id}`,
          // Strict isolation with minimal scoped networking capabilities
          '--cap-drop=ALL',
          '--security-opt=no-new-privileges:true',
          '--read-only',
          '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=32m',
          '--tmpfs', '/home/learner/workspace:rw,nosuid,nodev,size=32m',
          '--tmpfs', '/etc/frr:rw,noexec,nosuid,nodev,size=8m',
          '--tmpfs', '/lib/frr:rw,noexec,nosuid,nodev,size=8m',
          '--tmpfs', '/var/lib/frr:rw,noexec,nosuid,nodev,size=8m',
          '--tmpfs', '/var/run/frr:rw,noexec,nosuid,nodev,size=16m',
          '--tmpfs', '/var/tmp/frr:rw,noexec,nosuid,nodev,size=16m',
          '--memory', memLimit,
          '--memory-swap', memLimit,
          '--cpus', cpuLimit,
          '--pids-limit', String(opts.pidsLimit),
          '--ulimit', 'nofile=256:256',
        ]

        for (const cap of node.capabilities || ['NET_ADMIN', 'NET_RAW']) {
          args.push('--cap-add', cap)
        }

        if (node.role === 'router') {
          args.push('--sysctl', 'net.ipv4.ip_forward=1')
        }

        if (primaryLink) {
          args.push('--network', primaryLink.networkName)
          const ip = primaryLink.link.ips[node.id]
          if (ip) {
            args.push('--ip', ip)
          }
        } else {
          args.push('--network', 'none')
        }

        args.push(node.image)

        const { stdout } = await execFileAsync('docker', args, { timeout: 30_000 })
        const containerId = stdout.trim()
        createdContainerIds.push(containerId)

        // Attach secondary --internal links for multi-homed routers
        for (const extraLink of nodeLinks.slice(1)) {
          const connectArgs = ['network', 'connect']
          const ip = extraLink.link.ips[node.id]
          if (ip) {
            connectArgs.push('--ip', ip)
          }
          connectArgs.push(extraLink.networkName, containerId)
          await execFileAsync('docker', connectArgs, { timeout: 15_000 })
        }

        spawnedNodes[node.id] = {
          id: node.id,
          label: node.label,
          role: node.role,
          containerId,
          containerName,
          execUser: 'root',
        }
        nodeOrder.push(node.id)
      }

      // 3. Run per-node bootstrap commands after all links are wired
      for (const node of opts.nodes) {
        if (!node.setupCommands || node.setupCommands.length === 0) continue
        const cid = spawnedNodes[node.id].containerId
        for (const cmd of node.setupCommands) {
          const res = await this.execCommand(cid, cmd, 15_000, 'root')
          if (res.exitCode !== 0) {
            throw new Error(`Setup command failed on node ${node.id}: ${res.output}`)
          }
        }
      }

      return {
        nodes: spawnedNodes,
        nodeOrder,
        containerIds: createdContainerIds,
        networkIds: createdNetworks.map((n) => n.networkId),
      }
    } catch (err) {
      // Atomic rollback: remove any containers and --internal networks created before failure
      await this.destroyTopology(
        createdContainerIds,
        createdNetworks.map((n) => n.networkId)
      )
      throw err
    }
  }

  async execCommand(
    containerId: string,
    command: string,
    timeoutMs = 10_000,
    user: 'learner' | 'root' = 'root'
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

  async destroyTopology(containerIds: string[], networkIds: string[]): Promise<void> {
    if (containerIds.length > 0) {
      try {
        await execFileAsync('docker', ['rm', '-f', ...containerIds], { timeout: 20_000 })
      } catch {
        // best-effort fallback per container
        await Promise.allSettled(
          containerIds.map((cid) => execFileAsync('docker', ['rm', '-f', cid], { timeout: 10_000 }))
        )
      }
    }
    for (const netId of networkIds) {
      try {
        await execFileAsync('docker', ['network', 'rm', netId], { timeout: 10_000 })
      } catch {
        // already removed
      }
    }
  }
}
