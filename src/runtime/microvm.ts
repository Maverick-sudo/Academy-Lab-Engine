import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import type {
  MicroVmRuntime,
  SessionNodeInfo,
  SpawnedTopology,
  TopologyLinkSpec,
  TopologyNodeSpec,
} from '../types.js'

const execFileAsync = promisify(execFile)
const SAFE_IDENT_RE = /^[a-z0-9][a-z0-9-]{0,24}$/i
const ALLOWED_VM_IMAGE_RE = /^academy-vm-[a-z0-9_-]+$/i
const SAFE_IPV4_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/
const SAFE_CIDR_RE = /^\d{1,3}(?:\.\d{1,3}){3}\/(\d{1,2})$/

const SCRUBBED_ENV: NodeJS.ProcessEnv = {
  PATH: process.env.PATH || '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
  HOME: process.env.HOME || '/root',
  LANG: process.env.LANG || 'C.UTF-8',
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

/**
 * Stage 4C Hardware-Isolated MicroVM Runtime backed by Incus KVM (`--vm`).
 * - Each session gets a dedicated L2-only Incus bridge (`ipv4.address=none`, `ipv6.address=none`):
 *     * ZERO host L3 IP on the bridge -> root inside a MicroVM cannot reach host 0.0.0.0 services.
 *     * ZERO host-kernel L3 forwarding -> concurrent MicroVM sessions cannot route to each other.
 *     * ZERO IPAM overlap -> concurrent sessions of the same scenario safely reuse identical guest IPs.
 *     * ZERO NAT / default route -> public internet (1.1.1.1) and AWS IMDS (169.254.169.254) are unreachable.
 * - Explicit root disk quota (`4GiB`), CPU, and memory caps per VM.
 * - Atomic rollback registers resources BEFORE `incus` invocation so timeouts never leak VMs or bridges.
 */
export class IncusMicroVmRuntime implements MicroVmRuntime {
  async ensureAvailable(): Promise<boolean> {
    try {
      await execFileAsync('incus', ['info'], { timeout: 5000, env: SCRUBBED_ENV })
      return true
    } catch {
      return false
    }
  }

  async cleanupOrphans(): Promise<number> {
    let removed = 0
    try {
      const { stdout } = await execFileAsync('incus', ['list', '-c', 'n', '--format', 'csv'], {
        timeout: 10_000,
        env: SCRUBBED_ENV,
      })
      const vms = stdout
        .trim()
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter((name) => name.startsWith('academy-vm-'))
      for (const vm of vms) {
        try {
          await execFileAsync('incus', ['delete', '--force', vm], {
            timeout: 20_000,
            env: SCRUBBED_ENV,
          })
          removed++
        } catch {
          // ignore
        }
      }
    } catch {
      // incus unavailable
    }

    try {
      const { stdout } = await execFileAsync(
        'incus',
        ['network', 'list', '-c', 'n', '--format', 'csv'],
        { timeout: 10_000, env: SCRUBBED_ENV }
      )
      const nets = stdout
        .trim()
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter((name) => name.startsWith('acvm-'))
      for (const net of nets) {
        try {
          await execFileAsync('incus', ['network', 'delete', net], {
            timeout: 10_000,
            env: SCRUBBED_ENV,
          })
        } catch {
          // ignore
        }
      }
    } catch {
      // ignore
    }

    return removed
  }

  private async waitForVmAgent(vmName: string, timeoutMs = 45_000): Promise<void> {
    const deadline = Date.now() + timeoutMs
    while (Date.now() < deadline) {
      const res = await this.execCommand(vmName, 'true', 5000)
      if (res.exitCode === 0) return
      await sleep(1000)
    }
    throw new Error(`Timed out waiting for MicroVM agent on ${vmName}`)
  }

  async spawnMicroVmSession(opts: {
    sessionId: string
    nodes: TopologyNodeSpec[]
    links: TopologyLinkSpec[]
  }): Promise<SpawnedTopology> {
    const shortSid = opts.sessionId.replace(/[^a-zA-Z0-9]/g, '').slice(-8).toLowerCase()
    const createdVms: string[] = []
    const createdNets: string[] = []
    const nodes: Record<string, SessionNodeInfo> = {}
    const nodeOrder: string[] = []

    // Fail-closed manifest validation before touching Incus
    for (const node of opts.nodes) {
      if (!SAFE_IDENT_RE.test(node.id)) {
        throw new Error(`Invalid MicroVM node ID: ${node.id}`)
      }
      if (!ALLOWED_VM_IMAGE_RE.test(node.image)) {
        throw new Error(`Disallowed MicroVM image alias: ${node.image}`)
      }
    }

    const primaryLink = opts.links[0]
    let prefixLen = '24'
    if (primaryLink?.subnet) {
      const match = SAFE_CIDR_RE.exec(primaryLink.subnet)
      if (!match) {
        throw new Error(`Invalid MicroVM subnet CIDR: ${primaryLink.subnet}`)
      }
      prefixLen = match[1]
    }

    try {
      // 1. Create L2-only isolated Incus bridge (ZERO host IP, ZERO L3 routing, ZERO NAT/IMDS)
      const netName = `acvm-${shortSid}`
      createdNets.push(netName)
      await execFileAsync(
        'incus',
        ['network', 'create', netName, 'ipv4.address=none', 'ipv6.address=none'],
        { timeout: 15_000, env: SCRUBBED_ENV }
      )

      // 2. Launch hardware-virtualized KVM MicroVMs attached only to the isolated L2 bridge
      for (const node of opts.nodes) {
        const vmName = `academy-vm-${shortSid}-${node.id}`
        const cpuLimit = node.cpuLimit || '1'
        const memLimit = node.memoryLimit || '512MiB'

        // Register BEFORE invoking incus so timeouts still trigger atomic rollback
        createdVms.push(vmName)
        await execFileAsync(
          'incus',
          [
            'launch',
            node.image,
            vmName,
            '--vm',
            '-c', `limits.cpu=${cpuLimit}`,
            '-c', `limits.memory=${memLimit}`,
            '-c', 'security.secureboot=false',
            '-d', 'root,size=4GiB',
            '-n', netName,
          ],
          { timeout: 60_000, env: SCRUBBED_ENV }
        )

        await this.waitForVmAgent(vmName, 60_000)

        // Assign static guest IP inside the isolated L2 segment (no default gateway!)
        const guestIp = primaryLink?.ips?.[node.id]
        if (guestIp) {
          if (!SAFE_IPV4_RE.test(guestIp)) {
            throw new Error(`Invalid guest IPv4 for node ${node.id}: ${guestIp}`)
          }
          const ipCfg = await this.execCommand(
            vmName,
            `NIC=$(ip -o link show | awk -F': ' '$2 != "lo" {print $2; exit}'); ip link set "$NIC" up && ip addr flush dev "$NIC" && ip addr add ${guestIp}/${prefixLen} dev "$NIC"`,
            10_000
          )
          if (ipCfg.exitCode !== 0) {
            throw new Error(`Failed to configure static IP on ${vmName}: ${ipCfg.output}`)
          }
        }

        if (node.setupCommands && node.setupCommands.length > 0) {
          for (const cmd of node.setupCommands) {
            const res = await this.execCommand(vmName, cmd, 20_000)
            if (res.exitCode !== 0) {
              throw new Error(`MicroVM setup failed on ${vmName}: ${res.output}`)
            }
          }
        }

        nodes[node.id] = {
          id: node.id,
          label: node.label,
          role: node.role,
          containerId: vmName,
          containerName: vmName,
          execUser: 'root',
        }
        nodeOrder.push(node.id)
      }

      return {
        nodes,
        nodeOrder,
        containerIds: createdVms,
        networkIds: createdNets,
      }
    } catch (err) {
      await this.destroyMicroVmSession(createdVms, createdNets)
      throw err
    }
  }

  async execCommand(
    vmName: string,
    command: string,
    timeoutMs = 15_000
  ): Promise<{ exitCode: number; output: string }> {
    try {
      const { stdout, stderr } = await execFileAsync(
        'incus',
        ['exec', vmName, '--', 'sh', '-lc', command],
        { timeout: timeoutMs, maxBuffer: 512 * 1024, env: SCRUBBED_ENV }
      )
      return { exitCode: 0, output: (stdout + stderr).trim() }
    } catch (err: unknown) {
      const e = err as { code?: number | string; stdout?: string; stderr?: string; message?: string }
      const exitCode = typeof e.code === 'number' ? e.code : 1
      const output = `${e.stdout || ''}${e.stderr || ''}`.trim() || e.message || 'Command failed'
      return { exitCode, output }
    }
  }

  async destroyMicroVmSession(vmNames: string[], networkNames: string[]): Promise<void> {
    for (const vm of vmNames) {
      try {
        await execFileAsync('incus', ['delete', '--force', vm], {
          timeout: 20_000,
          env: SCRUBBED_ENV,
        })
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err)
        if (!msg.includes('not found')) {
          console.error(`[IncusMicroVmRuntime] failed to delete VM ${vm}:`, msg)
        }
      }
    }
    for (const net of networkNames) {
      try {
        await execFileAsync('incus', ['network', 'delete', net], {
          timeout: 10_000,
          env: SCRUBBED_ENV,
        })
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err)
        if (!msg.includes('not found')) {
          console.error(`[IncusMicroVmRuntime] failed to delete network ${net}:`, msg)
        }
      }
    }
  }
}
