#!/usr/bin/env node
/**
 * Stage 4C Hardware-Isolated KVM MicroVM Security Qualification Suite
 * Runs on the dedicated nested-KVM c8i.large worker (`i-052967ff93a44cd34`) and verifies:
 *   1. L2-only Incus bridge (`ipv4.address=none`) has ZERO host L3 IP (blocks host 0.0.0.0 & cross-tenant routing)
 *   2. True KVM hardware virtualization (`hypervisor` CPU flag + isolated guest kernel)
 *   3. Public internet (1.1.1.1) unreachable from inside the MicroVM
 *   4. AWS IMDS metadata endpoint (169.254.169.254) unreachable from inside the MicroVM
 *   5. Clean atomic teardown leaves 0 `academy-vm-*` VMs and 0 `acvm-*` networks
 */
import { execFileSync } from 'node:child_process'
import { IncusMicroVmRuntime } from '../dist/runtime/microvm.js'

async function main() {
  const runtime = new IncusMicroVmRuntime()
  const ok = await runtime.ensureAvailable()
  if (!ok) {
    console.error('Incus KVM runtime is not reachable on this host.')
    process.exit(1)
  }

  const sessionId = 'q' + Date.now().toString(36)
  const shortSid = sessionId.replace(/[^a-zA-Z0-9]/g, '').slice(-8).toLowerCase()
  const image = process.env.LAB_VM_IMAGE || 'academy-vm-alpine'

  const spawned = await runtime.spawnMicroVmSession({
    sessionId,
    nodes: [
      {
        id: 'target',
        label: 'Qualification KVM Target',
        role: 'host',
        image,
        memoryLimit: '512MiB',
        cpuLimit: '1',
      },
    ],
    links: [
      {
        id: 'vm-qual',
        endpoints: ['target'],
        subnet: '10.209.0.0/24',
        ips: { target: '10.209.0.10' },
      },
    ],
  })

  const checks = []
  try {
    const vmName = spawned.nodes.target.containerId
    const netName = spawned.networkIds[0]

    // 1. L2-only bridge has zero host IPv4 address (blocks host INPUT & cross-tenant L3 routing)
    const hostBridgeIp = execFileSync('ip', ['-4', 'addr', 'show', 'dev', netName], {
      encoding: 'utf8',
    }).trim()
    checks.push({
      name: 'l2-only-zero-host-ip',
      pass: hostBridgeIp === '',
      detail: hostBridgeIp || '0 host IPv4 addresses on bridge',
    })

    // 2. Hardware KVM VM isolation
    const virtRes = await runtime.execCommand(vmName, 'grep -qi hypervisor /proc/cpuinfo && uname -r')
    checks.push({
      name: 'kvm-hardware-vm',
      pass: virtRes.exitCode === 0,
      detail: virtRes.output || 'missing hypervisor flag',
    })

    // 3. Public internet egress blocked
    const netRes = await runtime.execCommand(
      vmName,
      'wget -q -T 3 -O - http://1.1.1.1 2>&1 || echo BLOCKED_NET'
    )
    checks.push({
      name: 'egress-internet-blocked',
      pass: netRes.output.includes('BLOCKED_NET') || netRes.exitCode !== 0,
      detail: netRes.output.split('\n')[0].slice(0, 90),
    })

    // 4. AWS IMDS blocked (169.254.169.254)
    const imdsRes = await runtime.execCommand(
      vmName,
      'wget -q -T 3 -O - http://169.254.169.254/latest/meta-data/ 2>&1 || echo BLOCKED_IMDS'
    )
    checks.push({
      name: 'egress-imds-blocked',
      pass: imdsRes.output.includes('BLOCKED_IMDS') || imdsRes.exitCode !== 0,
      detail: imdsRes.output.split('\n')[0].slice(0, 90),
    })
  } finally {
    await runtime.destroyMicroVmSession(spawned.containerIds, spawned.networkIds)
  }

  // 5. Clean teardown: 0 VMs AND 0 networks remaining for this session
  const remVms = execFileSync('incus', ['list', '-c', 'n', '--format', 'csv'], { encoding: 'utf8' })
    .split(/\r?\n/)
    .filter((n) => n.startsWith(`academy-vm-${shortSid}`)).length
  const remNets = execFileSync('incus', ['network', 'list', '-c', 'n', '--format', 'csv'], { encoding: 'utf8' })
    .split(/\r?\n/)
    .filter((n) => n === `acvm-${shortSid}`).length
  checks.push({
    name: 'clean-teardown-vms-and-networks',
    pass: remVms === 0 && remNets === 0,
    detail: `${remVms} VMs, ${remNets} networks`,
  })

  console.table(checks)
  const failed = checks.filter((c) => !c.pass)
  if (failed.length > 0) {
    console.error(`Stage 4C MicroVM security qualification FAILED (${failed.length} failed checks).`)
    process.exit(1)
  }
  console.log('All 5 Stage 4C KVM MicroVM security qualification checks PASSED.')
}

main().catch((err) => {
  console.error(err)
  process.exit(1)
})
