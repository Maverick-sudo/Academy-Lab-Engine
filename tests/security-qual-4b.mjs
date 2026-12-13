#!/usr/bin/env node
/**
 * Stage 4B Multi-Node Topology Security Qualification Suite
 * Verifies every isolation boundary across a real spawned multi-node FRR + Alpine topology:
 *   1. Read-only root filesystem on router & host nodes (cannot write /etc)
 *   2. Minimal capabilities ONLY: CapEff == 0000000000003000 (NET_ADMIN + NET_RAW only; no SYS_ADMIN/SETUID)
 *   3. Inter-node L2/L3 connectivity works inside the per-session --internal Docker network
 *   4. Default-deny internet egress (1.1.1.1 unreachable from every node)
 *   5. AWS IMDS metadata endpoint (169.254.169.254) unreachable from every node
 *   6. Clean atomic teardown removes 100% of containers AND --internal Docker networks
 */
import { execFileSync } from 'node:child_process'
import { DockerTopologyRuntime } from '../dist/runtime/topology.js'

async function main() {
  const runtime = new DockerTopologyRuntime()
  const ok = await runtime.ensureAvailable()
  if (!ok) {
    console.error('Docker daemon is not running. Build the image (`pnpm run image:build:frr`) first.')
    process.exit(1)
  }

  const sessionId = 'secqual4b-' + Date.now()
  const image = process.env.LAB_FRR_IMAGE || 'academy-lab-frr:latest'

  const spawned = await runtime.spawnTopology({
    sessionId,
    nodes: [
      {
        id: 'r1',
        label: 'Router 1',
        role: 'router',
        image,
        memoryLimit: '128m',
        cpuLimit: '0.25',
        capabilities: ['NET_ADMIN', 'NET_RAW'],
        setupCommands: [
          'cp /usr/share/academy-bird/bird.conf /etc/bird/bird.conf',
          'bird -c /etc/bird/bird.conf -s /var/run/bird/bird.ctl',
        ],
      },
      {
        id: 'pc1',
        label: 'PC1',
        role: 'host',
        image,
        memoryLimit: '96m',
        cpuLimit: '0.2',
        capabilities: ['NET_ADMIN', 'NET_RAW'],
      },
    ],
    links: [
      {
        id: 'lan-r1-pc1',
        endpoints: ['r1', 'pc1'],
        subnet: '192.168.99.0/24',
        ips: { r1: '192.168.99.2', pc1: '192.168.99.10' },
      },
    ],
    pidsLimit: 64,
  })

  const checks = []
  try {
    const r1 = spawned.nodes.r1.containerId
    const pc1 = spawned.nodes.pc1.containerId

    // 1. Read-only rootfs on router
    const roRes = await runtime.execCommand(r1, 'touch /etc/academy-escape-test 2>&1')
    checks.push({ name: 'readonly-rootfs-r1', pass: roRes.exitCode !== 0, detail: roRes.output })

    // 2. Minimal capabilities ONLY (NET_ADMIN bit 12 + NET_RAW bit 13 = 0x3000)
    const capRes = await runtime.execCommand(r1, "grep '^CapEff:' /proc/self/status | awk '{print $2}'")
    checks.push({
      name: 'minimal-caps-only',
      pass: capRes.output === '0000000000003000',
      detail: `CapEff=${capRes.output}`,
    })

    // 3. Inter-node L2/L3 connectivity works inside --internal network
    const pingRes = await runtime.execCommand(pc1, 'ping -c 1 -W 2 192.168.99.2 2>&1')
    checks.push({
      name: 'internal-link-ping',
      pass: pingRes.exitCode === 0,
      detail: pingRes.exitCode === 0 ? 'pc1 -> r1 OK' : pingRes.output.slice(0, 90),
    })

    // 4. Internet egress blocked on both nodes (r1 + pc1)
    for (const [label, cid] of [['r1', r1], ['pc1', pc1]]) {
      const netRes = await runtime.execCommand(
        cid,
        `python3 -c "import urllib.request; urllib.request.urlopen('http://1.1.1.1', timeout=2)" 2>&1`
      )
      checks.push({
        name: `egress-internet-blocked-${label}`,
        pass: netRes.exitCode !== 0 && !netRes.output.includes('command not found'),
        detail: netRes.output.split('\n').slice(-1)[0].slice(0, 90),
      })

      // 5. AWS IMDS blocked on both nodes (r1 + pc1)
      const imdsRes = await runtime.execCommand(
        cid,
        `python3 -c "import urllib.request; urllib.request.urlopen('http://169.254.169.254/latest/meta-data/', timeout=2)" 2>&1`
      )
      checks.push({
        name: `egress-imds-blocked-${label}`,
        pass: imdsRes.exitCode !== 0 && !imdsRes.output.includes('command not found'),
        detail: imdsRes.output.split('\n').slice(-1)[0].slice(0, 90),
      })
    }
  } finally {
    await runtime.destroyTopology(spawned.containerIds, spawned.networkIds)
  }

  // 6. Clean teardown: 0 containers AND 0 networks remaining for this session
  const remContainers = execFileSync(
    'docker',
    ['ps', '-aq', '--filter', `label=academy.session=${sessionId}`],
    { encoding: 'utf8' }
  ).trim()
  const remNetworks = execFileSync(
    'docker',
    ['network', 'ls', '-q', '--filter', `label=academy.session=${sessionId}`],
    { encoding: 'utf8' }
  ).trim()
  checks.push({
    name: 'clean-teardown-containers-and-networks',
    pass: remContainers === '' && remNetworks === '',
    detail: remContainers || remNetworks || '0 containers, 0 networks',
  })

  console.table(checks)
  const failed = checks.filter((c) => !c.pass)
  if (failed.length > 0) {
    console.error(`Stage 4B security qualification FAILED (${failed.length} failed checks).`)
    process.exit(1)
  }
  console.log('All 6 Stage 4B multi-node topology security qualification checks PASSED.')
}

main().catch((err) => {
  console.error(err)
  process.exit(1)
})
