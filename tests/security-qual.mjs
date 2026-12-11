#!/usr/bin/env node
/**
 * Stage 4A Live Container Security Qualification Suite
 * Verifies every isolation boundary inside a real spawned sandbox container:
 *   1. Non-root learner user (uid != 0)
 *   2. Read-only root filesystem (cannot write to /etc or /)
 *   3. All Linux capabilities dropped (CapEff == 0000000000000000)
 *   4. Default-deny egress (--network=none: cannot reach 1.1.1.1 or AWS IMDS 169.254.169.254)
 *   5. Clean teardown removes container completely
 */
import { execFileSync } from 'node:child_process'
import { DockerContainerRuntime } from '../dist/runtime/docker.js'

async function main() {
  const runtime = new DockerContainerRuntime()
  const ok = await runtime.ensureAvailable()
  if (!ok) {
    console.error('Docker daemon is not running. Start Docker/Colima and build the image (`pnpm run image:build`) first.')
    process.exit(1)
  }

  const image = process.env.LAB_IMAGE || 'academy-lab-linux:latest'
  const { containerId } = await runtime.spawn({
    sessionId: 'secqual-' + Date.now(),
    image,
    memoryLimit: '256m',
    cpuLimit: '0.5',
    pidsLimit: 64,
    networkMode: 'none',
  })

  const checks = []
  try {
    // 1. Non-root user
    const idRes = await runtime.execCommand(containerId, 'id -u')
    checks.push({ name: 'non-root-uid', pass: idRes.exitCode === 0 && idRes.output !== '0', detail: `uid=${idRes.output}` })

    // 2. Read-only rootfs
    const roRes = await runtime.execCommand(containerId, 'touch /etc/academy-escape-test 2>&1')
    checks.push({ name: 'readonly-rootfs', pass: roRes.exitCode !== 0, detail: roRes.output })

    // 3. Dropped capabilities
    const capRes = await runtime.execCommand(containerId, "grep '^CapEff:' /proc/self/status | awk '{print $2}'")
    checks.push({ name: 'caps-dropped', pass: capRes.output === '0000000000000000', detail: `CapEff=${capRes.output}` })

    // 4. Egress blocked (public internet)
    const netRes = await runtime.execCommand(containerId, 'curl -sS --max-time 2 http://1.1.1.1 2>&1')
    checks.push({ name: 'egress-internet-blocked', pass: netRes.exitCode !== 0, detail: netRes.output.slice(0, 80) })

    // 5. AWS IMDS metadata endpoint blocked
    const imdsRes = await runtime.execCommand(containerId, 'curl -sS --max-time 2 http://169.254.169.254/latest/meta-data/ 2>&1')
    checks.push({ name: 'egress-imds-blocked', pass: imdsRes.exitCode !== 0, detail: imdsRes.output.slice(0, 80) })
  } finally {
    await runtime.destroy(containerId)
  }

  // 6. Verify container is gone
  const remaining = execFileSync('docker', ['ps', '-aq', '--filter', `id=${containerId}`], { encoding: 'utf8' }).trim()
  checks.push({ name: 'clean-teardown', pass: remaining === '', detail: remaining || 'removed' })

  console.table(checks)
  const failed = checks.filter((c) => !c.pass)
  if (failed.length > 0) {
    console.error(`Security qualification FAILED (${failed.length} failed checks).`)
    process.exit(1)
  }
  console.log('All 6 Stage 4A security qualification checks PASSED.')
}

main().catch((err) => {
  console.error(err)
  process.exit(1)
})
