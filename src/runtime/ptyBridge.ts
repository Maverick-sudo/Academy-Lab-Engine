import { spawn } from 'node:child_process'
import type { WebSocket } from 'ws'

export interface BridgeOptions {
  containerId: string
  socket: WebSocket
  user?: 'learner' | 'root'
  runtimeType?: 'docker' | 'microvm'
  onActivity: () => void
  onClose?: () => void
}

/**
 * Bridges a browser WebSocket (xterm.js) to an interactive bash shell inside the sandbox container.
 * Uses `python3 -c 'import pty; pty.spawn("/bin/bash")'` inside the container so learners get a real PTY
 * with prompt, job control, arrow-key history, and clean line editing without needing native host node-pty.
 */
export function attachContainerTerminal({
  containerId,
  socket,
  user = 'learner',
  runtimeType = 'docker',
  onActivity,
  onClose,
}: BridgeOptions) {
  const child =
    runtimeType === 'microvm'
      ? spawn(
          'incus',
          ['exec', containerId, '--', 'sh', '-lc', 'cd /root && exec /bin/sh -i'],
          { stdio: ['pipe', 'pipe', 'pipe'] }
        )
      : spawn(
          'docker',
          [
            'exec',
            '-i',
            '-e', 'TERM=xterm-256color',
            '--user', user,
            containerId,
            'python3',
            '-c',
            'import pty, os; os.chdir("/home/learner/workspace"); pty.spawn(["/bin/bash", "--login"])',
          ],
          { stdio: ['pipe', 'pipe', 'pipe'] }
        )

  const sendSafe = (data: Buffer | string) => {
    if (socket.readyState === socket.OPEN) {
      socket.send(typeof data === 'string' ? data : data.toString('utf8'))
    }
  }

  child.stdout.on('data', (chunk: Buffer) => {
    onActivity()
    sendSafe(chunk)
  })

  child.stderr.on('data', (chunk: Buffer) => {
    onActivity()
    sendSafe(chunk)
  })

  child.on('error', (err) => {
    sendSafe(`\r\n\x1b[31m[Terminal runtime error: ${err.message}]\x1b[0m\r\n`)
    if (socket.readyState === socket.OPEN) {
      socket.close(1011, 'Runtime error')
    }
    onClose?.()
  })

  child.on('exit', () => {
    sendSafe('\r\n\x1b[33m[Session shell exited]\x1b[0m\r\n')
    if (socket.readyState === socket.OPEN) {
      socket.close(1000, 'Shell exited')
    }
    onClose?.()
  })

  socket.on('message', (raw: Buffer | string) => {
    onActivity()
    const text = typeof raw === 'string' ? raw : raw.toString('utf8')

    // Support optional JSON control messages (e.g. {"type":"ping"})
    if (text.startsWith('{') && text.endsWith('}')) {
      try {
        const msg = JSON.parse(text) as { type?: string; data?: string }
        if (msg.type === 'ping') {
          sendSafe(JSON.stringify({ type: 'pong' }))
          return
        }
        if (msg.type === 'input' && typeof msg.data === 'string') {
          child.stdin.write(msg.data)
          return
        }
      } catch {
        // treat as literal stdin
      }
    }

    child.stdin.write(text)
  })

  socket.on('close', () => {
    try {
      child.kill('SIGTERM')
    } catch {
      // ignore
    }
    onClose?.()
  })

  return child
}
