# Academy Lab Engine (Stage 4A)

Separate backend execution service for **Academy** disposable Linux sandboxes.

## Architecture
- **Fastify + WebSocket** control plane (`src/server.ts`)
- **Hardened Docker runtime** (`src/runtime/docker.ts`): non-root `learner` user, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--read-only` rootfs + bounded `tmpfs`, `--network=none` default-deny egress, CPU/RAM/PID caps, startup orphan cleanup, and automatic TTL/idle reaper.
- **HMAC-SHA256 session tokens** (`src/auth.ts`) with constant-time verification.
- **Server-side checkpoint verification** (`POST /v1/sessions/:id/verify`).

## Quick Start (Local with Docker Desktop)
```bash
cp .env.example .env
pnpm install
pnpm run image:build
pnpm run build
pnpm test
pnpm run test:security   # requires Docker daemon running
pnpm run dev             # listens on http://127.0.0.1:4100
```

Then point Academy's frontend at it:
```bash
NEXT_PUBLIC_LAB_ENGINE_URL=http://127.0.0.1:4100
```

## Production AWS EC2 Deployment
See `deploy/aws/`:
1. Launch Ubuntu 24.04 EC2 (`t3.medium` or `c7i.large`) with `deploy/aws/cloud-init.yaml` and **IMDSv2 required (`HttpPutResponseHopLimit=1`)**.
2. Clone this repo to `/opt/academy-lab-engine`, set a strong `SESSION_TOKEN_SECRET` in `.env`, run `pnpm install && pnpm run image:build && pnpm run build`.
3. Install `deploy/aws/academy-lab-engine.service` and `deploy/aws/Caddyfile` (TLS via Let's Encrypt).
4. Set `NEXT_PUBLIC_LAB_ENGINE_URL=https://labs-api.yourdomain.com` in Vercel.
