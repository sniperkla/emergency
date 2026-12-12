# Monitor Emergency Recovery Portal

Standalone, out-of-band troubleshooting portal for **Monitor** and every server service it manages. Host this on separate infrastructure (such as **Cloudflare Pages** or a secondary micro-VPS) so any Monitor user can open it when their main Monitor server is frozen or unreachable.

## Features

- **Zero dependency on the main Monitor server** — bundles `docs/emergency/*.md` into a static `public/docs-bundle.json`.
- **Full-text search + App-to-Server Sitemap + Copyable CLI blocks** color-coded by risk (`READ-ONLY`, `STATE-CHANGING`, `DESTRUCTIVE`).
- **Offline Matcher (works with no AI key)** — paste the redacted activity summary copied from Monitor's outage banner (or any terminal error) to immediately match the right runbook and exact `READ-ONLY` diagnostic commands.
- **Grounded AI Analysis (`/api/analyze`)** — supports Cloudflare Workers AI (`env.AI`), server-configured `AI_API_KEY`, or caller-supplied BYOK.

## Local Run

```bash
cd packages/emergency-portal
npm run dev
```

The portal listens on port `3090` by default (override with `PORT`).

## Sync Docs After Updating `docs/emergency/`

```bash
cd packages/emergency-portal
npm run sync-docs
```

## Connect External AI Agents via MCP (`/api/mcp`)

The portal exposes a read-only **Streamable HTTP MCP** endpoint at `/api/mcp` (works on both Cloudflare Pages Functions and `server.mjs`) with 4 tools:

- `emergency_list_runbooks` — Lists the Monitor sitemap and all recovery runbooks.
- `emergency_get_runbook` — Fetches a runbook or filters its commands by risk (`read-only`, `state-changing`, `destructive`).
- `emergency_search_docs` — Searches across containers, systemd units, `ipset` names, `tmux` sessions, and paths.
- `emergency_triage` — Matches a redacted activity summary or SSH error to an ordered **Diagnose → Recover → Verify** plan.

## Deploy Standalone (Full Portal + SSH + AI)

Deploy on a **different cloud provider** from your main production servers (e.g., Render, Koyeb, or Oracle Cloud if your servers are on AWS) so an outage never takes down your recovery portal.

### Option 1: Render (Free Web Service)
1. Create a new **Web Service** from this repo (or import `packages/emergency-portal/render.yaml`).
2. Set **Root Directory** to `packages/emergency-portal`, **Build Command** to `npm install --omit=dev && npm run build`, **Start Command** to `npm start`, and **Health Check Path** to `/api/health`.

### Option 2: Koyeb (Free Nano — Singapore / Low Latency)
1. Create a new **Web Service** from this repo.
2. Set **Work directory** to `packages/emergency-portal`, choose **Dockerfile** (`Dockerfile`), port `3090`, and health check `/api/health`.

### Option 3: Docker / Oracle Cloud Always Free VM
```bash
docker build -t monitor-emergency-portal packages/emergency-portal
docker run -d --name monitor-emergency --restart unless-stopped -p 3090:3090 monitor-emergency-portal
```

### Option 4: Cloudflare Pages (Static Docs + Troubleshooter + MCP Mirror Only)
> Note: Cloudflare Pages Functions cannot open raw TCP sockets for `ssh2`, so use this only as a zero-downtime static backup mirror.
1. Set **Root directory** to `packages/emergency-portal`, **Build command** to `npm run build`, and **Build output directory** to `public`.
2. (Optional) Bind **Workers AI** as `AI`, or set `AI_API_KEY`, `AI_BASE_URL`, and `AI_MODEL` in Pages Environment Variables.

Finally, point Monitor's outage banner to your deployed portal by setting `NEXT_PUBLIC_EMERGENCY_MANUAL_URL` in Monitor's `.env`.

## Automatic Failover When Monitor & Nginx Are Completely Down (Cloudflare Worker)

If your main VPS freezes or dies completely (so Nginx itself stops responding), deploy `cloudflare/failover-worker.js` in front of your Monitor domain to automatically `302`-redirect new browser visitors to your separately hosted Emergency Portal:

1. Host this Emergency Portal on a separate provider/server (e.g. `https://emergency.eaqdragon.com`).
2. Deploy with `cd cloudflare && npx wrangler deploy` (or paste `cloudflare/failover-worker.js` into Cloudflare Dashboard -> Workers & Pages) and set `EMERGENCY_URL`.
3. Attach the Worker route to `monitor.eaqdragon.com/*` and add **None (bypass)** routes for `/api/*`, `/_next/*`, `/agent-ws*`, and `/relay-ws*`.
