/**
 * Cloudflare Worker entrypoint for the Monitor Emergency Recovery Portal.
 * Serves static assets from ./public (via env.ASSETS) and routes:
 *  - GET  /api/health
 *  - POST /api/analyze
 *  - GET/POST/OPTIONS /api/mcp
 *  - POST /api/ssh/exec (501 notice on Workers runtime)
 */
import { onRequestPost as handleAnalyzePost } from './functions/api/analyze.js';
import {
  onRequestGet as handleMcpGet,
  onRequestPost as handleMcpPost,
  onRequestOptions as handleMcpOptions,
} from './functions/api/mcp.js';

const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=()',
  'Cross-Origin-Opener-Policy': 'same-origin',
};

function withSecurityHeaders(response) {
  const headers = new Headers(response.headers);
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) {
    if (!headers.has(k)) headers.set(k, v);
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const pathname = url.pathname;
    const method = request.method.toUpperCase();

    if (pathname === '/api/health' && method === 'GET') {
      return withSecurityHeaders(
        Response.json(
          { ok: true, service: 'monitor-emergency-portal', runtime: 'cloudflare-workers' },
          { headers: { 'Cache-Control': 'no-store' } }
        )
      );
    }

    if (pathname === '/api/analyze' && method === 'POST') {
      const res = await handleAnalyzePost({ request, env, ctx });
      return withSecurityHeaders(res);
    }

    if (pathname === '/api/mcp') {
      if (method === 'OPTIONS') return handleMcpOptions();
      if (method === 'GET') return handleMcpGet();
      if (method === 'POST') return handleMcpPost({ request, env, ctx });
      return Response.json({ error: 'Method not allowed' }, { status: 405 });
    }

    if (pathname === '/api/ssh/exec' || pathname === '/api/ssh/ai') {
      return withSecurityHeaders(
        Response.json(
          {
            error:
              'Live browser SSH requires Node.js (ssh2) and is not supported on Cloudflare Workers. Use Offline Match, Grounded AI Analyze, MCP, or deploy this repo on Render/Koyeb/Docker for live SSH.',
          },
          { status: 501, headers: { 'Cache-Control': 'no-store' } }
        )
      );
    }

    if (env.ASSETS) {
      const assetRes = await env.ASSETS.fetch(request);
      return withSecurityHeaders(assetRes);
    }

    return new Response('Static assets binding (ASSETS) not configured.', { status: 500 });
  },
};
