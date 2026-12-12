/**
 * Cloudflare Pages Function: /api/mcp (Streamable HTTP MCP endpoint)
 *
 * Exposes read-only Monitor emergency runbooks, sitemap search, and triage
 * to external AI agents (Claude Desktop, Cursor, Hermes, OpenClaw, Nanobot,
 * ZeroClaw, OpenBot) even when the main Monitor server is unreachable.
 */
import { handleMcpRpc, MCP_SERVER_INFO, MCP_TOOLS } from '../../lib/mcp-core.mjs';

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Accept, Mcp-Session-Id',
};

export async function onRequestOptions() {
  return new Response(null, { status: 204, headers: CORS_HEADERS });
}

export async function onRequestGet() {
  return Response.json(
    {
      ...MCP_SERVER_INFO,
      transport: 'streamable-http',
      readOnly: true,
      tools: MCP_TOOLS.map((t) => t.name),
    },
    { headers: CORS_HEADERS }
  );
}

export async function onRequestPost(context) {
  const { request, env } = context;

  let rpc;
  try {
    rpc = await request.json();
  } catch {
    return Response.json(
      { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error: invalid JSON.' } },
      { status: 400, headers: CORS_HEADERS }
    );
  }

  let bundle = { docs: [] };
  try {
    const assetUrl = new URL('/docs-bundle.json', request.url);
    const assetRes = env.ASSETS ? await env.ASSETS.fetch(assetUrl) : await fetch(assetUrl);
    if (assetRes.ok) bundle = await assetRes.json();
  } catch {
    // Fallback to empty bundle
  }

  const out = handleMcpRpc(rpc, bundle);
  if (out.status === 204 || out.body === null) {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }
  return Response.json(out.body, { status: out.status, headers: CORS_HEADERS });
}
