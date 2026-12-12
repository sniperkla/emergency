/**
 * Runtime-agnostic MCP (Model Context Protocol) JSON-RPC 2.0 handler
 * for the Monitor Emergency Recovery Portal.
 *
 * Works identically inside Cloudflare Pages Functions and standalone Node server.mjs.
 * Strictly read-only knowledge & triage — never executes SSH or shell commands.
 */

import { redactSensitiveText } from '../public/privacy-redact.js';

export const MCP_SERVER_INFO = {
  name: 'monitor-emergency-mcp',
  version: '1.0.0',
};

export const MCP_TOOLS = [
  {
    name: 'emergency_list_runbooks',
    description:
      'List all Monitor emergency recovery runbooks, the App-to-Server Command Sitemap, and command block counts.',
    inputSchema: {
      type: 'object',
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: 'emergency_get_runbook',
    description:
      'Fetch a specific Monitor emergency runbook or sitemap by id (e.g. monitor-core-and-relay, docker-and-swarm, security-firewall-fail2ban-virus, ai-agents-and-cloudflare-mcp, backups-databases-and-tmux, sitemap, overview).',
    inputSchema: {
      type: 'object',
      properties: {
        id: {
          type: 'string',
          description: 'Runbook id from emergency_list_runbooks',
        },
        riskFilter: {
          type: 'string',
          enum: ['all', 'read-only', 'state-changing', 'destructive'],
          description: 'Optional filter to return only matching risk-level command blocks instead of full markdown.',
        },
      },
      required: ['id'],
      additionalProperties: false,
    },
  },
  {
    name: 'emergency_search_docs',
    description:
      'Search Monitor emergency runbooks and sitemap for container names, systemd units, ipsets, tmux sessions, file paths, or error symptoms.',
    inputSchema: {
      type: 'object',
      properties: {
        query: {
          type: 'string',
          description: 'Keyword, container name, unit name, or symptom to search for.',
        },
        limit: {
          type: 'number',
          description: 'Maximum matching docs to return (default 5).',
        },
      },
      required: ['query'],
      additionalProperties: false,
    },
  },
  {
    name: 'emergency_triage',
    description:
      'Analyze a redacted Monitor activity summary or SSH error (plus optional redacted serverSitemap) and return the matched runbook plus an ordered Diagnose (READ-ONLY) -> Recover (STATE-CHANGING) -> Verify plan. Always run READ-ONLY checks first and confirm with the user before running STATE-CHANGING or DESTRUCTIVE commands.',
    inputSchema: {
      type: 'object',
      properties: {
        summary: {
          type: 'string',
          description: 'Redacted Monitor Emergency Diagnostic Summary or terminal error output (never include secrets).',
        },
        serverSitemap: {
          type: 'string',
          description: 'Optional redacted Server Sitemap showing installed containers, services, and AI agents (max 6KB, auto-redacted).',
        },
      },
      required: ['summary'],
      additionalProperties: false,
    },
  },
];

const STOP_TOKENS = new Set(['api', 'get', 'post', 'put', 'patch', 'delete', 'fail', 'failed', 'ok', 'http', 'error', 'status', 'the', 'and', 'for', 'with', 'from', 'this', 'that', 'not', 'run']);

function scoreDocs(docs, query) {
  const lowerQuery = String(query || '').trim().toLowerCase();
  const tokens = [...new Set(
    lowerQuery
      .split(/[^a-z0-9]+/)
      .filter((t) => t.length >= 2 && !STOP_TOKENS.has(t))
  )];
  if (!tokens.length) return [];

  return docs
    .map((doc) => {
      const hay = `${doc.title} ${doc.path} ${doc.markdown}`.toLowerCase();
      let score = 0;
      if (lowerQuery.length >= 3 && hay.includes(lowerQuery)) score += 4;
      for (const tok of tokens) {
        if (doc.path.toLowerCase().includes(tok)) score += 6;
        if (doc.title.toLowerCase().includes(tok)) score += 5;
        if (hay.includes(tok)) score += 1;
      }
      if (score > 0 && doc.category === 'Runbooks') score += 2;
      return { doc, score };
    })
    .filter((x) => x.score > 0)
    .sort((a, b) => b.score - a.score);
}

export function callMcpTool(name, args = {}, bundle = { docs: [] }) {
  const docs = Array.isArray(bundle?.docs) ? bundle.docs : [];

  if (name === 'emergency_list_runbooks') {
    const items = docs.map((d) => ({
      id: d.id,
      title: d.title,
      category: d.category,
      path: d.path,
      headings: (d.headings || []).map((h) => h.text),
      commandBlockCount: (d.commandBlocks || []).length,
    }));
    return {
      content: [
        {
          type: 'text',
          text: JSON.stringify({ generatedAt: bundle.generatedAt, runbooks: items }, null, 2),
        },
      ],
    };
  }

  if (name === 'emergency_get_runbook') {
    const id = String(args?.id || '').trim().toLowerCase();
    const doc = docs.find((d) => d.id === id || d.path.toLowerCase().includes(id));
    if (!doc) {
      return {
        isError: true,
        content: [
          {
            type: 'text',
            text: `Runbook "${id}" not found. Available ids: ${docs.map((d) => d.id).join(', ')}`,
          },
        ],
      };
    }

    const riskFilter = String(args?.riskFilter || 'all').toLowerCase();
    if (riskFilter !== 'all') {
      const filtered = (doc.commandBlocks || []).filter((b) => b.risk === riskFilter);
      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify({ id: doc.id, title: doc.title, riskFilter, commandBlocks: filtered }, null, 2),
          },
        ],
      };
    }

    return {
      content: [
        {
          type: 'text',
          text: `# ${doc.title} (${doc.path})\n\n${doc.markdown}`,
        },
      ],
    };
  }

  if (name === 'emergency_search_docs') {
    const q = String(args?.query || '').trim();
    if (!q) {
      return { isError: true, content: [{ type: 'text', text: 'Missing required parameter: query' }] };
    }
    const limit = Math.min(Math.max(Number(args?.limit) || 5, 1), 10);
    const matches = scoreDocs(docs, q)
      .slice(0, limit)
      .map(({ doc, score }) => {
        const lowerQ = q.toLowerCase();
        const matchingLines = doc.markdown
          .split('\n')
          .filter((l) => l.toLowerCase().includes(lowerQ))
          .slice(0, 6)
          .map((l) => l.trim());
        return {
          id: doc.id,
          title: doc.title,
          path: doc.path,
          score,
          matchingLines,
        };
      });

    return {
      content: [
        {
          type: 'text',
          text: JSON.stringify({ query: q, matches }, null, 2),
        },
      ],
    };
  }

  if (name === 'emergency_triage') {
    const rawSummary = String(args?.summary || '').trim();
    if (!rawSummary) {
      return { isError: true, content: [{ type: 'text', text: 'Missing required parameter: summary' }] };
    }
    const cleanSummary = redactSensitiveText(rawSummary, 8_000);
    const cleanSitemap = args?.serverSitemap ? redactSensitiveText(args.serverSitemap, 6_000) : null;

    const runbooks = docs.filter((d) => d.category === 'Runbooks');
    const combinedQuery = cleanSitemap
      ? `${cleanSummary.redactedText}\n${cleanSummary.redactedText}\n${cleanSitemap.redactedText}`
      : cleanSummary.redactedText;
    const ranked = scoreDocs(runbooks, combinedQuery);
    const primary = ranked[0]?.doc || docs.find((d) => d.id === 'monitor-core-and-relay') || docs[0];

    const readOnly = (primary?.commandBlocks || []).filter((b) => b.risk === 'read-only');
    const stateChanging = (primary?.commandBlocks || []).filter((b) => b.risk === 'state-changing');
    const destructive = (primary?.commandBlocks || []).filter((b) => b.risk === 'destructive');

    const payload = {
      safetyPolicy:
        'Execute READ-ONLY diagnostics first. Obtain explicit human confirmation before running any STATE-CHANGING or DESTRUCTIVE command. Never request or log passwords, SSH keys, or API tokens.',
      privacyRedactionsApplied: cleanSummary.redactionCount + (cleanSitemap?.redactionCount || 0),
      serverSitemapProvided: Boolean(cleanSitemap?.redactedText),
      matchedRunbook: primary ? { id: primary.id, title: primary.title, path: primary.path } : null,
      alternateRunbooks: ranked.slice(1, 3).map(({ doc }) => ({ id: doc.id, title: doc.title, path: doc.path })),
      diagnoseReadOnly: readOnly,
      recoverStateChanging: stateChanging,
      breakGlassDestructive: destructive,
    };

    return {
      content: [
        {
          type: 'text',
          text: JSON.stringify(payload, null, 2),
        },
      ],
    };
  }

  return {
    isError: true,
    content: [{ type: 'text', text: `Unknown tool: ${name}` }],
  };
}

export function handleMcpRpc(rpc, bundle) {
  if (!rpc || typeof rpc !== 'object' || rpc.jsonrpc !== '2.0' || !rpc.method) {
    return {
      status: 400,
      body: {
        jsonrpc: '2.0',
        id: rpc?.id ?? null,
        error: { code: -32600, message: 'Invalid JSON-RPC 2.0 request.' },
      },
    };
  }

  const { id, method, params } = rpc;

  if (method === 'notifications/initialized' || method.startsWith('notifications/')) {
    return { status: 204, body: null };
  }

  if (method === 'initialize') {
    return {
      status: 200,
      body: {
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion: '2024-11-05',
          capabilities: { tools: {} },
          serverInfo: MCP_SERVER_INFO,
          instructions:
            'Monitor Emergency Recovery MCP (read-only knowledge & triage). Always run READ-ONLY diagnostic commands first, and require explicit human confirmation before executing any STATE-CHANGING or DESTRUCTIVE command.',
        },
      },
    };
  }

  if (method === 'ping') {
    return { status: 200, body: { jsonrpc: '2.0', id, result: {} } };
  }

  if (method === 'tools/list') {
    return {
      status: 200,
      body: {
        jsonrpc: '2.0',
        id,
        result: { tools: MCP_TOOLS },
      },
    };
  }

  if (method === 'tools/call') {
    const toolName = params?.name;
    const toolArgs = params?.arguments || {};
    const result = callMcpTool(toolName, toolArgs, bundle);
    return {
      status: 200,
      body: {
        jsonrpc: '2.0',
        id,
        result,
      },
    };
  }

  return {
    status: 200,
    body: {
      jsonrpc: '2.0',
      id: id ?? null,
      error: { code: -32601, message: `Method not found: ${method}` },
    },
  };
}
