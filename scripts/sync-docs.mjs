#!/usr/bin/env node
/**
 * Compiles ../../docs/emergency/**.md into public/docs-bundle.json
 * so the Emergency Portal works statically with zero runtime dependency
 * on the main Monitor server.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const portalRoot = path.resolve(__dirname, '..');
const docsRoot = path.resolve(portalRoot, '../../docs/emergency');
const outFile = path.join(portalRoot, 'public/docs-bundle.json');

const DOC_ORDER = [
  { rel: 'README.md', id: 'overview', category: 'Start Here', icon: 'compass' },
  { rel: 'sitemap.md', id: 'sitemap', category: 'Start Here', icon: 'map' },
  { rel: 'runbooks/monitor-core-and-relay.md', id: 'monitor-core-and-relay', category: 'Runbooks', icon: 'server' },
  { rel: 'runbooks/docker-and-swarm.md', id: 'docker-and-swarm', category: 'Runbooks', icon: 'box' },
  { rel: 'runbooks/security-firewall-fail2ban-virus.md', id: 'security-firewall-fail2ban-virus', category: 'Runbooks', icon: 'shield' },
  { rel: 'runbooks/ai-agents-and-cloudflare-mcp.md', id: 'ai-agents-and-cloudflare-mcp', category: 'Runbooks', icon: 'cpu' },
  { rel: 'runbooks/backups-databases-and-tmux.md', id: 'backups-databases-and-tmux', category: 'Runbooks', icon: 'database' },
];

function extractTitle(md, fallback) {
  const m = md.match(/^#\s+(.+)$/m);
  return m ? m[1].trim() : fallback;
}

function extractHeadings(md) {
  const out = [];
  for (const m of md.matchAll(/^(#{2,3})\s+(.+)$/gm)) {
    const level = m[1].length;
    const text = m[2].trim();
    const slug = text
      .toLowerCase()
      .replace(/[^a-z0-9\s-]/g, '')
      .trim()
      .replace(/\s+/g, '-');
    out.push({ level, text, slug });
  }
  return out;
}

function extractCommandBlocks(md) {
  const blocks = [];
  const lines = md.split('\n');
  let currentHeading = '';
  let inCode = false;
  let lang = '';
  let buf = [];
  for (const line of lines) {
    const h = line.match(/^#{2,3}\s+(.+)$/);
    if (!inCode && h) {
      currentHeading = h[1].trim();
      continue;
    }
    const fence = line.match(/^```(\w*)\s*$/);
    if (fence) {
      if (!inCode) {
        inCode = true;
        lang = fence[1] || 'text';
        buf = [];
      } else {
        if (lang === 'bash' || lang === 'sh') {
          const risk = /DESTRUCTIVE/i.test(currentHeading)
            ? 'destructive'
            : /STATE-CHANGING/i.test(currentHeading)
              ? 'state-changing'
              : 'read-only';
          blocks.push({ heading: currentHeading, risk, code: buf.join('\n').trim() });
        }
        inCode = false;
        lang = '';
        buf = [];
      }
      continue;
    }
    if (inCode) buf.push(line);
  }
  return blocks;
}

if (!fs.existsSync(docsRoot)) {
  if (fs.existsSync(outFile)) {
    console.log(`docs/emergency not found — keeping prebuilt ${path.relative(portalRoot, outFile)}`);
    process.exit(0);
  }
  console.error(`Missing docs directory (${docsRoot}) and no prebuilt docs-bundle.json found.`);
  process.exit(1);
}

const docs = [];
for (const entry of DOC_ORDER) {
  const fullPath = path.join(docsRoot, entry.rel);
  if (!fs.existsSync(fullPath)) {
    console.warn(`Skipping missing doc: ${fullPath}`);
    continue;
  }
  const markdown = fs.readFileSync(fullPath, 'utf8');
  docs.push({
    id: entry.id,
    path: entry.rel,
    category: entry.category,
    icon: entry.icon,
    title: extractTitle(markdown, entry.id),
    headings: extractHeadings(markdown),
    commandBlocks: extractCommandBlocks(markdown),
    markdown,
  });
}

fs.mkdirSync(path.dirname(outFile), { recursive: true });
fs.writeFileSync(
  outFile,
  JSON.stringify(
    {
      generatedAt: new Date().toISOString(),
      version: 1,
      docCount: docs.length,
      docs,
    },
    null,
    2
  )
);

console.log(`Synced ${docs.length} emergency docs -> ${path.relative(portalRoot, outFile)}`);
