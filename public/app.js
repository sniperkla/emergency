/**
 * Client-side logic for the Monitor Emergency Recovery Portal.
 * Zero external dependencies, safe HTML escaping, offline runbook matcher,
 * and optional grounded AI analysis via POST /api/analyze.
 */

import { redactSensitiveText, SAFE_SSH_SNAPSHOT_CMD } from './privacy-redact.js';
import { initEmergencySshAi } from './ssh-ai.js';

const state = {
  docs: [],
  activeDocId: 'overview',
  mode: 'docs', // 'docs' | 'triage' | 'ssh'
};

const ICON_SVG = {
  compass: '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><polygon points="16.24 7.76 14.12 14.12 7.76 16.24 9.88 9.88 16.24 7.76"/></svg>',
  map: '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2"><polygon points="1 6 1 22 8 18 16 22 23 18 23 2 16 6 8 2 1 6"/></svg>',
  server: '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="2" width="20" height="8" rx="2"/><rect x="2" y="14" width="20" height="8" rx="2"/><line x1="6" y1="6" x2="6.01" y2="6"/><line x1="6" y1="18" x2="6.01" y2="18"/></svg>',
  box: '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/></svg>',
  shield: '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>',
  cpu: '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2"><rect x="4" y="4" width="16" height="16" rx="2"/><rect x="9" y="9" width="6" height="6"/></svg>',
  database: '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/></svg>',
};

function escapeHtml(s) {
  return String(s || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function renderInline(raw) {
  let out = escapeHtml(raw);
  out = out.replace(/`([^`]+)`/g, '<code class="notranslate" translate="no">$1</code>');
  out = out.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
  out = out.replace(/\[([^\]]+)\]\(([^)]+)\)/g, (_, label, href) => {
    const cleanHref = href.trim();
    if (cleanHref.startsWith('./') || cleanHref.startsWith('../') || cleanHref.endsWith('.md') || cleanHref.includes('.md#')) {
      return `<a href="#" data-doc-link="${escapeHtml(cleanHref)}">${label}</a>`;
    }
    if (/^https?:\/\//i.test(cleanHref)) {
      return `<a href="${escapeHtml(cleanHref)}" target="_blank" rel="noopener noreferrer">${label}</a>`;
    }
    return label;
  });
  return out;
}

function riskBadgeForHeading(text) {
  if (/DESTRUCTIVE/i.test(text)) {
    return '<span class="risk-tag risk-danger"><span class="risk-dot"></span>Destructive</span>';
  }
  if (/STATE-CHANGING/i.test(text)) {
    return '<span class="risk-tag risk-warn"><span class="risk-dot"></span>State-changing</span>';
  }
  if (/READ-ONLY/i.test(text)) {
    return '<span class="risk-tag risk-safe"><span class="risk-dot"></span>Read-only</span>';
  }
  return '';
}

function renderMarkdown(md) {
  const lines = String(md || '').split('\n');
  const html = [];
  let inCode = false;
  let codeLang = '';
  let codeBuf = [];
  let inList = null;
  let tableBuf = [];
  let lastHeading = '';

  const flushList = () => {
    if (inList) {
      html.push(`</${inList}>`);
      inList = null;
    }
  };

  const flushTable = () => {
    if (tableBuf.length < 2) {
      tableBuf = [];
      return;
    }
    const rows = tableBuf.map((r) =>
      r.trim().replace(/^\|/, '').replace(/\|$/, '').split('|').map((c) => c.trim())
    );
    const header = rows[0];
    const body = rows.slice(2);
    html.push('<div class="table-wrap"><table><thead><tr>');
    header.forEach((h) => html.push(`<th>${renderInline(h)}</th>`));
    html.push('</tr></thead><tbody>');
    body.forEach((r) => {
      html.push('<tr>');
      r.forEach((c) => html.push(`<td>${renderInline(c)}</td>`));
      html.push('</tr>');
    });
    html.push('</tbody></table></div>');
    tableBuf = [];
  };

  for (const line of lines) {
    const fence = line.match(/^```(\w*)\s*$/);
    if (fence) {
      flushList();
      flushTable();
      if (!inCode) {
        inCode = true;
        codeLang = fence[1] || 'text';
        codeBuf = [];
      } else {
        const rawCode = codeBuf.join('\n');
        const badge = riskBadgeForHeading(lastHeading);
        html.push(
          `<div class="code-card"><div class="code-card-head"><span class="code-card-meta"><span class="notranslate" translate="no">${escapeHtml(codeLang.toUpperCase())}</span>${badge}</span><button type="button" class="copy-btn" data-copy="${escapeHtml(rawCode)}">Copy command</button></div><pre class="notranslate" translate="no">${escapeHtml(rawCode)}</pre></div>`
        );
        inCode = false;
        codeLang = '';
        codeBuf = [];
      }
      continue;
    }
    if (inCode) {
      codeBuf.push(line);
      continue;
    }

    if (line.trim().startsWith('|') && line.trim().endsWith('|')) {
      flushList();
      tableBuf.push(line);
      continue;
    } else if (tableBuf.length) {
      flushTable();
    }

    if (!line.trim()) {
      flushList();
      continue;
    }

    if (/^---+$/.test(line.trim())) {
      flushList();
      continue;
    }

    const hMatch = line.match(/^(#{1,3})\s+(.+)$/);
    if (hMatch) {
      flushList();
      const lvl = hMatch[1].length;
      const text = hMatch[2].trim();
      lastHeading = text;
      const slug = text.toLowerCase().replace(/[^a-z0-9\s-]/g, '').trim().replace(/\s+/g, '-');
      const badge = lvl === 3 ? riskBadgeForHeading(text) : '';
      const cleanTitle = text.replace(/\s*\(`(?:READ-ONLY|STATE-CHANGING|DESTRUCTIVE)`[^)]*\)/gi, '');
      html.push(`<h${lvl} id="${slug}">${renderInline(cleanTitle)} ${badge}</h${lvl}>`);
      continue;
    }

    if (line.startsWith('> ')) {
      flushList();
      html.push(`<blockquote>${renderInline(line.slice(2))}</blockquote>`);
      continue;
    }

    const ulMatch = line.match(/^\s*[-*]\s+(.+)$/);
    if (ulMatch) {
      if (inList !== 'ul') {
        flushList();
        html.push('<ul>');
        inList = 'ul';
      }
      html.push(`<li>${renderInline(ulMatch[1])}</li>`);
      continue;
    }

    const olMatch = line.match(/^\s*\d+\.\s+(.+)$/);
    if (olMatch) {
      if (inList !== 'ol') {
        flushList();
        html.push('<ol>');
        inList = 'ol';
      }
      html.push(`<li>${renderInline(olMatch[1])}</li>`);
      continue;
    }

    flushList();
    html.push(`<p>${renderInline(line)}</p>`);
  }

  flushList();
  flushTable();
  return html.join('\n');
}

function resolveDocByLink(href) {
  const [filePart, anchor] = href.split('#');
  const norm = filePart.replace(/^\.\//, '').replace(/^\.\.\//, '');
  const found = state.docs.find((d) => d.path === norm || d.path.endsWith('/' + norm));
  return { doc: found, anchor };
}

function setMode(mode) {
  state.mode = mode;
  const docsView = document.getElementById('docsView');
  const triageView = document.getElementById('triageView');
  const sshView = document.getElementById('sshView');
  const tabDocs = document.getElementById('tabDocsBtn');
  const tabTriage = document.getElementById('tabTriageBtn');
  const tabSsh = document.getElementById('tabSshBtn');

  const isDocs = mode === 'docs';
  const isTriage = mode === 'triage';
  const isSsh = mode === 'ssh';

  docsView?.classList.toggle('hidden', !isDocs);
  triageView?.classList.toggle('hidden', !isTriage);
  sshView?.classList.toggle('hidden', !isSsh);

  tabDocs?.classList.toggle('active', isDocs);
  tabTriage?.classList.toggle('active', isTriage);
  tabSsh?.classList.toggle('active', isSsh);

  tabDocs?.setAttribute('aria-selected', String(isDocs));
  tabTriage?.setAttribute('aria-selected', String(isTriage));
  tabSsh?.setAttribute('aria-selected', String(isSsh));

  if (isTriage) {
    document.getElementById('triageInput')?.focus();
  }
}

function renderSidebar() {
  const primary = document.getElementById('navPrimary');
  const runbooks = document.getElementById('navRunbooks');
  primary.innerHTML = '';
  runbooks.innerHTML = '';

  for (const doc of state.docs) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = `nav-item${doc.id === state.activeDocId ? ' active' : ''}`;
    btn.innerHTML = `${ICON_SVG[doc.icon] || ICON_SVG.server}<span>${escapeHtml(doc.title.replace(/^Runbook:\s*/i, ''))}</span>`;
    btn.addEventListener('click', () => openDoc(doc.id));
    (doc.category === 'Start Here' ? primary : runbooks).appendChild(btn);
  }
}

function openDoc(docId, anchor = '') {
  const doc = state.docs.find((d) => d.id === docId) || state.docs[0];
  if (!doc) return;
  state.activeDocId = doc.id;
  if (state.mode !== 'docs') setMode('docs');
  renderSidebar();

  const quickStrip = document.getElementById('quickStartStrip');
  if (quickStrip) {
    quickStrip.classList.toggle('hidden', doc.id !== 'overview');
  }

  const container = document.getElementById('docContent');
  container.innerHTML = renderMarkdown(doc.markdown);
  wireDocInteractions(container);

  if (anchor) {
    const target = document.getElementById(anchor);
    if (target) target.scrollIntoView({ behavior: 'smooth', block: 'start' });
  } else {
    window.scrollTo({ top: 0, behavior: 'instant' });
  }
}

let toastTimer = null;
function showToast(message) {
  const el = document.getElementById('toast');
  if (!el) return;
  el.textContent = message;
  el.classList.remove('hidden');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add('hidden'), 2200);
}

function wireDocInteractions(root) {
  root.querySelectorAll('[data-copy]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const text = btn.getAttribute('data-copy') || '';
      try {
        await navigator.clipboard.writeText(text);
        btn.textContent = 'Copied';
        showToast('Command copied — paste into your SSH terminal');
        setTimeout(() => { btn.textContent = 'Copy command'; }, 1600);
      } catch {
        btn.textContent = 'Copy failed';
      }
    });
  });

  root.querySelectorAll('[data-doc-link]').forEach((a) => {
    a.addEventListener('click', (e) => {
      e.preventDefault();
      const href = a.getAttribute('data-doc-link') || '';
      const { doc, anchor } = resolveDocByLink(href);
      if (doc) openDoc(doc.id, anchor);
    });
  });
}

const STOP_TOKENS = new Set(['api', 'get', 'post', 'put', 'patch', 'delete', 'fail', 'failed', 'ok', 'http', 'error', 'status', 'the', 'and', 'for', 'with', 'from', 'this', 'that', 'not', 'run']);

function scoreDocsForQuery(query) {
  const tokens = [...new Set(
    String(query || '')
      .toLowerCase()
      .split(/[^a-z0-9]+/)
      .filter((t) => t.length >= 2 && !STOP_TOKENS.has(t))
  )];
  if (!tokens.length) return [];

  return state.docs
    .filter((d) => d.category === 'Runbooks')
    .map((doc) => {
      const hay = `${doc.title} ${doc.path} ${doc.markdown}`.toLowerCase();
      let score = 0;
      for (const tok of tokens) {
        if (doc.path.toLowerCase().includes(tok)) score += 6;
        if (doc.title.toLowerCase().includes(tok)) score += 5;
        if (hay.includes(tok)) score += 1;
      }
      return { doc, score };
    })
    .filter((x) => x.score > 0)
    .sort((a, b) => b.score - a.score);
}

function showPrivacyNotice(totalCount, counts = {}) {
  const box = document.getElementById('privacyNotice');
  if (!box) return;
  if (!totalCount) {
    box.classList.add('hidden');
    return;
  }
  const detail = Object.entries(counts)
    .map(([k, v]) => `${v} ${k.replace(/_/g, ' ')}`)
    .join(', ');
  box.textContent = `Privacy Shield redacted ${totalCount} sensitive item${totalCount === 1 ? '' : 's'} (${detail}) locally in your browser.`;
  box.classList.remove('hidden');
}

function updateSitemapToggleLabel() {
  const el = document.getElementById('serverSitemapInput');
  const label = document.getElementById('sitemapToggleLabel');
  if (!el || !label) return;
  label.textContent = el.value.trim() ? 'Server sitemap attached' : 'Attach server sitemap (optional)';
}

function scrubInputsInPlace() {
  const qEl = document.getElementById('triageInput');
  const sEl = document.getElementById('serverSitemapInput');
  const cleanQ = redactSensitiveText(qEl.value.trim(), 10_000);
  const cleanS = redactSensitiveText(sEl ? sEl.value.trim() : '', 6_000);
  if (cleanQ.redactionCount > 0) qEl.value = cleanQ.redactedText;
  if (sEl && cleanS.redactionCount > 0) {
    sEl.value = cleanS.redactedText;
    sessionStorage.setItem('ep_server_sitemap', cleanS.redactedText);
  }
  updateSitemapToggleLabel();
  const mergedCounts = { ...cleanQ.counts };
  for (const [k, v] of Object.entries(cleanS.counts)) {
    mergedCounts[k] = (mergedCounts[k] || 0) + v;
  }
  const total = cleanQ.redactionCount + cleanS.redactionCount;
  showPrivacyNotice(total, mergedCounts);
  return { query: cleanQ.redactedText, serverSitemap: cleanS.redactedText, totalRedacted: total };
}

function runOfflineMatch() {
  const { query, serverSitemap } = scrubInputsInPlace();
  const out = document.getElementById('triageOutput');
  out.classList.remove('hidden');

  if (!query && !serverSitemap) {
    out.innerHTML = '<div class="triage-error">Paste a redacted activity summary, server sitemap, or error message first.</div>';
    return;
  }

  const combined = query ? `${query}\n${query}\n${serverSitemap}` : serverSitemap;
  const ranked = scoreDocsForQuery(combined);
  const best = ranked[0]?.doc || state.docs.find((d) => d.id === 'monitor-core-and-relay') || state.docs[0];
  if (!best) return;

  const readOnly = best.commandBlocks.filter((b) => b.risk === 'read-only').slice(0, 2);
  const recover = best.commandBlocks.filter((b) => b.risk === 'state-changing').slice(0, 1);

  const md = [
    `## Suggested Runbook: [${best.title}](./${best.path})`,
    '',
    '### 1. Diagnose First (`READ-ONLY`)',
    ...(readOnly.length ? readOnly.map((b) => `\`\`\`bash\n${b.code}\n\`\`\``) : ['Open the full runbook above for diagnostic commands.']),
    ...(recover.length ? ['', '### 2. Recovery (`STATE-CHANGING`)', `\`\`\`bash\n${recover[0].code}\n\`\`\``] : []),
  ].join('\n');

  out.innerHTML = renderMarkdown(md);
  wireDocInteractions(out);
  out.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

async function runAiAnalysis() {
  const { query, serverSitemap } = scrubInputsInPlace();
  const out = document.getElementById('triageOutput');
  const btn = document.getElementById('aiAnalyzeBtn');
  out.classList.remove('hidden');

  if (!query) {
    out.innerHTML = '<div class="triage-error">Paste a redacted activity summary or error message first.</div>';
    return;
  }

  const apiKey = document.getElementById('byokApiKey').value.trim();
  const baseUrl = document.getElementById('byokBaseUrl').value.trim();
  const model = document.getElementById('byokModel').value.trim();

  if (apiKey) sessionStorage.setItem('ep_byok_key', apiKey);
  if (baseUrl) sessionStorage.setItem('ep_byok_url', baseUrl);
  if (model) sessionStorage.setItem('ep_byok_model', model);

  btn.disabled = true;
  btn.textContent = 'Analyzing...';
  out.innerHTML = '<div class="loading-state">Analyzing redacted input against Monitor recovery runbooks...</div>';

  try {
    const res = await fetch('/api/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query, serverSitemap, apiKey, baseUrl, model }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      out.innerHTML = `<div class="triage-error">${escapeHtml(data.error || `HTTP ${res.status}`)}</div>`;
      return;
    }
    out.innerHTML = renderMarkdown(data.answer || 'No response returned.');
    wireDocInteractions(out);
  } catch (err) {
    out.innerHTML = `<div class="triage-error">${escapeHtml(err?.message || 'AI request failed. Use Offline Match instead.')}</div>`;
  } finally {
    btn.disabled = false;
    btn.textContent = 'Ask AI';
  }
}

function wireSearch() {
  const input = document.getElementById('searchInput');
  const box = document.getElementById('searchResultsBox');
  const list = document.getElementById('searchResultsList');

  input.addEventListener('input', () => {
    const q = input.value.trim().toLowerCase();
    if (q.length < 2) {
      box.classList.add('hidden');
      return;
    }
    if (state.mode !== 'docs') setMode('docs');
    const matches = state.docs.filter(
      (d) => d.title.toLowerCase().includes(q) || d.markdown.toLowerCase().includes(q)
    );
    list.innerHTML = '';
    if (!matches.length) {
      list.innerHTML = '<div style="padding:8px 10px;font-size:12px;color:var(--text-muted)">No matching runbooks</div>';
    } else {
      matches.forEach((doc) => {
        const b = document.createElement('button');
        b.type = 'button';
        b.className = 'nav-item';
        b.textContent = doc.title.replace(/^Runbook:\s*/i, '');
        b.addEventListener('click', () => openDoc(doc.id));
        list.appendChild(b);
      });
    }
    box.classList.remove('hidden');
  });

  // Keyboard shortcuts: "/" focuses search, Escape closes modal
  document.addEventListener('keydown', (e) => {
    const tag = document.activeElement?.tagName;
    if (e.key === '/' && tag !== 'INPUT' && tag !== 'TEXTAREA') {
      e.preventDefault();
      input.focus();
    } else if (e.key === 'Escape') {
      document.getElementById('mcpModal')?.classList.add('hidden');
    }
  });
}

async function init() {
  // Mode tabs
  document.getElementById('tabDocsBtn')?.addEventListener('click', () => setMode('docs'));
  document.getElementById('tabTriageBtn')?.addEventListener('click', () => setMode('triage'));
  document.getElementById('tabSshBtn')?.addEventListener('click', () => setMode('ssh'));
  document.getElementById('sidebarTriageCta')?.addEventListener('click', () => setMode('triage'));

  // Initialize Emergency SSH + AI Assistant (localStorage only)
  initEmergencySshAi({ showToast });

  // Quick-start scenario cards
  document.querySelectorAll('[data-jump]').forEach((btn) => {
    btn.addEventListener('click', () => openDoc(btn.getAttribute('data-jump')));
  });

  // Quick-fill symptom chips in Troubleshooter
  document.querySelectorAll('[data-sample]').forEach((chip) => {
    chip.addEventListener('click', () => {
      const input = document.getElementById('triageInput');
      if (!input) return;
      input.value = chip.getAttribute('data-sample') || '';
      runOfflineMatch();
    });
  });

  // Progressive disclosure toggles
  document.getElementById('toggleSitemapDrawerBtn')?.addEventListener('click', () => {
    document.getElementById('sitemapSection')?.classList.toggle('hidden');
  });
  document.getElementById('toggleByokBtn')?.addEventListener('click', () => {
    document.getElementById('byokSection')?.classList.toggle('hidden');
  });

  // MCP Modal
  const mcpModal = document.getElementById('mcpModal');
  document.getElementById('openMcpModalBtn')?.addEventListener('click', () => {
    mcpModal?.classList.remove('hidden');
  });
  document.getElementById('closeMcpModalBtn')?.addEventListener('click', () => {
    mcpModal?.classList.add('hidden');
  });
  mcpModal?.addEventListener('click', (e) => {
    if (e.target === mcpModal) mcpModal.classList.add('hidden');
  });

  // Session-only fields
  document.getElementById('byokApiKey').value = sessionStorage.getItem('ep_byok_key') || '';
  document.getElementById('byokBaseUrl').value = sessionStorage.getItem('ep_byok_url') || '';
  document.getElementById('byokModel').value = sessionStorage.getItem('ep_byok_model') || '';

  const sitemapEl = document.getElementById('serverSitemapInput');
  if (sitemapEl) {
    sitemapEl.value = sessionStorage.getItem('ep_server_sitemap') || '';
    updateSitemapToggleLabel();
    sitemapEl.addEventListener('input', () => {
      sessionStorage.setItem('ep_server_sitemap', sitemapEl.value.slice(0, 6_000));
      updateSitemapToggleLabel();
    });
  }

  const copySnapBtn = document.getElementById('copySnapshotCmdBtn');
  if (copySnapBtn) {
    copySnapBtn.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(SAFE_SSH_SNAPSHOT_CMD);
        copySnapBtn.textContent = 'Copied';
        setTimeout(() => { copySnapBtn.textContent = 'Copy SSH collector'; }, 1500);
      } catch {}
    });
  }

  const sitemapFile = document.getElementById('sitemapFileInput');
  if (sitemapFile && sitemapEl) {
    sitemapFile.addEventListener('change', async () => {
      const file = sitemapFile.files?.[0];
      if (!file) return;
      const text = await file.text();
      const clean = redactSensitiveText(text, 6_000);
      sitemapEl.value = clean.redactedText;
      sessionStorage.setItem('ep_server_sitemap', clean.redactedText);
      updateSitemapToggleLabel();
      showPrivacyNotice(clean.redactionCount, clean.counts);
      sitemapFile.value = '';
    });
  }

  document.getElementById('redactNowBtn')?.addEventListener('click', () => scrubInputsInPlace());
  document.getElementById('clearSitemapBtn')?.addEventListener('click', () => {
    if (sitemapEl) sitemapEl.value = '';
    sessionStorage.removeItem('ep_server_sitemap');
    updateSitemapToggleLabel();
    showPrivacyNotice(0);
  });

  document.getElementById('downloadSitemapBtn')?.addEventListener('click', () => {
    const sitemapDoc = state.docs.find((d) => d.id === 'sitemap') || state.docs[0];
    if (!sitemapDoc) return;
    const blob = new Blob([sitemapDoc.markdown], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'monitor-sitemap.md';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  });

  document.getElementById('offlineMatchBtn')?.addEventListener('click', runOfflineMatch);
  document.getElementById('aiAnalyzeBtn')?.addEventListener('click', runAiAnalysis);

  const mcpUrl = `${window.location.origin}/api/mcp`;
  const mcpUrlField = document.getElementById('mcpUrlField');
  if (mcpUrlField) mcpUrlField.value = mcpUrl;

  const copyMcpUrlBtn = document.getElementById('copyMcpUrlBtn');
  if (copyMcpUrlBtn) {
    copyMcpUrlBtn.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(mcpUrl);
        copyMcpUrlBtn.textContent = 'Copied';
        setTimeout(() => { copyMcpUrlBtn.textContent = 'Copy URL'; }, 1500);
      } catch {}
    });
  }

  const copyMcpJsonBtn = document.getElementById('copyMcpJsonBtn');
  if (copyMcpJsonBtn) {
    copyMcpJsonBtn.addEventListener('click', async () => {
      const snippet = JSON.stringify({ mcpServers: { 'monitor-emergency': { url: mcpUrl } } }, null, 2);
      try {
        await navigator.clipboard.writeText(snippet);
        copyMcpJsonBtn.textContent = 'Copied JSON';
        setTimeout(() => { copyMcpJsonBtn.textContent = 'Copy MCP JSON config'; }, 1500);
      } catch {}
    });
  }

  wireSearch();

  try {
    const res = await fetch('./docs-bundle.json', { cache: 'no-cache' });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const bundle = await res.json();
    state.docs = Array.isArray(bundle.docs) ? bundle.docs : [];
    renderSidebar();
    openDoc('overview');
    const urlTab = new URLSearchParams(window.location.search).get('tab');
    if (urlTab === 'ssh') setMode('ssh');
    else if (urlTab === 'triage') setMode('triage');
  } catch (err) {
    document.getElementById('docContent').innerHTML =
      `<div class="triage-error">Failed to load docs-bundle.json (${escapeHtml(err?.message)}). Run <code>npm run sync-docs</code> first.</div>`;
  }
}

init();
