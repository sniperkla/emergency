/**
 * Emergency Portal SSH + AI Assistant (localStorage only — zero server DB storage).
 */

import {
  encryptEmergencyVault,
  decryptEmergencyVault,
  normalizeImportedServers,
  createLocalVaultSession,
  encryptLocalVault,
  unlockLocalVault,
  MIN_PASSPHRASE_LENGTH,
  MIN_LOCAL_PASSPHRASE_LENGTH,
} from './vault-crypto.js';

const LOCAL_VAULT_KEY = 'ep_ssh_vault_v1';
const LEGACY_SERVERS_KEY = 'ep_ssh_servers_v1';
const LEGACY_AI_KEY = 'ep_ssh_ai_v1';
const MAX_AUTO_STEPS = 6;
const IDLE_LOCK_MS = 15 * 60 * 1000;

function escapeHtml(s) {
  return String(s || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function formatInlineMd(escapedLine) {
  const codeTokens = [];
  let out = escapedLine.replace(/`([^`]+)`/g, (_, code) => {
    const idx = codeTokens.length;
    codeTokens.push(`<code class="ssh-md-inline notranslate" translate="no">${code}</code>`);
    return `@@CODE_${idx}@@`;
  });
  out = out.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
  out = out.replace(/(^|\s)\*([^*\s][^*]*?)\*(?=\s|[.,;:!?)]|$)/g, '$1<em>$2</em>');
  return out.replace(/@@CODE_(\d+)@@/g, (_, idx) => codeTokens[Number(idx)] || '');
}

function renderAiMarkdown(rawText) {
  const text = String(rawText || '').replace(/\r\n/g, '\n').trim();
  if (!text) return '';

  const fenceTokens = [];
  const withFences = text.replace(/```([a-zA-Z0-9_-]*)\n?([\s\S]*?)```/g, (_, lang, code) => {
    const idx = fenceTokens.length;
    const cleanCode = String(code || '').replace(/\n$/, '');
    fenceTokens.push(
      `<div class="ssh-md-codewrap"><pre class="ssh-md-code notranslate" translate="no"><code>${escapeHtml(cleanCode)}</code></pre></div>`
    );
    return `\n@@FENCE_${idx}@@\n`;
  });

  const lines = withFences.split('\n');
  const html = [];
  let listType = null;
  let paraLines = [];

  const flushPara = () => {
    if (!paraLines.length) return;
    html.push(`<p>${paraLines.map((l) => formatInlineMd(escapeHtml(l))).join('<br>')}</p>`);
    paraLines = [];
  };
  const closeList = () => {
    if (!listType) return;
    html.push(`</${listType}>`);
    listType = null;
  };

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) {
      flushPara();
      closeList();
      continue;
    }
    const fenceMatch = line.match(/^@@FENCE_(\d+)@@$/);
    if (fenceMatch) {
      flushPara();
      closeList();
      html.push(fenceTokens[Number(fenceMatch[1])] || '');
      continue;
    }
    const headMatch = line.match(/^#{1,4}\s+(.+)$/);
    if (headMatch) {
      flushPara();
      closeList();
      html.push(`<div class="ssh-md-h">${formatInlineMd(escapeHtml(headMatch[1]))}</div>`);
      continue;
    }
    const ulMatch = line.match(/^[-*•]\s+(.+)$/);
    if (ulMatch) {
      flushPara();
      if (listType !== 'ul') {
        closeList();
        listType = 'ul';
        html.push('<ul class="ssh-md-list">');
      }
      html.push(`<li>${formatInlineMd(escapeHtml(ulMatch[1]))}</li>`);
      continue;
    }
    const olMatch = line.match(/^\d+\.\s+(.+)$/);
    if (olMatch) {
      flushPara();
      if (listType !== 'ol') {
        closeList();
        listType = 'ol';
        html.push('<ol class="ssh-md-list">');
      }
      html.push(`<li>${formatInlineMd(escapeHtml(olMatch[1]))}</li>`);
      continue;
    }
    closeList();
    paraLines.push(line);
  }
  flushPara();
  closeList();
  return html.join('');
}

function readJson(key, fallback) {
  try {
    const raw = localStorage.getItem(key);
    return raw ? JSON.parse(raw) : fallback;
  } catch {
    return fallback;
  }
}

function writeJson(key, val) {
  try {
    localStorage.setItem(key, JSON.stringify(val));
  } catch {}
}

function makeId() {
  return `${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 7)}`;
}

export function initEmergencySshAi({ showToast }) {
  const createSession = () => ({
    sessionInfo: null, // { user, hostname, cwd, os }
    serverMap: null,
    scanningMap: false,
    entries: [],
    cmdHistory: [],
    historyIdx: -1,
    runningCmd: false,
    aiMessages: [],
    aiBusy: false,
    stopAuto: false,
    pendingDanger: null,
  });

  const sessions = new Map();
  let fallbackSession = createSession();

  const defaultAiConfig = () => ({ apiKey: '', baseUrl: '', model: '', allowEdit: true });
  const hasEncryptedVault = () => {
    try {
      return Boolean(localStorage.getItem(LOCAL_VAULT_KEY));
    } catch {
      return false;
    }
  };

  let localVaultSession = null;
  let legacyMigration = false;
  let hasUnsavedLocalData = false;
  let persistChain = Promise.resolve();

  const initialEncrypted = hasEncryptedVault();
  let initialServers = [];
  let initialAiConfig = defaultAiConfig();

  if (initialEncrypted) {
    try {
      localStorage.removeItem(LEGACY_SERVERS_KEY);
      localStorage.removeItem(LEGACY_AI_KEY);
    } catch {}
  } else {
    const legacySrvs = readJson(LEGACY_SERVERS_KEY, null);
    const legacyAi = readJson(LEGACY_AI_KEY, null);
    if (Array.isArray(legacySrvs) && legacySrvs.length > 0) {
      initialServers = legacySrvs;
      legacyMigration = true;
    }
    if (legacyAi && typeof legacyAi === 'object' && (legacyAi.apiKey || legacyAi.baseUrl || legacyAi.model)) {
      initialAiConfig = { ...defaultAiConfig(), ...legacyAi };
      legacyMigration = true;
    }
  }

  const sshState = {
    servers: initialServers,
    aiConfig: initialAiConfig,
    activeServerId: null,
    editingId: null,
    aiMode: 'manual', // 'manual' | 'auto'
    allowEdit: true,
  };

  const getSession = (serverId = sshState.activeServerId) => {
    if (!serverId) return fallbackSession;
    if (!sessions.has(serverId)) sessions.set(serverId, createSession());
    return sessions.get(serverId);
  };

  for (const field of [
    'sessionInfo',
    'serverMap',
    'scanningMap',
    'entries',
    'cmdHistory',
    'historyIdx',
    'runningCmd',
    'aiMessages',
    'aiBusy',
    'stopAuto',
    'pendingDanger',
  ]) {
    Object.defineProperty(sshState, field, {
      get: () => getSession()[field],
      set: (val) => {
        getSession()[field] = val;
      },
      enumerable: true,
    });
  }

  if (!Array.isArray(sshState.servers)) sshState.servers = [];

  const $ = (id) => document.getElementById(id);

  // Elements
  const serverListEl = $('sshServerList');
  const serverCountEl = $('sshServerCount');
  const toggleFormBtn = $('sshToggleFormBtn');
  const formEl = $('sshServerForm');
  const formTitleEl = $('sshFormTitle');
  const formErrorEl = $('sshFormError');
  const authTypeEl = $('sshAuthType');
  const pwWrapEl = $('sshPasswordWrap');
  const keyWrapEl = $('sshKeyWrap');
  const storageBadgeEl = $('sshStorageBadge');
  const lockVaultBtn = $('sshLockVaultBtn');
  const wipeBtn = $('sshWipeLocalBtn');
  const lockCardEl = $('sshVaultLockCard');
  const lockTitleEl = $('sshLockTitle');
  const lockSubEl = $('sshLockSub');
  const lockErrorEl = $('sshLockError');
  const lockPassInputEl = $('sshLockPassInput');
  const lockSubmitBtn = $('sshLockSubmitBtn');

  const connStatusEl = $('sshConnStatus');
  const termTitleEl = $('sshTermTitle');
  const termCwdEl = $('sshTermCwd');
  const quickBarEl = $('sshQuickBar');
  const termOutEl = $('sshTermOutput');
  const termFormEl = $('sshTermForm');
  const termPromptEl = $('sshTermPrompt');
  const termInputEl = $('sshTermInput');
  const termRunBtn = $('sshTermRunBtn');
  const mapBadgeEl = $('sshMapBadge');
  const scanMapBtn = $('sshScanMapBtn');
  const clearTermBtn = $('sshClearTermBtn');
  const disconnectBtn = $('sshDisconnectBtn');

  const aiModeManualBtn = $('sshAiModeManual');
  const aiModeAutoBtn = $('sshAiModeAuto');
  const aiAllowEditBtn = $('sshAiAllowEditBtn');
  const aiSettingsToggleBtn = $('sshAiSettingsBtn');
  const aiSettingsPanel = $('sshAiSettingsPanel');
  const aiApiKeyEl = $('sshAiApiKey');
  const aiBaseUrlEl = $('sshAiBaseUrl');
  const aiModelEl = $('sshAiModel');
  const aiChatEl = $('sshAiChat');
  const aiFormEl = $('sshAiForm');
  const aiInputEl = $('sshAiInput');
  const aiSendBtn = $('sshAiSendBtn');

  if (!serverListEl || !termOutEl || !aiChatEl) return;

  const isVaultLocked = () => hasEncryptedVault() && !localVaultSession;

  const hydrateAiInputs = () => {
    sshState.allowEdit = sshState.aiConfig.allowEdit !== false;
    aiApiKeyEl.value = sshState.aiConfig.apiKey || '';
    aiBaseUrlEl.value = sshState.aiConfig.baseUrl || '';
    aiModelEl.value = sshState.aiConfig.model || '';
  };

  const renderAllowEditBtn = () => {
    if (!aiAllowEditBtn) return;
    aiAllowEditBtn.classList.toggle('active', sshState.allowEdit);
    aiAllowEditBtn.textContent = sshState.allowEdit ? 'Edit: ON' : 'Edit: OFF';
  };

  const showLockError = (msg) => {
    if (!lockErrorEl) return;
    if (!msg) {
      lockErrorEl.textContent = '';
      lockErrorEl.classList.add('hidden');
      return;
    }
    lockErrorEl.textContent = msg;
    lockErrorEl.classList.remove('hidden');
  };

  const renderVaultLockState = () => {
    const locked = isVaultLocked();
    const unlocked = Boolean(localVaultSession) && hasEncryptedVault();
    const needsSetup = !locked && !localVaultSession && (legacyMigration || hasUnsavedLocalData);

    if (lockVaultBtn) lockVaultBtn.classList.toggle('hidden', !unlocked);
    if (toggleFormBtn) toggleFormBtn.disabled = locked;

    if (storageBadgeEl) {
      if (locked) {
        storageBadgeEl.className = 'privacy-badge warn';
        storageBadgeEl.textContent = 'Encrypted · Locked';
      } else if (unlocked) {
        storageBadgeEl.className = 'privacy-badge';
        storageBadgeEl.textContent = 'AES-256-GCM · Unlocked';
      } else if (needsSetup) {
        storageBadgeEl.className = 'privacy-badge warn';
        storageBadgeEl.textContent = legacyMigration ? 'Unencrypted Legacy Data' : 'Session Only · Unsaved';
      } else {
        storageBadgeEl.className = 'privacy-badge';
        storageBadgeEl.textContent = 'AES-256-GCM Local';
      }
    }

    if (!lockCardEl) return;
    if (locked) {
      lockCardEl.classList.remove('hidden');
      lockCardEl.classList.add('locked');
      lockTitleEl.textContent = 'Encrypted Vault Locked';
      lockSubEl.textContent = 'Enter your vault passphrase to decrypt saved SSH credentials and AI keys into browser memory.';
      lockPassInputEl.placeholder = 'Enter vault passphrase';
      lockSubmitBtn.textContent = 'Unlock Vault';
    } else if (legacyMigration) {
      lockCardEl.classList.remove('hidden');
      lockCardEl.classList.remove('locked');
      lockTitleEl.textContent = 'Encrypt Saved Credentials';
      lockSubEl.textContent = `Older unencrypted browser data was found. Set a passphrase (${MIN_LOCAL_PASSPHRASE_LENGTH}+ chars) to encrypt it with AES-256-GCM and remove plaintext localStorage.`;
      lockPassInputEl.placeholder = `New passphrase (${MIN_LOCAL_PASSPHRASE_LENGTH}+ chars)`;
      lockSubmitBtn.textContent = 'Encrypt & Remove Plaintext';
    } else if (hasUnsavedLocalData) {
      lockCardEl.classList.remove('hidden');
      lockCardEl.classList.remove('locked');
      lockTitleEl.textContent = 'Set Passphrase to Save Encrypted';
      lockSubEl.textContent = `Credentials are currently in RAM only (nothing written to localStorage in plaintext). Set a passphrase (${MIN_LOCAL_PASSPHRASE_LENGTH}+ chars) to persist encrypted.`;
      lockPassInputEl.placeholder = `New passphrase (${MIN_LOCAL_PASSPHRASE_LENGTH}+ chars)`;
      lockSubmitBtn.textContent = 'Encrypt & Save Locally';
    } else {
      lockCardEl.classList.add('hidden');
      showLockError('');
    }
  };

  const persistLocalVault = () => {
    if (!localVaultSession) {
      const hasData =
        sshState.servers.length > 0 ||
        Boolean(sshState.aiConfig.apiKey || sshState.aiConfig.baseUrl || sshState.aiConfig.model);
      hasUnsavedLocalData = hasData;
      renderVaultLockState();
      return Promise.resolve(false);
    }

    const snapshot = {
      servers: sshState.servers.map((s) => ({ ...s })),
      aiConfig: { ...sshState.aiConfig },
    };
    const activeSession = localVaultSession;

    persistChain = persistChain
      .catch(() => {})
      .then(async () => {
        if (localVaultSession !== activeSession) return false;
        const encrypted = await encryptLocalVault(snapshot, activeSession);
        writeJson(LOCAL_VAULT_KEY, encrypted);
        try {
          localStorage.removeItem(LEGACY_SERVERS_KEY);
          localStorage.removeItem(LEGACY_AI_KEY);
        } catch {}
        legacyMigration = false;
        hasUnsavedLocalData = false;
        renderVaultLockState();
        return true;
      });
    return persistChain;
  };

  const closeServerPoolConnection = (srv) => {
    if (!srv?.host || !srv?.username) return;
    fetch('/api/ssh/exec', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        action: 'disconnect',
        host: srv.host,
        port: srv.port,
        username: srv.username,
        authType: srv.authType,
        password: srv.password,
        privateKey: srv.privateKey,
        passphrase: srv.passphrase,
      }),
    }).catch(() => {});
  };

  const closeAllConnectedPools = () => {
    for (const srv of sshState.servers) {
      if (sessions.get(srv.id)?.sessionInfo) {
        closeServerPoolConnection(srv);
      }
    }
  };

  let lastActivityAt = Date.now();
  const touchActivity = () => {
    lastActivityAt = Date.now();
  };
  for (const evtName of ['pointerdown', 'keydown', 'input', 'click']) {
    window.addEventListener(evtName, touchActivity, { passive: true });
  }

  const lockLocalVault = ({ reason = '' } = {}) => {
    closeAllConnectedPools();
    localVaultSession = null;
    sshState.servers = [];
    sshState.aiConfig = defaultAiConfig();
    sshState.activeServerId = null;
    sessions.clear();
    fallbackSession = createSession();
    hydrateAiInputs();
    renderAllowEditBtn();
    resetForm(false);
    renderVaultLockState();
    renderServerList();
    renderConnectionHeader();
    renderTerminal();
    renderAiChat();
    showToast(reason || 'Vault locked — credentials cleared from memory');
  };

  setInterval(() => {
    if (Boolean(localVaultSession) && hasEncryptedVault() && Date.now() - lastActivityAt >= IDLE_LOCK_MS) {
      lockLocalVault({ reason: 'Auto-locked after 15 minutes of inactivity' });
    }
  }, 15_000);

  if (lockVaultBtn) {
    lockVaultBtn.title = 'Lock encrypted vault and clear credentials from memory (auto-locks after 15m idle)';
    lockVaultBtn.addEventListener('click', () => lockLocalVault());
  }

  lockCardEl?.addEventListener('submit', async (e) => {
    e.preventDefault();
    showLockError('');
    const pass = lockPassInputEl?.value || '';
    if (!pass) {
      return showLockError('Enter a passphrase.');
    }

    const origLabel = lockSubmitBtn.textContent;
    lockSubmitBtn.disabled = true;

    try {
      if (isVaultLocked()) {
        lockSubmitBtn.textContent = 'Decrypting...';
        const raw = localStorage.getItem(LOCAL_VAULT_KEY);
        const { session, data } = await unlockLocalVault(raw, pass);
        localVaultSession = session;
        sshState.servers = Array.isArray(data.servers) ? data.servers : [];
        sshState.aiConfig = data.aiConfig ? { ...defaultAiConfig(), ...data.aiConfig } : defaultAiConfig();
        legacyMigration = false;
        hasUnsavedLocalData = false;
        hydrateAiInputs();
        renderAllowEditBtn();
        lockPassInputEl.value = '';
        renderVaultLockState();
        renderServerList();
        renderConnectionHeader();
        renderTerminal();
        renderAiChat();
        showToast(`Unlocked ${sshState.servers.length} SSH server${sshState.servers.length === 1 ? '' : 's'}`);
      } else {
        if (pass.length < MIN_LOCAL_PASSPHRASE_LENGTH) {
          return showLockError(`Passphrase must be at least ${MIN_LOCAL_PASSPHRASE_LENGTH} characters.`);
        }
        lockSubmitBtn.textContent = 'Encrypting...';
        localVaultSession = await createLocalVaultSession(pass, { minLength: MIN_LOCAL_PASSPHRASE_LENGTH });
        await persistLocalVault();
        lockPassInputEl.value = '';
        showToast('Saved AES-256-GCM encrypted in localStorage');
      }
    } catch (err) {
      showLockError(err?.message || 'Could not unlock local vault.');
    } finally {
      lockSubmitBtn.disabled = false;
      if (lockSubmitBtn.textContent === 'Decrypting...' || lockSubmitBtn.textContent === 'Encrypting...') {
        lockSubmitBtn.textContent = origLabel;
      }
    }
  });

  hydrateAiInputs();
  renderAllowEditBtn();

  const saveAiConfig = () => {
    sshState.aiConfig = {
      apiKey: aiApiKeyEl.value.trim(),
      baseUrl: aiBaseUrlEl.value.trim(),
      model: aiModelEl.value.trim(),
      allowEdit: sshState.allowEdit,
    };
    persistLocalVault();
  };
  aiAllowEditBtn?.addEventListener('click', () => {
    sshState.allowEdit = !sshState.allowEdit;
    renderAllowEditBtn();
    saveAiConfig();
    showToast(sshState.allowEdit ? 'AI file editing enabled (requires approval + auto-backup)' : 'AI file editing disabled');
  });
  aiApiKeyEl.addEventListener('input', saveAiConfig);
  aiBaseUrlEl.addEventListener('input', saveAiConfig);
  aiModelEl.addEventListener('input', saveAiConfig);

  const getActiveServer = () => sshState.servers.find((s) => s.id === sshState.activeServerId) || null;
  const getServerById = (id) => sshState.servers.find((s) => s.id === id) || null;

  const getTerminalTail = (serverId = sshState.activeServerId) =>
    getSession(serverId).entries
      .filter((e) => !e.system)
      .slice(-8)
      .map((e) => {
        const out = [e.stdout, e.stderr].filter(Boolean).join('\n');
        return `$ ${e.command}\n${out.slice(-800)}\n[exit=${e.exitCode ?? 0}]`;
      })
      .join('\n---\n')
      .slice(-3800);

  function updateAuthVisibility() {
    const isKey = authTypeEl.value === 'key';
    pwWrapEl.classList.toggle('hidden', isKey);
    keyWrapEl.classList.toggle('hidden', !isKey);
  }
  authTypeEl.addEventListener('change', updateAuthVisibility);

  function resetForm(show = false) {
    sshState.editingId = null;
    formTitleEl.textContent = 'Add SSH Server (encrypted in localStorage)';
    $('sshLabel').value = '';
    $('sshHost').value = '';
    $('sshPort').value = '22';
    $('sshUsername').value = 'root';
    authTypeEl.value = 'password';
    $('sshPassword').value = '';
    $('sshPrivateKey').value = '';
    $('sshPassphrase').value = '';
    formErrorEl.classList.add('hidden');
    updateAuthVisibility();
    formEl.classList.toggle('hidden', !show);
    toggleFormBtn.textContent = show ? 'Close' : '+ Add';
  }

  toggleFormBtn.addEventListener('click', () => {
    const isHidden = formEl.classList.contains('hidden');
    resetForm(isHidden);
  });

  function renderConnectionHeader() {
    const info = sshState.sessionInfo;
    const activeSrv = getActiveServer();
    aiSendBtn.disabled = sshState.aiBusy;
    if (info) {
      connStatusEl.className = 'ssh-status-pill connected notranslate';
      connStatusEl.innerHTML = `<span class="ssh-dot online"></span>${escapeHtml(info.user)}@${escapeHtml(info.hostname)}`;
      termTitleEl.textContent = `${info.user}@${info.hostname}`;
      termCwdEl.textContent = info.cwd || '~';
      termPromptEl.textContent = `${info.user}@${info.hostname.slice(0, 14)}$`;
      termInputEl.disabled = false;
      termInputEl.placeholder = 'Type a command and press Enter...';
      termRunBtn.disabled = sshState.runningCmd;
      quickBarEl.classList.remove('hidden');
      disconnectBtn.classList.remove('hidden');
      scanMapBtn?.classList.remove('hidden');
      if (scanMapBtn) {
        scanMapBtn.disabled = sshState.scanningMap;
        scanMapBtn.textContent = sshState.scanningMap ? 'Scanning...' : 'Scan Map';
      }
      if (mapBadgeEl) {
        mapBadgeEl.classList.remove('hidden');
        const hasMap = Boolean(sshState.serverMap);
        mapBadgeEl.className = `ssh-map-badge${hasMap ? ' loaded' : ''}`;
        mapBadgeEl.textContent = hasMap ? 'Map loaded' : 'No map';
      }
    } else {
      connStatusEl.className = 'ssh-status-pill';
      connStatusEl.innerHTML = '<span class="ssh-dot"></span>Not connected';
      termTitleEl.textContent = activeSrv ? `${activeSrv.label} (disconnected)` : 'SSH Terminal';
      termCwdEl.textContent = '';
      termPromptEl.textContent = '$';
      termInputEl.disabled = true;
      termInputEl.placeholder = 'Connect to a server on the left first...';
      termRunBtn.disabled = true;
      quickBarEl.classList.add('hidden');
      disconnectBtn.classList.add('hidden');
      scanMapBtn?.classList.add('hidden');
      mapBadgeEl?.classList.add('hidden');
    }
  }

  function renderServerList() {
    const locked = isVaultLocked();
    serverCountEl.textContent = locked ? 'Locked' : String(sshState.servers.length);
    if (locked) {
      serverListEl.innerHTML = '';
      return;
    }
    if (sshState.servers.length === 0) {
      serverListEl.innerHTML =
        '<div class="ssh-empty-box">No SSH servers saved yet.<br>Import an encrypted vault or add one above.</div>';
      return;
    }

    serverListEl.innerHTML = sshState.servers
      .map((srv) => {
        const active = srv.id === sshState.activeServerId;
        const online = Boolean(sessions.get(srv.id)?.sessionInfo);
        return `
          <div class="ssh-srv-item${active ? ' active' : ''}" data-connect="${escapeHtml(srv.id)}">
            <div class="ssh-srv-main">
              <div class="ssh-srv-title">
                <span class="ssh-dot${online ? ' online' : ''}"></span>
                <span class="notranslate" translate="no">${escapeHtml(srv.label)}</span>
              </div>
              <div class="ssh-srv-sub notranslate" translate="no">${escapeHtml(srv.username)}@${escapeHtml(srv.host)}:${escapeHtml(srv.port)}</div>
            </div>
            <div class="ssh-srv-actions">
              <button type="button" class="ssh-mini-btn" data-edit="${escapeHtml(srv.id)}" title="Edit">Edit</button>
              <button type="button" class="ssh-mini-btn danger" data-del="${escapeHtml(srv.id)}" title="Delete">Del</button>
            </div>
          </div>
        `;
      })
      .join('');

    serverListEl.querySelectorAll('[data-connect]').forEach((card) => {
      card.addEventListener('click', (e) => {
        if (e.target.closest('button')) return;
        const srv = sshState.servers.find((s) => s.id === card.getAttribute('data-connect'));
        if (srv) selectOrConnectServer(srv);
      });
    });

    serverListEl.querySelectorAll('[data-edit]').forEach((btn) => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        const srv = sshState.servers.find((s) => s.id === btn.getAttribute('data-edit'));
        if (!srv) return;
        sshState.editingId = srv.id;
        formTitleEl.textContent = 'Edit SSH Server';
        $('sshLabel').value = srv.label || '';
        $('sshHost').value = srv.host || '';
        $('sshPort').value = String(srv.port || 22);
        $('sshUsername').value = srv.username || 'root';
        authTypeEl.value = srv.authType || 'password';
        $('sshPassword').value = srv.password || '';
        $('sshPrivateKey').value = srv.privateKey || '';
        $('sshPassphrase').value = srv.passphrase || '';
        updateAuthVisibility();
        formErrorEl.classList.add('hidden');
        formEl.classList.remove('hidden');
        toggleFormBtn.textContent = 'Close';
      });
    });

    serverListEl.querySelectorAll('[data-del]').forEach((btn) => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        const id = btn.getAttribute('data-del');
        sshState.servers = sshState.servers.filter((s) => s.id !== id);
        sessions.delete(id);
        persistLocalVault();
        if (sshState.activeServerId === id) {
          sshState.activeServerId = null;
          renderConnectionHeader();
          renderTerminal();
          renderAiChat();
        }
        renderServerList();
      });
    });
  }

  function renderTerminal() {
    clearTermBtn.classList.toggle('hidden', sshState.entries.length === 0);
    if (sshState.entries.length === 0) {
      termOutEl.innerHTML =
        '<div class="ssh-term-empty">Select or add a server on the left to connect.<br>You can run commands here directly or ask the AI Assistant on the right to diagnose &amp; recover your server.</div>';
      return;
    }

    termOutEl.innerHTML = sshState.entries
      .map((entry) => {
        if (entry.tofuMismatch) {
          const m = entry.tofuMismatch;
          return `
            <div class="ssh-tofu-alert">
              <div class="ssh-tofu-title">SSH Host Key Changed — Connection Blocked</div>
              <div class="ssh-tofu-sub">This can happen if the server was rebuilt/reinstalled, or during a MITM attack. No password or private key was sent.</div>
              <div class="ssh-tofu-fp notranslate" translate="no">Expected: ${escapeHtml(m.expected)}<br>Received: ${escapeHtml(m.received)}</div>
              <div class="ssh-tofu-actions">
                <button type="button" class="btn btn-subtle" data-trust-tofu="${escapeHtml(entry.id)}">Trust New Key &amp; Reconnect</button>
              </div>
            </div>
          `;
        }
        if (entry.system) {
          return `<div class="ssh-sys-line${entry.error ? ' error' : ''}">${escapeHtml(entry.text)}</div>`;
        }
        const statusHtml = entry.running
          ? '<span class="ssh-exit running">running...</span>'
          : `<span class="ssh-exit ${entry.exitCode === 0 ? 'ok' : 'fail'}">exit ${escapeHtml(entry.exitCode)}</span>`;
        const aiTag = entry.source === 'ai' ? '<span class="ssh-ai-pill">AI</span>' : '';
        return `
          <div class="ssh-entry">
            <div class="ssh-entry-head">
              <div class="ssh-entry-cmd"><span class="ssh-dollar">$</span> ${escapeHtml(entry.command)} ${aiTag}</div>
              <div class="ssh-entry-meta">
                ${statusHtml}
                ${entry.stdout || entry.stderr ? `<button type="button" class="ssh-copy-out" data-copy-entry="${escapeHtml(entry.id)}">Copy</button>` : ''}
              </div>
            </div>
            ${entry.stdout ? `<pre class="ssh-pre">${escapeHtml(entry.stdout)}</pre>` : ''}
            ${entry.stderr ? `<pre class="ssh-pre err">${escapeHtml(entry.stderr)}</pre>` : ''}
          </div>
        `;
      })
      .join('');

    termOutEl.querySelectorAll('[data-trust-tofu]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const entry = sshState.entries.find((e) => e.id === btn.getAttribute('data-trust-tofu'));
        if (!entry?.tofuMismatch) return;
        const srv = getServerById(entry.tofuMismatch.serverId);
        if (!srv) return;
        srv.hostKeyFingerprint = entry.tofuMismatch.received;
        entry.tofuMismatch = null;
        entry.system = true;
        entry.text = `Updated pinned SSH host key: ${srv.hostKeyFingerprint}`;
        persistLocalVault();
        connectToServer(srv, { force: true });
      });
    });

    termOutEl.querySelectorAll('[data-copy-entry]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const entry = sshState.entries.find((e) => e.id === btn.getAttribute('data-copy-entry'));
        if (!entry) return;
        const txt = [entry.stdout, entry.stderr].filter(Boolean).join('\n');
        try {
          await navigator.clipboard.writeText(txt);
          showToast('Output copied');
        } catch {}
      });
    });

    termOutEl.scrollTop = termOutEl.scrollHeight;
  }

  function renderAiChat() {
    if (sshState.aiMessages.length === 0 && !sshState.pendingDanger) {
      aiChatEl.innerHTML = `
        <div class="ssh-ai-welcome">
          <div class="ssh-ai-welcome-title">SSH AI Recovery Assistant</div>
          <p>${
            sshState.aiMode === 'auto'
              ? 'Auto-Pilot runs safe read-only checks automatically and pauses for your approval before any state-changing or destructive command.'
              : 'Manual mode explains what to do and gives you a 1-click Run button for every command.'
          }</p>
          <div class="ssh-ai-samples">
            <button type="button" class="chip" data-ai-sample="Check why my server or Local Relay is offline, plus RAM and disk usage">Check server &amp; relay health</button>
            <button type="button" class="chip" data-ai-sample="Check Docker containers, restart loops, and Nginx config">Debug Docker &amp; Nginx</button>
            <button type="button" class="chip" data-ai-sample="Check Fail2ban bans and firewall rules safely without locking out SSH">Inspect Firewall &amp; Fail2ban</button>
          </div>
        </div>
      `;
      aiChatEl.querySelectorAll('[data-ai-sample]').forEach((b) => {
        b.addEventListener('click', () => {
          aiInputEl.value = b.getAttribute('data-ai-sample') || '';
          aiInputEl.focus();
        });
      });
      return;
    }

    const parts = sshState.aiMessages.map((msg) => {
      if (msg.role === 'user') {
        return `<div class="ssh-msg-user">${escapeHtml(msg.explain)}</div>`;
      }
      if (msg.role === 'error') {
        return `<div class="ssh-msg-err">${escapeHtml(msg.explain)}</div>`;
      }
      const cmdBox = msg.command
        ? `
          <div class="ssh-cmd-card${msg.danger ? ' danger' : ''}">
            <div class="ssh-cmd-head">
              <span class="risk-tag ${msg.danger ? 'risk-warn' : 'risk-safe'}">
                <span class="risk-dot"></span>${msg.danger ? 'Review before running' : 'Suggested command'}
              </span>
              ${
                sshState.sessionInfo
                  ? `<button type="button" class="ssh-run-suggested" data-run-cmd="${escapeHtml(msg.command)}">Run</button>`
                  : ''
              }
            </div>
            <pre class="notranslate" translate="no">${escapeHtml(msg.command)}</pre>
            ${msg.danger && msg.warn ? `<div class="ssh-cmd-warn">${escapeHtml(msg.warn)}</div>` : ''}
          </div>
        `
        : '';
      const fileBox = msg.fileEdit
        ? `
          <div class="ssh-file-card">
            <div class="ssh-cmd-head">
              <span class="risk-tag risk-warn">
                <span class="risk-dot"></span>File edit${msg.fileEdit.sudo ? ' (sudo)' : ''} · Auto-backup
              </span>
              ${
                sshState.sessionInfo && msg.mode !== 'auto'
                  ? `<button type="button" class="ssh-run-suggested" data-write-msg="${escapeHtml(msg.id)}">Write File</button>`
                  : ''
              }
            </div>
            <div class="ssh-file-path notranslate" translate="no">${escapeHtml(msg.fileEdit.path)}</div>
            <textarea class="ssh-file-editor notranslate" translate="no" data-file-editor="${escapeHtml(msg.id)}">${escapeHtml(msg.fileEdit.content)}</textarea>
            ${msg.warn ? `<div class="ssh-cmd-warn">${escapeHtml(msg.warn)}</div>` : ''}
          </div>
        `
        : '';
      const guideBits = [];
      if (msg.usedServerMap) guideBits.push('Server Map');
      if (msg.matchedRunbook?.title) guideBits.push(`Guide: ${msg.matchedRunbook.title}`);
      if (Array.isArray(msg.toolsUsed) && msg.toolsUsed.length > 0) {
        guideBits.push(msg.toolsUsed.join(', '));
      }
      const guideRow = guideBits.length
        ? `<div class="ssh-guide-row notranslate" translate="no">${guideBits
            .map((b) => `<span class="ssh-guide-tag">${escapeHtml(b)}</span>`)
            .join('')}</div>`
        : '';
      return `
        <div class="ssh-msg-ai">
          <div class="ssh-msg-head">
            <span>${msg.isSummary ? 'Auto Summary' : msg.mode === 'auto' && msg.step ? `Auto Step ${msg.step}` : 'AI Assistant'}</span>
            ${msg.done ? '<span class="ssh-done-tag">Done</span>' : ''}
          </div>
          ${guideRow}
          ${msg.explain ? `<div class="ssh-msg-text">${renderAiMarkdown(msg.explain)}</div>` : ''}
          ${cmdBox}
          ${fileBox}
        </div>
      `;
    });

    if (sshState.pendingDanger) {
      const pd = sshState.pendingDanger;
      if (pd.kind === 'file_edit' && pd.fileEdit) {
        parts.push(`
          <div class="ssh-danger-gate">
            <div class="ssh-danger-title">Approve file edit (auto-backup enabled)</div>
            <div class="ssh-file-path notranslate" translate="no">${escapeHtml(pd.fileEdit.path)}${pd.fileEdit.sudo ? ' (sudo)' : ''}</div>
            <textarea id="sshDangerFileEditor" class="ssh-file-editor notranslate" translate="no">${escapeHtml(pd.fileEdit.content)}</textarea>
            ${pd.warn ? `<div class="ssh-cmd-warn">${escapeHtml(pd.warn)}</div>` : ''}
            <div class="ssh-danger-actions">
              <button type="button" id="sshApproveDangerBtn" class="btn btn-primary">Approve &amp; Write File</button>
              <button type="button" id="sshSkipDangerBtn" class="btn btn-subtle">Skip</button>
            </div>
          </div>
        `);
      } else {
        parts.push(`
          <div class="ssh-danger-gate">
            <div class="ssh-danger-title">Auto-Pilot paused for your approval</div>
            <pre class="notranslate" translate="no">${escapeHtml(pd.command)}</pre>
            ${pd.warn ? `<div class="ssh-cmd-warn">${escapeHtml(pd.warn)}</div>` : ''}
            <div class="ssh-danger-actions">
              <button type="button" id="sshApproveDangerBtn" class="btn btn-primary">Approve &amp; Continue</button>
              <button type="button" id="sshSkipDangerBtn" class="btn btn-subtle">Skip</button>
            </div>
          </div>
        `);
      }
    }

    if (sshState.aiBusy) {
      const isAuto = sshState.aiMode === 'auto';
      parts.push(`
        <div class="ssh-ai-working">
          <span class="ssh-working-label">${isAuto ? 'Auto-Pilot working...' : 'Thinking...'}</span>
          <div class="ssh-working-right">
            <span class="ssh-mode-pill ${isAuto ? 'auto' : 'manual'}">${isAuto ? 'Auto Mode' : 'Manual Mode'}</span>
            ${isAuto ? '<button type="button" id="sshStopAutoBtn" class="ssh-mini-btn danger">Stop</button>' : ''}
          </div>
        </div>
      `);
    }

    aiChatEl.innerHTML = parts.join('');

    aiChatEl.querySelectorAll('[data-run-cmd]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const cmd = btn.getAttribute('data-run-cmd');
        if (cmd && !sshState.runningCmd) executeCommand(cmd, { source: 'ai' });
      });
    });

    aiChatEl.querySelectorAll('[data-write-msg]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const msgId = btn.getAttribute('data-write-msg');
        const msg = sshState.aiMessages.find((m) => m.id === msgId);
        if (!msg?.fileEdit || sshState.runningCmd) return;
        const editor = aiChatEl.querySelector(`[data-file-editor="${msgId}"]`);
        const updatedContent = editor ? editor.value : msg.fileEdit.content;
        msg.fileEdit.content = updatedContent;
        await writeRemoteFile({ ...msg.fileEdit, content: updatedContent });
      });
    });

    $('sshApproveDangerBtn')?.addEventListener('click', approveDanger);
    $('sshSkipDangerBtn')?.addEventListener('click', () => {
      sshState.pendingDanger = null;
      renderAiChat();
    });
    $('sshStopAutoBtn')?.addEventListener('click', () => {
      sshState.stopAuto = true;
    });

    aiChatEl.scrollTop = aiChatEl.scrollHeight;
  }

  function selectOrConnectServer(srv) {
    const session = getSession(srv.id);
    sshState.activeServerId = srv.id;
    renderServerList();
    renderConnectionHeader();
    renderTerminal();
    renderAiChat();
    if (session.sessionInfo) {
      termInputEl.focus();
      return;
    }
    connectToServer(srv);
  }

  async function connectToServer(srv, { force = false } = {}) {
    const targetId = srv.id;
    const session = getSession(targetId);
    sshState.activeServerId = targetId;
    if (force) {
      session.sessionInfo = null;
      session.serverMap = null;
    }
    session.pendingDanger = null;
    renderServerList();
    renderConnectionHeader();
    renderAiChat();

    session.entries.push({ id: makeId(), system: true, text: `Connecting to ${srv.username}@${srv.host}:${srv.port}...` });
    renderTerminal();

    try {
      const res = await fetch('/api/ssh/exec', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          action: 'test',
          host: srv.host,
          port: srv.port,
          username: srv.username,
          authType: srv.authType,
          password: srv.password,
          privateKey: srv.privateKey,
          passphrase: srv.passphrase,
          expectedHostKeyFingerprint: srv.hostKeyFingerprint || '',
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.success) {
        if (data.code === 'HOST_KEY_MISMATCH' && data.receivedFingerprint) {
          session.entries.push({
            id: makeId(),
            tofuMismatch: {
              serverId: targetId,
              expected: data.expectedFingerprint || srv.hostKeyFingerprint || '',
              received: data.receivedFingerprint,
            },
          });
          if (sshState.activeServerId === targetId) renderTerminal();
          return;
        }
        const msg =
          data.error ||
          (res.status === 404
            ? 'SSH API not found (HTTP 404). Restart the Emergency Portal server (`npm run dev` in packages/emergency-portal) to load /api/ssh/exec.'
            : `Connection failed (HTTP ${res.status})`);
        session.entries.push({ id: makeId(), system: true, error: true, text: msg });
        if (sshState.activeServerId === targetId) renderTerminal();
        return;
      }
      if (data.hostKeyFingerprint && !srv.hostKeyFingerprint) {
        srv.hostKeyFingerprint = data.hostKeyFingerprint;
        persistLocalVault();
        session.entries.push({
          id: makeId(),
          system: true,
          text: `Pinned SSH host key (TOFU): ${data.hostKeyFingerprint}`,
        });
      }
      session.sessionInfo = data.serverInfo;
      session.serverMap = data.serverMap || null;
      session.entries.push({
        id: makeId(),
        system: true,
        text: `Connected to ${data.serverInfo.user}@${data.serverInfo.hostname} (${data.serverInfo.os}) in ${data.durationMs || 0}ms`,
      });
      if (session.serverMap) {
        const deploys = Array.isArray(session.serverMap.managedDeploys) ? session.serverMap.managedDeploys.length : 0;
        const projs = Array.isArray(session.serverMap.projects) ? session.serverMap.projects.length : 0;
        const svcs = Array.isArray(session.serverMap.swarm?.services) ? session.serverMap.swarm.services.length : 0;
        session.entries.push({
          id: makeId(),
          system: true,
          text: `Loaded ~/.monitor-emergency/server-map.json (${svcs} Swarm services, ${projs} projects, ${deploys} saved deploys) — AI will read this structure first.`,
        });
      }
      renderServerList();
      if (sshState.activeServerId === targetId) {
        renderConnectionHeader();
        renderTerminal();
        renderAiChat();
        termInputEl.focus();
      }
      if (!session.serverMap) {
        scanAndSaveServerMap({ auto: true, serverId: targetId });
      }
    } catch (err) {
      session.entries.push({ id: makeId(), system: true, error: true, text: err?.message || 'Failed to connect.' });
      if (sshState.activeServerId === targetId) renderTerminal();
    }
  }

  async function executeCommand(rawCmd, { source = 'user', cwdOverride = null, serverId = null } = {}) {
    const cmd = String(rawCmd || '').trim();
    const targetId = serverId || sshState.activeServerId;
    const srv = getServerById(targetId);
    if (!cmd || !srv) return null;
    const session = getSession(targetId);

    session.runningCmd = true;
    if (sshState.activeServerId === targetId) termRunBtn.disabled = true;
    if (source === 'user') {
      if (session.cmdHistory[0] !== cmd) session.cmdHistory.unshift(cmd);
      session.cmdHistory = session.cmdHistory.slice(0, 50);
      session.historyIdx = -1;
    }

    const usedCwd = cwdOverride || session.sessionInfo?.cwd || '~';
    const entry = {
      id: makeId(),
      command: cmd,
      cwd: usedCwd,
      source,
      running: true,
      stdout: '',
      stderr: '',
      exitCode: null,
    };
    session.entries.push(entry);
    if (sshState.activeServerId === targetId) renderTerminal();

    try {
      const res = await fetch('/api/ssh/exec', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          action: 'exec',
          host: srv.host,
          port: srv.port,
          username: srv.username,
          authType: srv.authType,
          password: srv.password,
          privateKey: srv.privateKey,
          passphrase: srv.passphrase,
          expectedHostKeyFingerprint: srv.hostKeyFingerprint || '',
          cwd: usedCwd,
          command: cmd,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.success) {
        entry.running = false;
        entry.stderr = data.error || `Command failed (HTTP ${res.status})`;
        entry.exitCode = 1;
      } else {
        entry.running = false;
        entry.stdout = data.stdout || '';
        entry.stderr = data.stderr || '';
        entry.exitCode = data.exitCode ?? 0;
        entry.nextCwd = data.cwd || usedCwd;
        if (data.cwd && session.sessionInfo) {
          session.sessionInfo.cwd = data.cwd;
          if (sshState.activeServerId === targetId) termCwdEl.textContent = data.cwd;
        }
      }
      return entry;
    } catch (err) {
      entry.running = false;
      entry.stderr = err?.message || 'Network error.';
      entry.exitCode = 1;
      return entry;
    } finally {
      session.runningCmd = false;
      if (sshState.activeServerId === targetId) {
        termRunBtn.disabled = !session.sessionInfo;
        renderTerminal();
      }
    }
  }

  async function writeRemoteFile(fileEdit, { cwdOverride = null, serverId = null } = {}) {
    const targetId = serverId || sshState.activeServerId;
    const srv = getServerById(targetId);
    if (!srv || !fileEdit?.path) return null;
    const session = getSession(targetId);
    session.runningCmd = true;
    if (sshState.activeServerId === targetId) termRunBtn.disabled = true;
    const usedCwd = cwdOverride || session.sessionInfo?.cwd || '~';
    const entry = {
      id: makeId(),
      command: `[write_file] ${fileEdit.path}${fileEdit.sudo ? ' (sudo)' : ''}`,
      cwd: usedCwd,
      source: 'ai',
      running: true,
      stdout: '',
      stderr: '',
      exitCode: null,
    };
    session.entries.push(entry);
    if (sshState.activeServerId === targetId) renderTerminal();

    try {
      const res = await fetch('/api/ssh/exec', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          action: 'write_file',
          host: srv.host,
          port: srv.port,
          username: srv.username,
          authType: srv.authType,
          password: srv.password,
          privateKey: srv.privateKey,
          passphrase: srv.passphrase,
          expectedHostKeyFingerprint: srv.hostKeyFingerprint || '',
          cwd: usedCwd,
          path: fileEdit.path,
          content: fileEdit.content,
          sudo: Boolean(fileEdit.sudo),
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.success) {
        entry.running = false;
        entry.stderr = data.error || `Failed to write file (HTTP ${res.status})`;
        entry.exitCode = 1;
      } else {
        entry.running = false;
        const bakNote = data.backupPath ? `\nBackup saved: ${data.backupPath}` : '';
        entry.stdout = `Wrote ${data.path} (${data.bytes} bytes)${bakNote}`;
        entry.exitCode = 0;
        showToast(`Saved ${data.path}`);
      }
      return entry;
    } catch (err) {
      entry.running = false;
      entry.stderr = err?.message || 'Network error while writing file.';
      entry.exitCode = 1;
      return entry;
    } finally {
      session.runningCmd = false;
      if (sshState.activeServerId === targetId) {
        termRunBtn.disabled = !session.sessionInfo;
        renderTerminal();
      }
    }
  }

  async function callAi(promptText, mode, history, cwdOverride, serverId = sshState.activeServerId) {
    const session = getSession(serverId);
    const res = await fetch('/api/ssh/ai', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        prompt: promptText,
        mode,
        allowEdit: sshState.allowEdit,
        username: session.sessionInfo?.user || 'user',
        cwd: cwdOverride || session.sessionInfo?.cwd || '~',
        os: session.sessionInfo?.os || 'Linux',
        terminalTail: getTerminalTail(serverId),
        serverMap: session.serverMap,
        history,
        aiConfig: sshState.aiConfig,
      }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || !data.success) {
      if (data.code === 'MISSING_API_KEY') {
        aiSettingsPanel.classList.remove('hidden');
      }
      throw new Error(data.error || `AI request failed (HTTP ${res.status})`);
    }
    return data;
  }

  async function runAutoLoop({ goal, startStep, initialPrompt, historyAcc, currentCwd, serverId = sshState.activeServerId }) {
    const session = getSession(serverId);
    let step = startStep;
    let promptText = initialPrompt;
    let hist = [...historyAcc];
    let cwd = currentCwd;
    const seenCommands = new Set();
    let finishedCleanly = false;
    let pausedForApproval = false;
    const NOOP_CMD_RE = /^(?:echo\s+(?:check|ok|done|test|ping)|true|:)\s*$/i;

    while (step <= MAX_AUTO_STEPS && !session.stopAuto) {
      const aiRes = await callAi(promptText, 'auto', hist, cwd, serverId);
      const normCmd = String(aiRes.command || '').trim().replace(/\s+/g, ' ');
      const isRedundantCmd = Boolean(normCmd) && (NOOP_CMD_RE.test(normCmd) || seenCommands.has(normCmd));

      if (isRedundantCmd) {
        break;
      }

      session.aiMessages.push({
        id: makeId(),
        role: 'assistant',
        mode: 'auto',
        step,
        command: aiRes.command,
        fileEdit: aiRes.fileEdit || null,
        explain: aiRes.explain,
        warn: aiRes.warn,
        danger: aiRes.danger,
        done: aiRes.done,
        matchedRunbook: aiRes.matchedRunbook || null,
        toolsUsed: aiRes.toolsUsed || [],
        usedServerMap: Boolean(aiRes.usedServerMap),
      });
      if (sshState.activeServerId === serverId) renderAiChat();

      hist = [...hist, { role: 'user', content: promptText }, { role: 'assistant', content: aiRes.raw || aiRes.explain || '' }].slice(-10);

      if ((!aiRes.command && !aiRes.fileEdit) || aiRes.done || !session.sessionInfo) {
        finishedCleanly = true;
        break;
      }

      if (aiRes.fileEdit) {
        pausedForApproval = true;
        session.pendingDanger = {
          kind: 'file_edit',
          fileEdit: aiRes.fileEdit,
          warn: aiRes.warn,
          goal,
          step,
          historyAcc: hist,
          currentCwd: cwd,
        };
        if (sshState.activeServerId === serverId) renderAiChat();
        break;
      }

      if (aiRes.danger) {
        pausedForApproval = true;
        session.pendingDanger = { kind: 'command', command: aiRes.command, warn: aiRes.warn, goal, step, historyAcc: hist, currentCwd: cwd };
        if (sshState.activeServerId === serverId) renderAiChat();
        break;
      }

      seenCommands.add(normCmd);
      const execRes = await executeCommand(aiRes.command, { source: 'ai', cwdOverride: cwd, serverId });
      if (!execRes || session.stopAuto) break;

      cwd = execRes.nextCwd || cwd;
      const out = [execRes.stdout, execRes.stderr ? `STDERR:\n${execRes.stderr}` : ''].filter(Boolean).join('\n').slice(-2400);
      promptText = `[AUTO STEP ${step} RESULT]\nGoal: ${goal}\nCommand: ${aiRes.command}\nExit Code: ${execRes.exitCode}\nOutput:\n${out || '(no output)'}\n\nIf you now have enough information to answer the user, leave <command></command> empty and write a clear summary in <explain> with <done>true</done>. Otherwise run ONE new non-duplicate command.`;
      step += 1;
    }

    if (!finishedCleanly && !pausedForApproval && !session.stopAuto && session.sessionInfo) {
      try {
        const summaryPrompt = `[FINAL SUMMARY REQUIRED]\nGoal: ${goal}\nAuto-Pilot reached its check limit. Do NOT output any <command> or <file_path>. Leave <command></command> empty and <done>true</done>. Summarize clearly in <explain> what you found in the terminal output above, the root cause, and the exact next step the user should take.`;
        const summaryRes = await callAi(summaryPrompt, 'manual', hist, cwd, serverId);
        session.aiMessages.push({
          id: makeId(),
          role: 'assistant',
          mode: 'auto',
          isSummary: true,
          command: '',
          fileEdit: null,
          explain: summaryRes.explain || 'Finished checking the server. Review the terminal output on the left for full details.',
          warn: '',
          danger: false,
          done: true,
          matchedRunbook: summaryRes.matchedRunbook || null,
          toolsUsed: summaryRes.toolsUsed || [],
          usedServerMap: Boolean(summaryRes.usedServerMap),
        });
        if (sshState.activeServerId === serverId) renderAiChat();
      } catch {
        // Non-fatal: prior step outputs remain visible
      }
    }
  }

  async function approveDanger() {
    const targetId = sshState.activeServerId;
    const session = getSession(targetId);
    if (!session.pendingDanger || session.aiBusy) return;
    const pd = session.pendingDanger;
    const editedContent = pd.kind === 'file_edit' ? $('sshDangerFileEditor')?.value : null;
    session.pendingDanger = null;
    session.aiBusy = true;
    session.stopAuto = false;
    if (sshState.activeServerId === targetId) {
      aiSendBtn.disabled = true;
      renderAiChat();
    }

    try {
      if (pd.kind === 'file_edit' && pd.fileEdit) {
        const writeRes = await writeRemoteFile(
          { ...pd.fileEdit, content: editedContent ?? pd.fileEdit.content },
          { cwdOverride: pd.currentCwd, serverId: targetId }
        );
        if (writeRes) {
          const out = [writeRes.stdout, writeRes.stderr ? `STDERR:\n${writeRes.stderr}` : ''].filter(Boolean).join('\n');
          await runAutoLoop({
            goal: pd.goal,
            startStep: pd.step + 1,
            initialPrompt: `[AUTO STEP ${pd.step} FILE WRITE RESULT]\nGoal: ${pd.goal}\nFile: ${pd.fileEdit.path}\nExit Code: ${writeRes.exitCode}\nResult:\n${out || '(done)'}\n\nVerify the change or continue with the next command, or finish with empty <command></command> and <done>true</done>.`,
            historyAcc: pd.historyAcc,
            currentCwd: pd.currentCwd,
            serverId: targetId,
          });
        }
      } else {
        const execRes = await executeCommand(pd.command, { source: 'ai', cwdOverride: pd.currentCwd, serverId: targetId });
        if (execRes) {
          const nextCwd = execRes.nextCwd || pd.currentCwd;
          const out = [execRes.stdout, execRes.stderr ? `STDERR:\n${execRes.stderr}` : ''].filter(Boolean).join('\n').slice(-2400);
          await runAutoLoop({
            goal: pd.goal,
            startStep: pd.step + 1,
            initialPrompt: `[AUTO STEP ${pd.step} APPROVED RESULT]\nGoal: ${pd.goal}\nCommand: ${pd.command}\nExit Code: ${execRes.exitCode}\nOutput:\n${out || '(no output)'}\n\nVerify recovery or finish with empty <command></command> and <done>true</done>.`,
            historyAcc: pd.historyAcc,
            currentCwd: nextCwd,
            serverId: targetId,
          });
        }
      }
    } catch (err) {
      session.aiMessages.push({ id: makeId(), role: 'error', explain: err?.message || 'Auto-Pilot failed.' });
    } finally {
      session.aiBusy = false;
      if (sshState.activeServerId === targetId) {
        aiSendBtn.disabled = false;
        renderAiChat();
      }
    }
  }

  // Form submit: save SSH server in localStorage
  formEl.addEventListener('submit', (e) => {
    e.preventDefault();
    formErrorEl.classList.add('hidden');
    const host = $('sshHost').value.trim();
    const port = Number($('sshPort').value || 22);
    const username = $('sshUsername').value.trim();
    const authType = authTypeEl.value === 'key' ? 'key' : 'password';
    const password = $('sshPassword').value;
    const privateKey = $('sshPrivateKey').value;
    const passphrase = $('sshPassphrase').value;

    const showErr = (msg) => {
      formErrorEl.textContent = msg;
      formErrorEl.classList.remove('hidden');
    };
    if (!host) return showErr('Host / IP is required.');
    if (!username) return showErr('Username is required.');
    if (!Number.isInteger(port) || port < 1 || port > 65535) return showErr('Port must be 1–65535.');
    if (authType === 'password' && !password) return showErr('Password is required.');
    if (authType === 'key' && !privateKey.trim()) return showErr('Private key is required.');

    const prevSrv = sshState.editingId ? getServerById(sshState.editingId) : null;
    const sameEndpoint = prevSrv && prevSrv.host === host && Number(prevSrv.port) === port;
    const rec = {
      id: sshState.editingId || makeId(),
      label: $('sshLabel').value.trim() || `${username}@${host}`,
      host,
      port,
      username,
      authType,
      password: authType === 'password' ? password : '',
      privateKey: authType === 'key' ? privateKey : '',
      passphrase: authType === 'key' ? passphrase : '',
      hostKeyFingerprint: sameEndpoint ? prevSrv.hostKeyFingerprint || '' : '',
    };

    const exists = sshState.servers.some((s) => s.id === rec.id);
    sshState.servers = exists
      ? sshState.servers.map((s) => (s.id === rec.id ? rec : s))
      : [rec, ...sshState.servers];
    persistLocalVault();
    resetForm(false);
    renderServerList();
    connectToServer(rec, { force: true });
  });

  // Terminal submit & history
  termFormEl.addEventListener('submit', (e) => {
    e.preventDefault();
    const cmd = termInputEl.value.trim();
    if (!cmd || sshState.runningCmd || !sshState.sessionInfo) return;
    termInputEl.value = '';
    executeCommand(cmd, { source: 'user' });
  });

  termInputEl.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (!sshState.cmdHistory.length) return;
      sshState.historyIdx = Math.min(sshState.historyIdx + 1, sshState.cmdHistory.length - 1);
      termInputEl.value = sshState.cmdHistory[sshState.historyIdx] || '';
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (sshState.historyIdx <= 0) {
        sshState.historyIdx = -1;
        termInputEl.value = '';
      } else {
        sshState.historyIdx -= 1;
        termInputEl.value = sshState.cmdHistory[sshState.historyIdx] || '';
      }
    }
  });

  quickBarEl.querySelectorAll('[data-quick-cmd]').forEach((btn) => {
    btn.addEventListener('click', () => {
      if (!sshState.runningCmd && sshState.sessionInfo) {
        executeCommand(btn.getAttribute('data-quick-cmd'), { source: 'user' });
      }
    });
  });

  clearTermBtn.addEventListener('click', () => {
    sshState.entries = [];
    renderTerminal();
  });

  async function scanAndSaveServerMap({ auto = false, serverId = null } = {}) {
    const targetServerId = serverId || sshState.activeServerId;
    const srv = getServerById(targetServerId);
    if (!srv) return;
    const session = getSession(targetServerId);
    if (session.scanningMap) return;
    session.scanningMap = true;
    if (sshState.activeServerId === targetServerId && scanMapBtn) {
      scanMapBtn.disabled = true;
      scanMapBtn.textContent = 'Scanning...';
    }
    session.entries.push({
      id: makeId(),
      system: true,
      text: auto
        ? 'No server map found yet — auto-scanning server structure once (read-only, zero secrets)...'
        : 'Scanning server structure (read-only, zero secrets) and saving ~/.monitor-emergency/server-map.json...',
    });
    if (sshState.activeServerId === targetServerId) renderTerminal();
    try {
      const res = await fetch('/api/ssh/exec', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          action: 'scan_map',
          host: srv.host,
          port: srv.port,
          username: srv.username,
          authType: srv.authType,
          password: srv.password,
          privateKey: srv.privateKey,
          passphrase: srv.passphrase,
          expectedHostKeyFingerprint: srv.hostKeyFingerprint || '',
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.success) {
        session.entries.push({ id: makeId(), system: true, error: !auto, text: data.error || `Scan failed (HTTP ${res.status})` });
      } else {
        session.serverMap = data.serverMap;
        const deploys = Array.isArray(data.serverMap?.managedDeploys) ? data.serverMap.managedDeploys.length : 0;
        const projs = Array.isArray(data.serverMap?.projects) ? data.serverMap.projects.length : 0;
        const svcs = Array.isArray(data.serverMap?.swarm?.services) ? data.serverMap.swarm.services.length : 0;
        session.entries.push({
          id: makeId(),
          system: true,
          text: `Saved ${data.path} (${svcs} Swarm services, ${projs} projects, ${deploys} saved deploys) in ${data.durationMs || 0}ms.`,
        });
        if (!auto && sshState.activeServerId === targetServerId) showToast('Saved server-map.json on server');
      }
    } catch (err) {
      session.entries.push({ id: makeId(), system: true, error: !auto, text: err?.message || 'Scan failed.' });
    } finally {
      session.scanningMap = false;
      if (sshState.activeServerId === targetServerId) {
        renderConnectionHeader();
        renderTerminal();
      }
    }
  }
  scanMapBtn?.addEventListener('click', () => scanAndSaveServerMap({ auto: false }));

  disconnectBtn.addEventListener('click', () => {
    const activeSrv = getActiveServer();
    if (activeSrv) closeServerPoolConnection(activeSrv);
    const session = getSession();
    session.sessionInfo = null;
    session.serverMap = null;
    session.pendingDanger = null;
    renderServerList();
    renderConnectionHeader();
    renderAiChat();
  });

  wipeBtn.addEventListener('click', () => {
    closeAllConnectedPools();
    try {
      localStorage.removeItem(LOCAL_VAULT_KEY);
      localStorage.removeItem(LEGACY_SERVERS_KEY);
      localStorage.removeItem(LEGACY_AI_KEY);
    } catch {}
    localVaultSession = null;
    legacyMigration = false;
    hasUnsavedLocalData = false;
    sessions.clear();
    fallbackSession = createSession();
    sshState.servers = [];
    sshState.aiConfig = defaultAiConfig();
    sshState.activeServerId = null;
    hydrateAiInputs();
    renderAllowEditBtn();
    resetForm(true);
    renderVaultLockState();
    renderServerList();
    renderConnectionHeader();
    renderTerminal();
    renderAiChat();
    showToast('Cleared all encrypted SSH & AI data from localStorage');
  });

  // AI mode & settings toggles
  const setAiMode = (mode) => {
    sshState.aiMode = mode;
    aiModeManualBtn.classList.toggle('active', mode === 'manual');
    aiModeAutoBtn.classList.toggle('active', mode === 'auto');
    aiInputEl.placeholder = mode === 'auto' ? 'Describe a recovery goal for Auto-Pilot...' : 'Ask SSH AI Assistant...';
    if (sshState.aiMessages.length === 0) renderAiChat();
  };
  aiModeManualBtn.addEventListener('click', () => setAiMode('manual'));
  aiModeAutoBtn.addEventListener('click', () => setAiMode('auto'));
  aiSettingsToggleBtn.addEventListener('click', () => {
    aiSettingsPanel.classList.toggle('hidden');
  });

  aiFormEl.addEventListener('submit', async (e) => {
    e.preventDefault();
    const targetId = sshState.activeServerId;
    const session = getSession(targetId);
    const text = aiInputEl.value.trim();
    if (!text || session.aiBusy) return;

    aiInputEl.value = '';
    session.pendingDanger = null;
    session.stopAuto = false;
    session.aiMessages.push({ id: makeId(), role: 'user', explain: text });
    session.aiBusy = true;
    aiSendBtn.disabled = true;
    renderAiChat();

    const priorHist = session.aiMessages
      .filter((m) => m.role === 'user' || m.role === 'assistant')
      .slice(-8)
      .map((m) => ({ role: m.role, content: m.explain || m.command || '' }));

    try {
      if (sshState.aiMode === 'auto' && session.sessionInfo) {
        await runAutoLoop({
          goal: text,
          startStep: 1,
          initialPrompt: `[AUTO] Goal: ${text}`,
          historyAcc: priorHist,
          currentCwd: session.sessionInfo.cwd,
          serverId: targetId,
        });
      } else {
        const aiRes = await callAi(text, 'manual', priorHist, session.sessionInfo?.cwd, targetId);
        session.aiMessages.push({
          id: makeId(),
          role: 'assistant',
          mode: 'manual',
          command: aiRes.command,
          fileEdit: aiRes.fileEdit || null,
          explain: aiRes.explain,
          warn: aiRes.warn,
          danger: aiRes.danger,
          done: true,
          matchedRunbook: aiRes.matchedRunbook || null,
          toolsUsed: aiRes.toolsUsed || [],
          usedServerMap: Boolean(aiRes.usedServerMap),
        });
      }
    } catch (err) {
      session.aiMessages.push({ id: makeId(), role: 'error', explain: err?.message || 'AI request failed.' });
    } finally {
      session.aiBusy = false;
      if (sshState.activeServerId === targetId) {
        aiSendBtn.disabled = false;
        renderAiChat();
      }
    }
  });

  // ── Zero-Knowledge Encrypted Vault Import / Export ────────────────────────
  const openImportVaultBtn = $('sshOpenImportVaultBtn');
  const openExportVaultBtn = $('sshOpenExportVaultBtn');
  const vaultModalEl = $('sshVaultModal');
  const closeVaultModalBtn = $('closeSshVaultModalBtn');
  const vaultModalTitleEl = $('sshVaultModalTitle');
  const vaultErrorEl = $('sshVaultError');
  const vaultImportForm = $('sshVaultImportForm');
  const vaultExportForm = $('sshVaultExportForm');
  const vaultFileDropEl = $('sshVaultFileDrop');
  const vaultFileInputEl = $('sshVaultFileInput');
  const vaultFileNameEl = $('sshVaultFileName');
  const vaultImportPassEl = $('sshVaultImportPass');
  const vaultImportAiCheckEl = $('sshVaultImportAiCheck');
  const vaultImportSubmitBtn = $('sshVaultImportSubmitBtn');
  const vaultExportPassEl = $('sshVaultExportPass');
  const vaultExportConfirmEl = $('sshVaultExportConfirm');
  const vaultExportAiCheckEl = $('sshVaultExportAiCheck');
  const vaultExportSubmitBtn = $('sshVaultExportSubmitBtn');
  const vaultPassHintEl = $('sshVaultPassHint');

  let selectedVaultText = '';

  const showVaultError = (msg) => {
    if (!vaultErrorEl) return;
    if (!msg) {
      vaultErrorEl.textContent = '';
      vaultErrorEl.classList.add('hidden');
      return;
    }
    vaultErrorEl.textContent = msg;
    vaultErrorEl.classList.remove('hidden');
  };

  const updatePassHint = () => {
    if (!vaultPassHintEl || !vaultExportPassEl) return;
    const len = vaultExportPassEl.value.length;
    const ok = len >= MIN_PASSPHRASE_LENGTH;
    vaultPassHintEl.textContent = ok
      ? `${len} characters — strong length`
      : `${len} / ${MIN_PASSPHRASE_LENGTH} characters minimum`;
    vaultPassHintEl.classList.toggle('ok', ok);
  };

  const closeVaultModal = () => {
    if (!vaultModalEl) return;
    vaultModalEl.classList.add('hidden');
    selectedVaultText = '';
    showVaultError('');
    if (vaultFileInputEl) vaultFileInputEl.value = '';
    if (vaultFileNameEl) vaultFileNameEl.textContent = 'Choose .monvault.json file...';
    vaultFileDropEl?.classList.remove('selected');
    if (vaultImportPassEl) {
      vaultImportPassEl.value = '';
      vaultImportPassEl.type = 'password';
    }
    if (vaultExportPassEl) {
      vaultExportPassEl.value = '';
      vaultExportPassEl.type = 'password';
    }
    if (vaultExportConfirmEl) vaultExportConfirmEl.value = '';
    vaultModalEl.querySelectorAll('[data-toggle-pw]').forEach((b) => {
      b.textContent = 'Show';
    });
    updatePassHint();
  };

  const openVaultModal = (mode) => {
    if (!vaultModalEl) return;
    closeVaultModal();
    const isExport = mode === 'export';
    if (isExport && sshState.servers.length === 0) {
      showToast('Add at least one SSH server before exporting a vault');
      return;
    }
    if (vaultModalTitleEl) {
      vaultModalTitleEl.textContent = isExport ? 'Export Encrypted Vault' : 'Import Encrypted Vault';
    }
    vaultImportForm?.classList.toggle('hidden', isExport);
    vaultExportForm?.classList.toggle('hidden', !isExport);
    vaultModalEl.classList.remove('hidden');
    if (isExport) {
      vaultExportPassEl?.focus();
    } else {
      vaultImportPassEl?.focus();
    }
  };

  openImportVaultBtn?.addEventListener('click', () => openVaultModal('import'));
  openExportVaultBtn?.addEventListener('click', () => openVaultModal('export'));
  closeVaultModalBtn?.addEventListener('click', closeVaultModal);
  vaultModalEl?.addEventListener('click', (e) => {
    if (e.target === vaultModalEl) closeVaultModal();
  });
  window.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && vaultModalEl && !vaultModalEl.classList.contains('hidden')) {
      closeVaultModal();
    }
  });

  vaultModalEl?.querySelectorAll('[data-toggle-pw]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = $(btn.getAttribute('data-toggle-pw'));
      if (!target) return;
      const reveal = target.type === 'password';
      target.type = reveal ? 'text' : 'password';
      btn.textContent = reveal ? 'Hide' : 'Show';
    });
  });

  vaultExportPassEl?.addEventListener('input', updatePassHint);

  vaultFileInputEl?.addEventListener('change', (e) => {
    const file = e.target.files?.[0];
    showVaultError('');
    if (!file) {
      selectedVaultText = '';
      if (vaultFileNameEl) vaultFileNameEl.textContent = 'Choose .monvault.json file...';
      vaultFileDropEl?.classList.remove('selected');
      return;
    }
    const reader = new FileReader();
    reader.onload = (evt) => {
      selectedVaultText = String(evt.target?.result || '');
      if (vaultFileNameEl) vaultFileNameEl.textContent = file.name;
      vaultFileDropEl?.classList.add('selected');
      vaultImportPassEl?.focus();
    };
    reader.onerror = () => {
      selectedVaultText = '';
      showVaultError('Could not read the selected vault file.');
    };
    reader.readAsText(file);
  });

  vaultImportForm?.addEventListener('submit', async (e) => {
    e.preventDefault();
    showVaultError('');
    if (!selectedVaultText) {
      return showVaultError('Select a .monvault.json vault file first.');
    }
    const passphrase = vaultImportPassEl?.value || '';
    if (!passphrase) {
      return showVaultError('Enter your vault passphrase.');
    }

    const origLabel = vaultImportSubmitBtn.textContent;
    vaultImportSubmitBtn.disabled = true;
    vaultImportSubmitBtn.textContent = 'Decrypting...';
    try {
      const decrypted = await decryptEmergencyVault(selectedVaultText, passphrase);
      const incoming = normalizeImportedServers(decrypted.servers, makeId);
      if (incoming.length === 0) {
        return showVaultError('This vault decrypted cleanly but contains 0 valid SSH servers.');
      }

      const modeRadio = vaultImportForm.querySelector('input[name="sshVaultImportMode"]:checked');
      const importMode = modeRadio?.value === 'replace' ? 'replace' : 'merge';
      if (isVaultLocked() && importMode === 'merge') {
        return showVaultError('Unlock your local vault first to merge, or select "Replace all saved servers".');
      }

      let added = 0;
      let updated = 0;

      if (importMode === 'replace') {
        sshState.servers = incoming;
        sessions.clear();
        sshState.activeServerId = null;
        added = incoming.length;
      } else {
        const keyOf = (s) => `${String(s.username || '').toLowerCase()}@${String(s.host || '').toLowerCase()}:${Number(s.port) || 22}`;
        const nextList = [...sshState.servers];
        const indexByKey = new Map(nextList.map((s, idx) => [keyOf(s), idx]));

        for (const srv of incoming) {
          const k = keyOf(srv);
          if (indexByKey.has(k)) {
            const idx = indexByKey.get(k);
            nextList[idx] = { ...srv, id: nextList[idx].id };
            updated += 1;
          } else {
            nextList.unshift(srv);
            indexByKey.set(k, 0);
            for (let i = 0; i < nextList.length; i += 1) indexByKey.set(keyOf(nextList[i]), i);
            added += 1;
          }
        }
        sshState.servers = nextList;
      }

      let aiImported = false;
      if (vaultImportAiCheckEl?.checked && decrypted.aiConfig && (decrypted.aiConfig.apiKey || decrypted.aiConfig.baseUrl || decrypted.aiConfig.model)) {
        sshState.aiConfig = {
          apiKey: String(decrypted.aiConfig.apiKey || ''),
          baseUrl: String(decrypted.aiConfig.baseUrl || ''),
          model: String(decrypted.aiConfig.model || ''),
          allowEdit: decrypted.aiConfig.allowEdit !== false,
        };
        hydrateAiInputs();
        renderAllowEditBtn();
        aiImported = true;
      }

      // Reuse the vault passphrase to encrypt localStorage (AES-256-GCM) if not already unlocked
      if (!localVaultSession) {
        localVaultSession = await createLocalVaultSession(passphrase, { minLength: 1 });
      }
      await persistLocalVault();

      resetForm(false);
      renderVaultLockState();
      renderServerList();
      renderConnectionHeader();
      renderTerminal();
      renderAiChat();
      closeVaultModal();

      const summary = importMode === 'replace'
        ? `Replaced with ${added} SSH server${added === 1 ? '' : 's'}`
        : `Imported vault: ${added} added${updated ? `, ${updated} updated` : ''}`;
      showToast(aiImported ? `${summary} + AI config` : summary);
    } catch (err) {
      showVaultError(err?.message || 'Failed to decrypt vault.');
    } finally {
      vaultImportSubmitBtn.disabled = false;
      vaultImportSubmitBtn.textContent = origLabel;
    }
  });

  vaultExportForm?.addEventListener('submit', async (e) => {
    e.preventDefault();
    showVaultError('');
    const passphrase = vaultExportPassEl?.value || '';
    const confirmPass = vaultExportConfirmEl?.value || '';
    if (passphrase.length < MIN_PASSPHRASE_LENGTH) {
      return showVaultError(`Passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters.`);
    }
    if (passphrase !== confirmPass) {
      return showVaultError('Passphrases do not match.');
    }

    const origLabel = vaultExportSubmitBtn.textContent;
    vaultExportSubmitBtn.disabled = true;
    vaultExportSubmitBtn.textContent = 'Encrypting...';
    try {
      const includeAi = Boolean(vaultExportAiCheckEl?.checked);
      const vault = await encryptEmergencyVault(
        {
          servers: sshState.servers,
          aiConfig: includeAi ? sshState.aiConfig : null,
        },
        passphrase
      );
      const blob = new Blob([JSON.stringify(vault, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `monitor-emergency-vault-${new Date().toISOString().slice(0, 10)}.monvault.json`;
      link.click();
      URL.revokeObjectURL(url);
      closeVaultModal();
      showToast(`Encrypted & downloaded ${sshState.servers.length} SSH server${sshState.servers.length === 1 ? '' : 's'}`);
    } catch (err) {
      showVaultError(err?.message || 'Failed to encrypt vault.');
    } finally {
      vaultExportSubmitBtn.disabled = false;
      vaultExportSubmitBtn.textContent = origLabel;
    }
  });

  // Initial render
  renderVaultLockState();
  if (!isVaultLocked() && sshState.servers.length === 0) resetForm(true);
  renderServerList();
  renderConnectionHeader();
  renderTerminal();
  renderAiChat();
}
