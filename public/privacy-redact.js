/**
 * Shared client + server privacy redactor for the Monitor Emergency Portal.
 *
 * Strips secrets, private keys, connection URIs, Bearer/API tokens, secret env
 * assignments, non-loopback IPv4/IPv6 addresses, emails, and long opaque tokens
 * before any text leaves the browser or reaches an external LLM.
 */

const RULES = [
  {
    label: 'private_key',
    re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    replace: '[REDACTED_PRIVATE_KEY]',
  },
  {
    label: 'connection_uri',
    re: /\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|mariadb|redis|rediss|amqp|amqps):\/\/[^\s"'<>]+/gi,
    replace: '[REDACTED_CONN_URI]',
  },
  {
    label: 'bearer_token',
    re: /\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/gi,
    replace: '[REDACTED_AUTH_HEADER]',
  },
  {
    label: 'provider_key',
    re: /\b(?:sk-(?:ant-|or-|proj-|live-|test-)?[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|gsk_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{20,}|xox[baprs]-[A-Za-z0-9-]{16,}|AKIA[0-9A-Z]{16})\b/g,
    replace: '[REDACTED_API_KEY]',
  },
  {
    label: 'env_secret',
    re: /\b([A-Z0-9_]*(?:PASSWORD|PASSWD|PASS|SECRET|TOKEN|API_KEY|APIKEY|PRIVATE_KEY|JWT|COOKIE|AUTH_KEY|MONGODB_URI|MONGO_URI|DATABASE_URL|ENCRYPTION_KEY|MASTER_KEY|CLIENT_SECRET)[A-Z0-9_]*)\s*([:=])\s*(?:"[^"\n]*"|'[^'\n]*'|[^\s,;\n]+)/gi,
    replace: '$1$2[REDACTED]',
  },
  {
    label: 'email',
    re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    replace: '[REDACTED_EMAIL]',
  },
  {
    label: 'ipv4',
    re: /\b(?!127\.0\.0\.1\b|0\.0\.0\.0\b)(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?::\d{1,5})?\b/g,
    replace: '[REDACTED_IP]',
  },
  {
    label: 'ipv6',
    re: /\b(?:[0-9a-f]{1,4}:){3,7}[0-9a-f]{1,4}\b/gi,
    replace: '[REDACTED_IP]',
  },
  {
    label: 'url',
    re: /\bhttps?:\/\/(?!(?:localhost|127\.0\.0\.1)\b)[^\s"'<>]+/gi,
    replace: '[REDACTED_URL]',
  },
  {
    label: 'long_token',
    re: /\b[A-Za-z0-9_-]{40,}\b/g,
    replace: '[REDACTED_TOKEN]',
  },
];

export function redactSensitiveText(input, maxLen = 12_000) {
  let text = String(input || '').slice(0, maxLen);
  const counts = {};
  let total = 0;

  for (const rule of RULES) {
    text = text.replace(rule.re, (...args) => {
      counts[rule.label] = (counts[rule.label] || 0) + 1;
      total += 1;
      if (typeof rule.replace === 'string' && rule.replace.includes('$1')) {
        return rule.replace.replace('$1', args[1] || '').replace('$2', args[2] || '=');
      }
      return rule.replace;
    });
  }

  return {
    redactedText: text,
    redactionCount: total,
    counts,
  };
}

/**
 * Zero-PII, read-only SSH snapshot command.
 * Never reads .env, config files, hostnames, public IPs, or docker inspect env blocks.
 */
export const SAFE_SSH_SNAPSHOT_CMD = [
  'echo "# My Server Sitemap (Read-Only, Zero-PII)"',
  'echo "Generated: $(date -u +%Y-%m-%dT%H:%M:%SZ)"',
  'echo "## Disk & Memory"',
  'df -h / | tail -n 1; free -h | awk "NR<=2"',
  'echo "## Docker Containers (Name | Image | Status)"',
  'docker ps -a --format "{{.Names}} | {{.Image}} | {{.Status}}" 2>/dev/null || echo "docker: not installed or inaccessible"',
  'echo "## Docker Swarm Services"',
  'docker service ls --format "{{.Name}} | {{.Replicas}} | {{.Image}}" 2>/dev/null || echo "swarm: inactive"',
  'echo "## Core Services"',
  'for s in docker nginx mongod postgresql mysql mariadb redis-server fail2ban monitor-blocklist-restore.service monitor-docker-firewall-hook.service hermes-gateway openbot.service zeroclaw; do systemctl is-active "$s" >/dev/null 2>&1 && echo "$s: active"; done',
  'echo "## Tmux Sessions"',
  'tmux ls -F "#{session_name}" 2>/dev/null || echo "none"',
  'echo "## Installed AI Agents & Backup Counts"',
  'for a in hermes openclaw nanobot zeroclaw openbot; do [ -d "$HOME/.$a" ] && echo "$a: installed (backups: $(ls "$HOME/.$a/backups" 2>/dev/null | wc -l | tr -d " "))"; done',
].join(' && ');
