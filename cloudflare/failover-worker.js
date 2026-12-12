const FAIL_STATUSES = new Set([502, 503, 504, 520, 521, 522, 523, 524, 525, 526]);
const BYPASS_PREFIXES = ['/api/', '/_next/', '/agent-ws', '/relay-ws'];

function shouldBypass(url, request) {
  if (request.headers.get('upgrade')?.toLowerCase() === 'websocket') return true;
  if (request.method !== 'GET' && request.method !== 'HEAD') return true;
  const path = url.pathname || '/';
  if (BYPASS_PREFIXES.some((p) => path.startsWith(p))) return true;
  const accept = (request.headers.get('accept') || '').toLowerCase();
  return !accept.includes('text/html');
}

function redirectToEmergency(emergencyUrl, reason) {
  let target = emergencyUrl;
  try {
    const u = new URL(emergencyUrl);
    if (reason) u.searchParams.set('reason', String(reason));
    target = u.toString();
  } catch {}

  return new Response(null, {
    status: 302,
    headers: {
      Location: target,
      'Cache-Control': 'no-store, no-cache, must-revalidate',
      'X-Emergency-Failover': String(reason || 'origin-down'),
    },
  });
}

export default {
  async fetch(request, env) {
    const emergencyUrl = String(env?.EMERGENCY_URL || 'https://emergency.eaqdragon.com').trim();
    const timeoutMs = Math.max(2000, Number(env?.ORIGIN_TIMEOUT_MS || 8000));
    const reqUrl = new URL(request.url);

    try {
      if (new URL(emergencyUrl).origin === reqUrl.origin) return fetch(request);
    } catch {
      return fetch(request);
    }

    if (shouldBypass(reqUrl, request)) return fetch(request);

    try {
      const response = await fetch(request, { signal: AbortSignal.timeout(timeoutMs) });
      if (FAIL_STATUSES.has(response.status)) {
        return redirectToEmergency(emergencyUrl, `http-${response.status}`);
      }
      return response;
    } catch (err) {
      const reason = err?.name === 'TimeoutError' ? 'origin-timeout' : 'origin-unreachable';
      return redirectToEmergency(emergencyUrl, reason);
    }
  },
};
