export async function onRequestPost(context) {
  const { request, env } = context;
  const rawBase = String(env?.SSH_BACKEND_URL || '').trim().replace(/\/+$/, '');
  if (!rawBase || !/^https?:\/\//i.test(rawBase)) {
    return Response.json(
      { error: 'SSH backend not configured. Set SSH_BACKEND_URL in Cloudflare Pages -> Settings -> Variables and Secrets.' },
      { status: 503, headers: { 'Cache-Control': 'no-store' } }
    );
  }
  const bodyText = await request.text().catch(() => '');
  const clientIp = request.headers.get('CF-Connecting-IP') || request.headers.get('X-Forwarded-For') || '';
  try {
    const upstream = await fetch(`${rawBase}/api/ssh/exec`, {
      method: 'POST',
      signal: AbortSignal.timeout(55_000),
      headers: {
        'Content-Type': 'application/json',
        ...(clientIp ? { 'X-Forwarded-For': clientIp } : {}),
      },
      body: bodyText,
    });
    return new Response(await upstream.text(), {
      status: upstream.status,
      headers: {
        'Content-Type': upstream.headers.get('Content-Type') || 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
      },
    });
  } catch (err) {
    return Response.json(
      {
        error: err?.name === 'TimeoutError'
          ? 'SSH backend timed out (if Render free tier was sleeping, wait ~20s and retry Connect).'
          : `Could not reach SSH backend (${err?.message || 'network error'}).`,
      },
      { status: 502, headers: { 'Cache-Control': 'no-store' } }
    );
  }
}
