export default async function handler(req, res) {
  const WORKER_ORIGIN = process.env.WORKER_ORIGIN || 'https://thelastvpn.svorob-4vladislav.workers.dev';
  const targetUrl = WORKER_ORIGIN + (req.url || '/');

  const fwdHeaders = {
    'User-Agent': req.headers['user-agent'] || 'Happ/3.2.0',
  };
  for (const h of ['x-hwid', 'hwid', 'x-device-os', 'x-device-model', 'x-telegram-init-data', 'content-type', 'accept', 'accept-language']) {
    if (req.headers[h]) fwdHeaders[h] = req.headers[h];
  }

  try {
    const method = (req.method || 'GET').toUpperCase();
    const init = { method, headers: fwdHeaders, redirect: 'follow' };
    if (method !== 'GET' && method !== 'HEAD' && req.body != null) {
      init.body = typeof req.body === 'string' ? req.body : JSON.stringify(req.body);
    }
    const upstream = await fetch(targetUrl, init);

    const passHeaders = [
      'content-type', 'subscription-userinfo', 'x-traffic-remaining-gb',
      'profile-title', 'profile-update-interval', 'support-url',
      'profile-web-page-url', 'announce', 'routing', 'cache-control'
    ];
    for (const h of passHeaders) {
      const val = upstream.headers.get(h);
      if (val) res.setHeader(h, val);
    }
    res.setHeader('Access-Control-Allow-Origin', '*');
    const buf = Buffer.from(await upstream.arrayBuffer());
    res.status(upstream.status).send(buf);
  } catch {
    res.status(502).send('Upstream error');
  }
}
