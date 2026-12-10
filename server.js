// Calculator-fronted web proxy. No dependencies; needs Node 18+.
// Run:  PASSCODE=2468 node server.js   (then open http://localhost:3000)

const http = require('http');
const dns = require('dns').promises;
const net = require('net');
const fs = require('fs');
const path = require('path');

const PORT = process.env.PORT || 3000;
const PASSCODE = String(process.env.PASSCODE || '2468');
const MAX_BYTES = 25 * 1024 * 1024;

function send(res, code, body, type = 'text/plain') {
  res.writeHead(code, { 'content-type': type });
  res.end(body);
}

function getCookie(req, name) {
  const m = (req.headers.cookie || '').match(new RegExp('(?:^|; )' + name + '=([^;]*)'));
  return m ? decodeURIComponent(m[1]) : null;
}

// Block requests to private/internal addresses so the proxy can't be used to probe your network.
function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return a === 0 || a === 10 || a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127);
  }
  const l = ip.toLowerCase();
  return l === '::1' || l === '::' || l.startsWith('fc') || l.startsWith('fd') ||
    l.startsWith('fe80') || l.startsWith('::ffff:');
}

const toProxy = (abs) => '/go?u=' + encodeURIComponent(abs);

function rewriteHtml(html, base) {
  return html
    .replace(/\s(integrity|nonce)=("[^"]*"|'[^']*')/gi, '')
    .replace(/(\s(?:href|src|action|poster)=)("([^"]*)"|'([^']*)')/gi, (m, attr, q, d, s) => {
      const val = (d !== undefined ? d : s).trim();
      if (!val || /^(#|data:|javascript:|mailto:|tel:|blob:)/i.test(val)) return m;
      try {
        return attr + '"' + toProxy(new URL(val, base).href) + '"';
      } catch {
        return m;
      }
    });
}

async function proxy(req, res, u) {
  let target;
  try { target = new URL(u); } catch { return send(res, 400, 'Bad URL'); }
  if (!/^https?:$/.test(target.protocol)) return send(res, 400, 'Bad URL');

  const addrs = await dns.lookup(target.hostname, { all: true }).catch(() => null);
  if (!addrs || addrs.some((a) => isPrivateIp(a.address))) return send(res, 403, 'Blocked');

  let r;
  try {
    r = await fetch(target, {
      redirect: 'manual',
      signal: AbortSignal.timeout(20000),
      headers: {
        'user-agent': req.headers['user-agent'] || 'Mozilla/5.0',
        accept: req.headers.accept || '*/*',
        'accept-language': req.headers['accept-language'] || 'en',
      },
    });
  } catch {
    return send(res, 502, 'Could not reach that site');
  }

  if (r.status >= 300 && r.status < 400 && r.headers.get('location')) {
    const next = new URL(r.headers.get('location'), target).href;
    res.writeHead(302, { location: toProxy(next) });
    return res.end();
  }

  const len = Number(r.headers.get('content-length') || 0);
  if (len > MAX_BYTES) return send(res, 413, 'Too large');

  const type = r.headers.get('content-type') || 'application/octet-stream';
  const buf = Buffer.from(await r.arrayBuffer());
  if (buf.length > MAX_BYTES) return send(res, 413, 'Too large');

  // Drop CSP / frame restrictions so pages can render inside the panel.
  const headers = { 'content-type': type };
  if (/text\/html/i.test(type)) {
    const html = rewriteHtml(buf.toString('utf8'), target.href);
    res.writeHead(r.status, headers);
    return res.end(html);
  }
  res.writeHead(r.status, headers);
  res.end(buf);
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');

  if (url.pathname === '/') {
    return send(res, 200, fs.readFileSync(path.join(__dirname, 'index.html')), 'text/html');
  }

  if (url.pathname === '/unlock') {
    if (url.searchParams.get('c') === PASSCODE) {
      res.writeHead(200, {
        'content-type': 'text/plain',
        'set-cookie': 'pk=' + encodeURIComponent(PASSCODE) + '; HttpOnly; SameSite=Strict; Path=/',
      });
      return res.end('ok');
    }
    return send(res, 401, 'no');
  }

  if (url.pathname === '/go') {
    if (getCookie(req, 'pk') !== PASSCODE) return send(res, 404, 'Not found');
    try {
      return await proxy(req, res, url.searchParams.get('u') || '');
    } catch {
      return send(res, 500, 'Error');
    }
  }

  send(res, 404, 'Not found');
});

server.listen(PORT, () => console.log('Calculator running on http://localhost:' + PORT));
