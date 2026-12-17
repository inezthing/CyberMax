const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');

const root = __dirname;
const apiKey = process.env.GOOGLE_SAFE_BROWSING_API_KEY || '';
const mime = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
};

function heuristicFindings(value) {
  const url = new URL(value);
  const host = url.hostname.toLowerCase();
  const reasons = [];
  if (url.protocol !== 'https:') reasons.push('Koneksi tidak menggunakan HTTPS.');
  if (/\b(login|verify|account|secure|wallet|update|signin|password|banking)\b/i.test(value)) {
    reasons.push('URL memuat kata yang sering dipakai dalam umpan phishing.');
  }
  if (value.includes('@')) reasons.push('URL menggunakan karakter @ yang dapat menyamarkan alamat tujuan.');
  if (host.split('.').length > 4) reasons.push('Subdomain bertingkat dapat menyamarkan domain tujuan.');
  if (host.startsWith('xn--') || host.includes('.xn--')) {
    reasons.push('Domain menggunakan karakter internasional yang dapat menyerupai karakter lain.');
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) reasons.push('Alamat tujuan berupa IP, bukan nama domain.');
  if ((url.pathname + url.search).length > 120) reasons.push('URL memiliki path atau parameter yang sangat panjang.');
  return reasons;
}

async function checkGoogleSafeBrowsing(value) {
  const endpoint = new URL('https://safebrowsing.googleapis.com/v5/urls:search');
  endpoint.searchParams.set('key', apiKey);
  endpoint.searchParams.append('urls', value);
  endpoint.searchParams.set('alt', 'json');

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  try {
    const response = await fetch(endpoint, { signal: controller.signal });
    if (!response.ok) throw new Error(`Safe Browsing returned HTTP ${response.status}`);
    return (await response.json()).threats || [];
  } finally {
    clearTimeout(timer);
  }
}

function sendJson(res, status, value) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(value));
}

const server = http.createServer(async (req, res) => {
  if (req.method === 'POST' && req.url === '/api/scan') {
    let value;
    try {
      let body = '';
      for await (const chunk of req) body += chunk;
      value = JSON.parse(body).url;
      const parsed = new URL(value);
      if (!['http:', 'https:'].includes(parsed.protocol)) throw new Error('Invalid URL scheme');
    } catch {
      sendJson(res, 400, { error: 'URL tidak valid.' });
      return;
    }

    const reasons = heuristicFindings(value);
    let threats = [];
    let source = 'local_heuristic';
    if (apiKey) {
      try {
        threats = await checkGoogleSafeBrowsing(value);
        source = 'google_safe_browsing';
      } catch {
        sendJson(res, 502, { error: 'Google Safe Browsing tidak dapat dihubungi. Tidak ada hasil aman yang bisa dipastikan.' });
        return;
      }
    }

    if (threats.length) reasons.unshift('Google Safe Browsing menandai URL ini sebagai ancaman.');
    if (!reasons.length && !threats.length) reasons.push('Tidak ditemukan indikasi ancaman pada sumber pemeriksaan.');
    const status = threats.length ? 'Malicious' : reasons.some(reason => !reason.startsWith('Tidak ditemukan indikasi')) ? 'Suspicious' : 'Safe';
    const confidence = threats.length ? '99%' : status === 'Suspicious' ? '65%' : apiKey ? '80%' : '—';
    sendJson(res, 200, { url: value, status, confidence, reasons, source });
    return;
  }

  const pathname = decodeURIComponent(new URL(req.url, 'http://localhost').pathname);
  const relative = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
  const file = path.resolve(root, relative);
  if (!file.startsWith(root + path.sep)) { res.writeHead(403).end(); return; }
  fs.readFile(file, (error, data) => {
    if (error) { res.writeHead(404).end('Not found'); return; }
    res.writeHead(200, { 'Content-Type': mime[path.extname(file)] || 'application/octet-stream', 'Cache-Control': 'no-store' });
    res.end(data);
  });
});

server.listen(8000, '127.0.0.1', () => {
  console.log(`CyberMaxxing ready at http://127.0.0.1:8000 (${apiKey ? 'Google Safe Browsing v5 on' : 'local heuristic only'})`);
});
