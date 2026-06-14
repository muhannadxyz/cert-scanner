const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const url = require('url');

const PORT = 3000;

const MIME_TYPES = {
  '.html': 'text/html',
  '.js': 'application/javascript',
  '.css': 'text/css'
};

// Matches real domain names only (e.g. example.com, sub.example.co.uk)
const DOMAIN_REGEX = /^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/;

const CRTSH_TIMEOUT_MS = 15000;
const CRTSH_MAX_ATTEMPTS = 3;
const CRTSH_RETRY_DELAY_MS = 2000;

function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

// crt.sh frequently times out or returns 5xx under load, so retry a few times
// with a short delay before giving up.
function fetchFromCrtsh(crtshUrl, attempt = 1) {
  return new Promise((resolve, reject) => {
    const req = https.get(crtshUrl, (apiRes) => {
      let data = '';
      apiRes.on('data', chunk => { data += chunk; });
      apiRes.on('end', () => resolve({ statusCode: apiRes.statusCode, data }));
    });

    req.setTimeout(CRTSH_TIMEOUT_MS, () => req.destroy(new Error('crt.sh request timed out')));
    req.on('error', reject);
  }).catch(async (err) => {
    if (attempt >= CRTSH_MAX_ATTEMPTS) throw err;
    await sleep(CRTSH_RETRY_DELAY_MS);
    return fetchFromCrtsh(crtshUrl, attempt + 1);
  }).then(async (result) => {
    if (result.statusCode !== 200 && attempt < CRTSH_MAX_ATTEMPTS) {
      await sleep(CRTSH_RETRY_DELAY_MS);
      return fetchFromCrtsh(crtshUrl, attempt + 1);
    }
    return result;
  });
}

// Fallback CT log search when crt.sh is unavailable: SSLMate's free CertSpotter API.
function fetchFromCertSpotter(domain) {
  const certspotterUrl = `https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(domain)}&include_subdomains=true&expand=dns_names&expand=issuer`;

  return new Promise((resolve, reject) => {
    const req = https.get(certspotterUrl, { headers: { 'User-Agent': 'cert-risk-scanner' } }, (apiRes) => {
      let data = '';
      apiRes.on('data', chunk => { data += chunk; });
      apiRes.on('end', () => resolve({ statusCode: apiRes.statusCode, data }));
    });

    req.setTimeout(CRTSH_TIMEOUT_MS, () => req.destroy(new Error('CertSpotter request timed out')));
    req.on('error', reject);
  });
}

// Reshape CertSpotter's issuance objects into the crt.sh fields the frontend expects
function certspotterToCrtshShape(issuances, domain) {
  return issuances.map(item => {
    const names = item.dns_names || [];
    const commonName = names.find(n => n.toLowerCase() === domain || n.toLowerCase() === `www.${domain}`) || names[0] || domain;

    return {
      common_name: commonName,
      name_value: names.join('\n'),
      not_before: item.not_before,
      not_after: item.not_after,
      issuer_name: (item.issuer && item.issuer.name) || 'Unknown'
    };
  });
}

const server = http.createServer((req, res) => {
  const parsedUrl = url.parse(req.url, true);

  if (parsedUrl.pathname === '/api/cert') {
    const domain = (parsedUrl.query.domain || '').toLowerCase();
    if (!domain) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Missing domain parameter' }));
      return;
    }

    if (!DOMAIN_REGEX.test(domain)) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Invalid domain name' }));
      return;
    }

    const crtshUrl = `https://crt.sh/?q=${encodeURIComponent(domain)}&output=json`;

    fetchFromCrtsh(crtshUrl).then(({ statusCode, data }) => {
      if (statusCode !== 200) {
        throw new Error(`crt.sh returned status ${statusCode}`);
      }
      res.writeHead(200, { 'Content-Type': 'application/json', 'X-Cert-Source': 'crt.sh' });
      res.end(data);
    }).catch((crtshErr) => {
      fetchFromCertSpotter(domain).then(({ statusCode, data }) => {
        if (statusCode !== 200) {
          throw new Error(`CertSpotter returned status ${statusCode}`);
        }
        const transformed = certspotterToCrtshShape(JSON.parse(data), domain);
        res.writeHead(200, { 'Content-Type': 'application/json', 'X-Cert-Source': 'certspotter' });
        res.end(JSON.stringify(transformed));
      }).catch((certspotterErr) => {
        res.writeHead(502, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          error: `crt.sh failed (${crtshErr.message}) and CertSpotter fallback also failed (${certspotterErr.message})`
        }));
      });
    });
    return;
  }

  let filePath = parsedUrl.pathname === '/' ? '/index.html' : parsedUrl.pathname;
  filePath = path.join(__dirname, filePath);

  fs.readFile(filePath, (err, content) => {
    if (err) {
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end('Not found');
      return;
    }
    const contentType = MIME_TYPES[path.extname(filePath)] || 'text/plain';
    res.writeHead(200, { 'Content-Type': contentType });
    res.end(content);
  });
});

server.listen(PORT, () => {
  console.log(`Certificate Risk Scanner running at http://localhost:${PORT}`);
});
