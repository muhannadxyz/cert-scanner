// Matches real domain names only (e.g. example.com, sub.example.co.uk)
const DOMAIN_REGEX = /^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/;

const CRTSH_TIMEOUT_MS = 15000;
const CRTSH_MAX_ATTEMPTS = 3;
const CRTSH_RETRY_DELAY_MS = 2000;

function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

function fetchWithTimeout(url, options = {}, timeoutMs = CRTSH_TIMEOUT_MS) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  return fetch(url, { ...options, signal: controller.signal }).finally(() => clearTimeout(timer));
}

// crt.sh frequently times out or returns 5xx under load, so retry a few times
// with a short delay before giving up.
async function fetchFromCrtsh(crtshUrl) {
  let lastErr;
  for (let attempt = 1; attempt <= CRTSH_MAX_ATTEMPTS; attempt++) {
    try {
      const res = await fetchWithTimeout(crtshUrl);
      const data = await res.text();
      if (res.status === 200) {
        return { statusCode: res.status, data };
      }
      lastErr = new Error(`crt.sh returned status ${res.status}`);
    } catch (err) {
      lastErr = err;
    }
    if (attempt < CRTSH_MAX_ATTEMPTS) await sleep(CRTSH_RETRY_DELAY_MS);
  }
  throw lastErr;
}

// Fallback CT log search when crt.sh is unavailable: SSLMate's free CertSpotter API.
async function fetchFromCertSpotter(domain) {
  const certspotterUrl = `https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(domain)}&include_subdomains=true&expand=dns_names&expand=issuer`;
  const res = await fetchWithTimeout(certspotterUrl, { headers: { 'User-Agent': 'cert-risk-scanner' } });
  const data = await res.text();
  if (res.status !== 200) {
    throw new Error(`CertSpotter returned status ${res.status}`);
  }
  return JSON.parse(data);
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

module.exports = async (req, res) => {
  const domain = String(req.query.domain || '').toLowerCase();

  if (!domain) {
    res.status(400).json({ error: 'Missing domain parameter' });
    return;
  }

  if (!DOMAIN_REGEX.test(domain)) {
    res.status(400).json({ error: 'Invalid domain name' });
    return;
  }

  const crtshUrl = `https://crt.sh/?q=${encodeURIComponent(domain)}&output=json`;

  try {
    const { data } = await fetchFromCrtsh(crtshUrl);
    res.setHeader('X-Cert-Source', 'crt.sh');
    res.setHeader('Content-Type', 'application/json');
    res.status(200).send(data);
  } catch (crtshErr) {
    try {
      const issuances = await fetchFromCertSpotter(domain);
      const transformed = certspotterToCrtshShape(issuances, domain);
      res.setHeader('X-Cert-Source', 'certspotter');
      res.status(200).json(transformed);
    } catch (certspotterErr) {
      res.status(502).json({
        error: `crt.sh failed (${crtshErr.message}) and CertSpotter fallback also failed (${certspotterErr.message})`
      });
    }
  }
};
