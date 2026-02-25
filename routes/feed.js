'use strict';
const express = require('express');
const router  = express.Router();

// Simple in-memory cache
const cache = {};
function getCache(key) {
  const c = cache[key];
  if (c && Date.now() - c.ts < 5 * 60 * 1000) return c.data; // 5min TTL
  return null;
}
function setCache(key, data) { cache[key] = { ts: Date.now(), data }; }

async function safeFetch(url, opts = {}) {
  try {
    const r = await fetch(url, { ...opts, signal: AbortSignal.timeout(8000) });
    if (!r.ok) throw new Error('HTTP ' + r.status);
    return await r.json();
  } catch (e) {
    console.warn('[FEED] fetch failed:', url, e.message);
    return null;
  }
}

// ── MalwareBazaar recent samples ─────────────────────────────────────────────
async function getMalwareBazaar() {
  const cached = getCache('mbazaar');
  if (cached) return cached;
  const data = await safeFetch('https://mb-api.abuse.ch/api/v1/', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: 'query=get_recent&selector=time'
  });
  if (!data || data.query_status !== 'ok') return [];
  const result = (data.data || []).slice(0, 20).map(s => ({
    type:       'malware',
    source:     'MalwareBazaar',
    severity:   'HIGH',
    title:      (s.signature || s.file_type || 'Unknown Malware') + ' sample detected',
    value:      s.sha256_hash,
    family:     s.signature || 'Unknown',
    fileType:   s.file_type,
    tags:       s.tags || [],
    firstSeen:  s.first_seen,
    reporter:   s.reporter,
    ioc: { sha256: s.sha256_hash, md5: s.md5_hash, filename: s.file_name }
  }));
  setCache('mbazaar', result);
  return result;
}

// ── ThreatFox IOCs ───────────────────────────────────────────────────────────
async function getThreatFox() {
  const cached = getCache('threatfox');
  if (cached) return cached;
  const data = await safeFetch('https://threatfox-api.abuse.ch/api/v1/', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ query: 'get_iocs', days: 1 })
  });
  if (!data || data.query_status !== 'ok') return [];
  const result = (data.data || []).slice(0, 20).map(i => ({
    type:       'ioc',
    source:     'ThreatFox',
    severity:   i.confidence_level >= 75 ? 'HIGH' : 'MED',
    title:      i.ioc_type + ': ' + (i.malware || 'Unknown') + ' IOC',
    value:      i.ioc,
    iocType:    i.ioc_type,
    family:     i.malware,
    tags:       i.tags || [],
    confidence: i.confidence_level,
    firstSeen:  i.first_seen,
    ioc: { value: i.ioc, type: i.ioc_type }
  }));
  setCache('threatfox', result);
  return result;
}

// ── URLhaus malicious URLs ───────────────────────────────────────────────────
async function getURLhaus() {
  const cached = getCache('urlhaus');
  if (cached) return cached;
  const data = await safeFetch('https://urlhaus-api.abuse.ch/v1/urls/recent/limit/20/');
  if (!data || data.query_status !== 'ok') return [];
  const result = (data.urls || []).slice(0, 15).map(u => ({
    type:      'url',
    source:    'URLhaus',
    severity:  u.threat === 'malware_download' ? 'HIGH' : 'MED',
    title:     'Malicious URL: ' + (u.tags ? u.tags.join(', ') : u.threat),
    value:     u.url,
    threat:    u.threat,
    tags:      u.tags || [],
    host:      u.host,
    firstSeen: u.date_added,
    ioc: { url: u.url, host: u.host }
  }));
  setCache('urlhaus', result);
  return result;
}

// ── CISA KEV ─────────────────────────────────────────────────────────────────
async function getCISAKEV() {
  const cached = getCache('cisa');
  if (cached) return cached;
  const data = await safeFetch('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json');
  if (!data) return [];
  const vulns = (data.vulnerabilities || []).slice(0, 10);
  const result = vulns.map(v => ({
    type:      'cve',
    source:    'CISA KEV',
    severity:  'CRIT',
    title:     v.cveID + ' — ' + v.vulnerabilityName,
    value:     v.cveID,
    product:   v.product,
    vendor:    v.vendorProject,
    dueDate:   v.dueDate,
    action:    v.requiredAction,
    firstSeen: v.dateAdded,
    ioc: { cve: v.cveID }
  }));
  setCache('cisa', result);
  return result;
}

// ── GET /api/feed ─────────────────────────────────────────────────────────────
router.get('/', async (req, res) => {
  const filter = req.query.type || 'all';
  try {
    const [malware, iocs, urls, cves] = await Promise.allSettled([
      getMalwareBazaar(),
      getThreatFox(),
      getURLhaus(),
      getCISAKEV()
    ]);

    const all = [
      ...(malware.value || []),
      ...(iocs.value    || []),
      ...(urls.value    || []),
      ...(cves.value    || [])
    ].sort((a, b) => new Date(b.firstSeen || 0) - new Date(a.firstSeen || 0));

    const filtered = filter === 'all' ? all : all.filter(i => i.type === filter);

    res.json({ total: filtered.length, items: filtered, fetchedAt: new Date().toISOString() });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ── GET /api/feed/stats ───────────────────────────────────────────────────────
router.get('/stats', async (req, res) => {
  res.json({
    sources: [
      { name: 'MalwareBazaar', type: 'malware', url: 'https://bazaar.abuse.ch', free: true },
      { name: 'ThreatFox',     type: 'ioc',     url: 'https://threatfox.abuse.ch', free: true },
      { name: 'URLhaus',       type: 'url',      url: 'https://urlhaus.abuse.ch', free: true },
      { name: 'CISA KEV',      type: 'cve',      url: 'https://cisa.gov/kev', free: true }
    ]
  });
});

module.exports = router;
