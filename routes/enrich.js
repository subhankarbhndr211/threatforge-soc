'use strict';
const express = require('express');
const router  = express.Router();

async function safeFetch(url, opts = {}) {
  try {
    const r = await fetch(url, { ...opts, signal: AbortSignal.timeout(8000) });
    if (!r.ok) throw new Error('HTTP ' + r.status);
    return await r.json();
  } catch (e) {
    return null;
  }
}

// Determine IOC type
function detectType(ioc) {
  const s = ioc.trim();
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(s)) return 'ip';
  if (/^[a-f0-9]{32}$/i.test(s)) return 'md5';
  if (/^[a-f0-9]{64}$/i.test(s)) return 'sha256';
  if (/^[a-f0-9]{40}$/i.test(s)) return 'sha1';
  if (/^https?:\/\//i.test(s)) return 'url';
  if (/^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/.test(s)) return 'domain';
  if (/^CVE-\d{4}-\d+$/i.test(s)) return 'cve';
  return 'unknown';
}

// Generate SIEM queries for an IOC
function generateIOCQueries(ioc, type) {
  const v = ioc.trim();
  const queries = {};

  if (type === 'ip') {
    queries.splunk    = `index=* (src_ip="${v}" OR dest_ip="${v}" OR src="${v}" OR dst="${v}")\n| stats count, values(sourcetype), earliest(_time), latest(_time) by src_ip, dest_ip, user`;
    queries.sentinel  = `union (SecurityEvent | where IpAddress == "${v}"),\n       (CommonSecurityLog | where SourceIP == "${v}" or DestinationIP == "${v}"),\n       (SigninLogs | where IPAddress == "${v}")\n| summarize count() by TimeGenerated, Computer, Account`;
    queries.defender  = `DeviceNetworkEvents\n| where RemoteIP == "${v}" or LocalIP == "${v}"\n| summarize count(), make_set(RemotePort) by DeviceName, InitiatingProcessFileName, RemoteIP`;
    queries.elastic   = `network.destination.ip: "${v}" OR network.source.ip: "${v}"`;
    queries.crowdstrike = `event_simpleName=NetworkConnectIP4 (RemoteAddressIP4="${v}" OR LocalAddressIP4="${v}")\n| stats count by ComputerName, UserName, RemoteAddressIP4, RemotePort`;
  } else if (type === 'domain') {
    queries.splunk    = `index=* (query="${v}" OR dest_host="${v}" OR url="*${v}*")\n| stats count, values(src_ip) by query, src_ip, user`;
    queries.sentinel  = `DnsEvents\n| where Name == "${v}" or QueryType == "A"\n| union (CommonSecurityLog | where DestinationHostName contains "${v}")\n| summarize count() by Computer, ClientIP`;
    queries.defender  = `DeviceNetworkEvents\n| where RemoteUrl contains "${v}"\n| summarize count() by DeviceName, InitiatingProcessFileName, RemoteUrl, RemoteIP`;
    queries.elastic   = `dns.question.name: "${v}" OR url.domain: "${v}"`;
    queries.crowdstrike = `event_simpleName=DnsRequest DomainName="${v}"\n| stats count by ComputerName, UserName, DomainName`;
  } else if (type === 'sha256') {
    queries.splunk    = `index=* (sha256="${v}" OR file_hash="${v}" OR hash="${v}")\n| stats count, values(file_path), values(host) by sha256, user`;
    queries.sentinel  = `DeviceFileEvents\n| where SHA256 == "${v}"\n| union (DeviceProcessEvents | where SHA256 == "${v}")\n| summarize count() by DeviceName, FileName, FolderPath`;
    queries.defender  = `DeviceFileEvents\n| where SHA256 == "${v}"\n| summarize count() by DeviceName, FileName, InitiatingProcessFileName`;
    queries.elastic   = `file.hash.sha256: "${v}" OR process.hash.sha256: "${v}"`;
    queries.crowdstrike = `event_simpleName IN (ProcessRollup2, PeFileWritten) SHA256HashData="${v}"\n| stats count by ComputerName, FileName, FilePath`;
  } else if (type === 'md5') {
    queries.splunk    = `index=* (md5="${v}" OR file_hash="${v}")\n| stats count, values(file_path), values(host) by md5, user`;
    queries.sentinel  = `DeviceFileEvents | where MD5 == "${v}"\n| summarize count() by DeviceName, FileName, FolderPath`;
    queries.defender  = `DeviceFileEvents | where MD5 == "${v}"\n| summarize count() by DeviceName, FileName`;
    queries.elastic   = `file.hash.md5: "${v}"`;
    queries.crowdstrike = `event_simpleName=ProcessRollup2 MD5HashData="${v}"\n| stats count by ComputerName, FileName`;
  } else if (type === 'url') {
    queries.splunk    = `index=* (url="${v}" OR uri="${v}")\n| stats count, values(src_ip), values(user) by url, status`;
    queries.sentinel  = `CommonSecurityLog\n| where RequestURL contains "${v}"\n| union (DeviceNetworkEvents | where RemoteUrl contains "${v}")\n| summarize count() by Computer, SourceIP, RequestURL`;
    queries.defender  = `DeviceNetworkEvents | where RemoteUrl contains "${v}"\n| summarize count() by DeviceName, RemoteUrl, RemoteIP`;
    queries.elastic   = `url.full: "${v}"`;
    queries.crowdstrike = `event_simpleName=NetworkConnectIP4 HttpUrl="${v}"\n| stats count by ComputerName, UserName`;
  }

  return queries;
}

// ── POST /api/enrich ──────────────────────────────────────────────────────────
router.post('/', async (req, res) => {
  const { ioc } = req.body;
  if (!ioc || typeof ioc !== 'string' || ioc.trim().length < 4) {
    return res.status(400).json({ error: 'Provide a valid IOC (IP, domain, hash, URL, CVE)' });
  }

  const value = ioc.trim();
  const type  = detectType(value);

  // Run all enrichment checks in parallel
  const results = { ioc: value, type, sources: {}, queries: {}, tags: [], severity: 'UNKNOWN' };

  const tasks = [];

  // ── MalwareBazaar hash lookup ─────────────────────────────────────────────
  if (type === 'sha256' || type === 'md5') {
    tasks.push(
      safeFetch('https://mb-api.abuse.ch/api/v1/', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'query=get_info&hash=' + value
      }).then(d => {
        if (d && d.query_status === 'ok' && d.data) {
          const s = d.data[0];
          results.sources.malwareBazaar = {
            found:     true,
            family:    s.signature,
            fileType:  s.file_type,
            firstSeen: s.first_seen,
            tags:      s.tags || [],
            reporter:  s.reporter
          };
          results.tags.push(...(s.tags || []), s.signature).filter(Boolean);
          results.severity = 'HIGH';
        } else {
          results.sources.malwareBazaar = { found: false };
        }
      })
    );
  }

  // ── ThreatFox IOC lookup ──────────────────────────────────────────────────
  tasks.push(
    safeFetch('https://threatfox-api.abuse.ch/api/v1/', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query: 'search_ioc', search_term: value })
    }).then(d => {
      if (d && d.query_status === 'ok' && d.data && d.data.length > 0) {
        const i = d.data[0];
        results.sources.threatFox = {
          found:      true,
          malware:    i.malware,
          iocType:    i.ioc_type,
          confidence: i.confidence_level,
          firstSeen:  i.first_seen,
          tags:       i.tags || []
        };
        if (i.confidence_level >= 75) results.severity = 'HIGH';
        else if (results.severity === 'UNKNOWN') results.severity = 'MED';
      } else {
        results.sources.threatFox = { found: false };
      }
    })
  );

  // ── AbuseIPDB (IP only) ───────────────────────────────────────────────────
  if (type === 'ip' && process.env.ABUSEIPDB_KEY) {
    tasks.push(
      safeFetch('https://api.abuseipdb.com/api/v2/check?ipAddress=' + value + '&maxAgeInDays=90', {
        headers: { Key: process.env.ABUSEIPDB_KEY, Accept: 'application/json' }
      }).then(d => {
        if (d && d.data) {
          results.sources.abuseIPDB = {
            found:           d.data.abuseConfidenceScore > 0,
            score:           d.data.abuseConfidenceScore,
            country:         d.data.countryCode,
            isp:             d.data.isp,
            usageType:       d.data.usageType,
            totalReports:    d.data.totalReports,
            isWhitelisted:   d.data.isWhitelisted
          };
          if (d.data.abuseConfidenceScore >= 75) results.severity = 'HIGH';
          else if (d.data.abuseConfidenceScore >= 25 && results.severity === 'UNKNOWN') results.severity = 'MED';
        }
      })
    );
  } else if (type === 'ip') {
    results.sources.abuseIPDB = { found: false, note: 'Set ABUSEIPDB_KEY in .env for IP reputation' };
  }

  // ── VirusTotal (if key set) ───────────────────────────────────────────────
  if (process.env.VT_API_KEY) {
    let vtUrl;
    if (type === 'ip')     vtUrl = 'https://www.virustotal.com/api/v3/ip_addresses/' + value;
    if (type === 'domain') vtUrl = 'https://www.virustotal.com/api/v3/domains/' + value;
    if (type === 'sha256' || type === 'md5') vtUrl = 'https://www.virustotal.com/api/v3/files/' + value;
    if (type === 'url')    vtUrl = 'https://www.virustotal.com/api/v3/urls/' + Buffer.from(value).toString('base64').replace(/=/g,'');

    if (vtUrl) {
      tasks.push(
        safeFetch(vtUrl, { headers: { 'x-apikey': process.env.VT_API_KEY } }).then(d => {
          if (d && d.data && d.data.attributes) {
            const a   = d.data.attributes;
            const stats = a.last_analysis_stats || {};
            const mal   = (stats.malicious || 0);
            const total = Object.values(stats).reduce((s, v) => s + v, 0);
            results.sources.virusTotal = {
              found:     mal > 0,
              malicious: mal,
              total,
              score:     total > 0 ? Math.round(mal/total*100) : 0,
              names:     a.meaningful_name || a.name,
              community: a.reputation
            };
            if (mal >= 10) results.severity = 'HIGH';
            else if (mal > 0 && results.severity === 'UNKNOWN') results.severity = 'MED';
          }
        })
      );
    }
  } else {
    results.sources.virusTotal = { found: false, note: 'Set VT_API_KEY in .env for VT lookup' };
  }

  await Promise.allSettled(tasks);

  // Generate queries
  results.queries = generateIOCQueries(value, type);

  // Final severity
  if (results.severity === 'UNKNOWN') results.severity = 'LOW';
  results.enrichedAt = new Date().toISOString();

  res.json(results);
});

module.exports = router;
