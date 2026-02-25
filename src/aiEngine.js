'use strict';

/**
 * ThreatForge — Multi-Provider AI Engine
 * Supports: Anthropic Claude, OpenAI, Google Gemini, Groq, Mistral, Ollama (local/free)
 * Set AI_PROVIDER in .env to switch between them
 */

// ── Platform metadata ────────────────────────────────────────────────────────
const PLATFORM_INFO = {
  splunk:      { name: 'Splunk',             language: 'SPL',        type: 'SIEM', icon: '🔍', notes: 'Use index=, sourcetype=, eval, stats, rex, tstats. Splunk SPL syntax only.' },
  elastic:     { name: 'Elastic SIEM',       language: 'KQL',        type: 'SIEM', icon: '⚡', notes: 'Kibana Query Language. event.category, event.action, winlog.event_id, process.name fields.' },
  sentinel:    { name: 'Azure Sentinel',     language: 'KQL',        type: 'SIEM', icon: '☁️', notes: 'Kusto Query Language. Tables: SecurityEvent, Syslog, SigninLogs, CommonSecurityLog, AuditLogs.' },
  qradar:      { name: 'IBM QRadar',         language: 'AQL',        type: 'SIEM', icon: '🔷', notes: 'Ariel Query Language. SELECT FROM events WHERE syntax, LOGSOURCETYPENAME, DATEFORMAT, magnitude.' },
  chronicle:   { name: 'Google Chronicle',   language: 'YARA-L 2.0', type: 'SIEM', icon: '🌐', notes: 'YARA-L 2.0 rule with meta, events, match, condition sections. net.ip_in_range_cidr() function.' },
  arcsight:    { name: 'ArcSight ESM',       language: 'CEL',        type: 'SIEM', icon: '🔺', notes: 'ArcSight Common Event Language. Active Channel filters + Correlation Rule definition.' },
  logrhythm:   { name: 'LogRhythm SIEM',     language: 'LQL',        type: 'SIEM', icon: '📊', notes: 'LogRhythm log search query + AI Engine Rule configuration with threshold and group-by.' },
  sumo:        { name: 'Sumo Logic',         language: 'SuQL',       type: 'SIEM', icon: '🎯', notes: 'Sumo Logic query with pipe operators, parse, where, count, timeslice clauses.' },
  crowdstrike: { name: 'CrowdStrike Falcon', language: 'EQL/FQL',    type: 'EDR',  icon: '🦅', notes: 'Falcon Query Language. event_simpleName, ImageFileName, CommandLine, UserName, ComputerName fields.' },
  defender:    { name: 'Microsoft Defender', language: 'KQL',        type: 'EDR',  icon: '🛡️', notes: 'Advanced Hunting KQL. Tables: DeviceProcessEvents, DeviceNetworkEvents, DeviceLogonEvents, DeviceFileEvents.' },
  carbonblack: { name: 'Carbon Black Cloud', language: 'CBC Query',  type: 'EDR',  icon: '⬛', notes: 'CB query syntax. process_name:, process_cmdline:, parent_name:, netconn_count:, filemod_count:' },
  sentinelone: { name: 'SentinelOne',        language: 'DQL',        type: 'EDR',  icon: '💜', notes: 'Deep Visibility DQL. EventType, TgtProcName, TgtProcCmdLine, SrcProcUser, AgentName, DstIP fields.' },
  cortex:      { name: 'Cortex XDR',         language: 'XQL',        type: 'EDR',  icon: '🔶', notes: 'XQL: dataset=xdr_data, filter, fields, comp, sort. event_type ENUM values.' },
  elastic_edr: { name: 'Elastic EDR',        language: 'EQL',        type: 'EDR',  icon: '⚡', notes: 'Event Query Language. sequence by ... with maxspan, process/network/registry event categories.' },
  correlation: { name: 'Correlation Rules',  language: 'Universal',  type: 'CORR', icon: '🔗', notes: 'Cross-platform correlation logic with conditions, thresholds, time windows, group-by, response actions.' },
};

// ── Shared prompt builder ────────────────────────────────────────────────────
function buildPrompt(context, tools, severity) {
  const platformList = tools.map(t => {
    const p = PLATFORM_INFO[t] || { name: t, language: t, notes: '' };
    return `- ${p.name} (${p.language}): ${p.notes}`;
  }).join('\n');

  return `You are an expert SOC analyst and detection engineer with deep knowledge of all SIEM and EDR platforms.

TASK: Generate precise, production-ready detection queries based on the threat context below.

THREAT CONTEXT:
${context}

SEVERITY: ${severity}

PLATFORMS (generate one query per platform):
${platformList}

RULES:
1. Analyze the threat context carefully — generate queries that DIRECTLY detect what is described
2. Use correct syntax and real field names for each platform
3. For Linux threats: use syslog, /etc/passwd, auth.log, auditd sources
4. For Windows threats: use Event IDs, Sysmon, PowerShell logs
5. For user enumeration: query actual user/account fields, not process fields
6. Include inline comments explaining key parts of each query
7. Add MITRE ATT&CK technique IDs where relevant
8. Add 2-3 practical analyst notes per query

RESPOND ONLY WITH A VALID JSON ARRAY. No markdown fences, no explanation, just the JSON array.

FORMAT (one object per platform):
[
  {
    "id": "splunk",
    "platform": "Splunk",
    "language": "SPL",
    "type": "SIEM",
    "icon": "🔍",
    "description": "one line: what this query detects",
    "query": "full production-ready query here with comments",
    "mitre": ["T1087.001"],
    "notes": ["analyst tip 1", "analyst tip 2"],
    "isCorrelation": false
  }
]

For correlation (id: "correlation") use:
{
  "id": "correlation",
  "platform": "Cross-Platform Correlation",
  "language": "Universal",
  "type": "CORRELATION",
  "icon": "🔗",
  "description": "summary",
  "isCorrelation": true,
  "rules": [
    { "title": "Rule Name", "mitre": ["T1234"], "desc": "conditions, thresholds, time window, group-by, response" }
  ]
}

Generate exactly ${tools.length} object(s), one per platform listed above.`;
}

// ════════════════════════════════════════════════════════════════════════════
// PROVIDER: Anthropic Claude
// Get key: https://console.anthropic.com
// .env: AI_PROVIDER=anthropic  ANTHROPIC_API_KEY=sk-ant-...
// ════════════════════════════════════════════════════════════════════════════
async function callAnthropic(prompt) {
  const Anthropic = require('@anthropic-ai/sdk');
  const client = new Anthropic({ apiKey: process.env.ANTHROPIC_API_KEY });
  const msg = await client.messages.create({
    model:      process.env.ANTHROPIC_MODEL || 'claude-3-5-sonnet-20241022',
    max_tokens: 8000,
    messages:   [{ role: 'user', content: prompt }]
  });
  return msg.content[0].text;
}

// ════════════════════════════════════════════════════════════════════════════
// PROVIDER: OpenAI (GPT-4o, GPT-4, GPT-3.5)
// Get key: https://platform.openai.com/api-keys
// .env: AI_PROVIDER=openai  OPENAI_API_KEY=sk-...
// ════════════════════════════════════════════════════════════════════════════
async function callOpenAI(prompt) {
  const { OpenAI } = require('openai');
  const client = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
  const resp = await client.chat.completions.create({
    model:    process.env.OPENAI_MODEL || 'gpt-4o',
    messages: [
      { role: 'system', content: 'You are an expert SOC analyst. Always respond with valid JSON only, no markdown.' },
      { role: 'user',   content: prompt }
    ],
    max_tokens:  8000,
    temperature: 0.2
  });
  return resp.choices[0].message.content;
}

// ════════════════════════════════════════════════════════════════════════════
// PROVIDER: Google Gemini
// Get key: https://aistudio.google.com/app/apikey (FREE tier available)
// .env: AI_PROVIDER=gemini  GEMINI_API_KEY=AIza...
// ════════════════════════════════════════════════════════════════════════════
async function callGemini(prompt) {
  const { GoogleGenerativeAI } = require('@google/generative-ai');
  const genAI = new GoogleGenerativeAI(process.env.GEMINI_API_KEY);
  const model = genAI.getGenerativeModel({
    model: process.env.GEMINI_MODEL || 'gemini-1.5-flash',
    generationConfig: { temperature: 0.2, maxOutputTokens: 8000 }
  });
  const result = await model.generateContent(
    'Respond with valid JSON only, no markdown fences.\n\n' + prompt
  );
  return result.response.text();
}

// ════════════════════════════════════════════════════════════════════════════
// PROVIDER: Groq (FREE — very fast, uses Llama/Mixtral)
// Get key: https://console.groq.com (FREE API key)
// .env: AI_PROVIDER=groq  GROQ_API_KEY=gsk_...
// ════════════════════════════════════════════════════════════════════════════
async function callGroq(prompt) {
  const Groq = require('groq-sdk');
  const client = new Groq({ apiKey: process.env.GROQ_API_KEY });
  const resp = await client.chat.completions.create({
    model:    process.env.GROQ_MODEL || 'llama-3.3-70b-versatile',
    messages: [
      { role: 'system', content: 'You are an expert SOC analyst. Always respond with valid JSON only, no markdown.' },
      { role: 'user',   content: prompt }
    ],
    max_tokens:  8000,
    temperature: 0.2
  });
  return resp.choices[0].message.content;
}

// ════════════════════════════════════════════════════════════════════════════
// PROVIDER: Mistral AI
// Get key: https://console.mistral.ai (has free tier)
// .env: AI_PROVIDER=mistral  MISTRAL_API_KEY=...
// ════════════════════════════════════════════════════════════════════════════
async function callMistral(prompt) {
  const { Mistral } = require('@mistralai/mistralai');
  const client = new Mistral({ apiKey: process.env.MISTRAL_API_KEY });
  const resp = await client.chat.complete({
    model:    process.env.MISTRAL_MODEL || 'mistral-large-latest',
    messages: [
      { role: 'system', content: 'You are an expert SOC analyst. Always respond with valid JSON only, no markdown.' },
      { role: 'user',   content: prompt }
    ]
  });
  return resp.choices[0].message.content;
}

// ════════════════════════════════════════════════════════════════════════════
// PROVIDER: Ollama (100% FREE — runs locally on your machine)
// Install: https://ollama.com  then run: ollama pull llama3
// .env: AI_PROVIDER=ollama  OLLAMA_MODEL=llama3  OLLAMA_URL=http://localhost:11434
// ════════════════════════════════════════════════════════════════════════════
async function callOllama(prompt) {
  const url    = (process.env.OLLAMA_URL || 'http://localhost:11434') + '/api/generate';
  const model  = process.env.OLLAMA_MODEL || 'llama3';

  const resp = await fetch(url, {
    method:  'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      model,
      prompt: 'Respond with valid JSON only, no markdown fences, no explanation.\n\n' + prompt,
      stream: false,
      options: { temperature: 0.2, num_predict: 8000 }
    })
  });

  if (!resp.ok) throw new Error('Ollama error: ' + resp.status + ' — is Ollama running? Run: ollama serve');
  const data = await resp.json();
  return data.response;
}

// ════════════════════════════════════════════════════════════════════════════
// PROVIDER ROUTER
// ════════════════════════════════════════════════════════════════════════════
const PROVIDERS = {
  anthropic: { fn: callAnthropic, keyEnv: 'ANTHROPIC_API_KEY', pkg: '@anthropic-ai/sdk',      modelEnv: 'ANTHROPIC_MODEL', defaultModel: 'claude-3-5-sonnet-20241022' },
  openai:    { fn: callOpenAI,    keyEnv: 'OPENAI_API_KEY',    pkg: 'openai',                  modelEnv: 'OPENAI_MODEL',    defaultModel: 'gpt-4o' },
  gemini:    { fn: callGemini,    keyEnv: 'GEMINI_API_KEY',    pkg: '@google/generative-ai',   modelEnv: 'GEMINI_MODEL',    defaultModel: 'gemini-1.5-flash' },
  groq:      { fn: callGroq,      keyEnv: 'GROQ_API_KEY',      pkg: 'groq-sdk',                modelEnv: 'GROQ_MODEL',      defaultModel: 'llama-3.3-70b-versatile' },
  mistral:   { fn: callMistral,   keyEnv: 'MISTRAL_API_KEY',   pkg: '@mistralai/mistralai',    modelEnv: 'MISTRAL_MODEL',   defaultModel: 'mistral-large-latest' },
  ollama:    { fn: callOllama,    keyEnv: null,                 pkg: null,                      modelEnv: 'OLLAMA_MODEL',    defaultModel: 'llama3' },
};

function getProvider() {
  return (process.env.AI_PROVIDER || 'anthropic').toLowerCase();
}

function isConfigured() {
  const name = getProvider();
  if (name === 'ollama') return true; // no key needed
  const p = PROVIDERS[name];
  if (!p) return false;
  const key = process.env[p.keyEnv];
  return !!key && key !== 'your-api-key-here' && key.length > 10;
}

function getProviderInfo() {
  const name = getProvider();
  const p    = PROVIDERS[name];
  if (!p) return { name, model: 'unknown' };
  return {
    name,
    model: process.env[p.modelEnv] || p.defaultModel,
    pkg:   p.pkg
  };
}

// ── Parse AI response ────────────────────────────────────────────────────────
function parseResponse(raw) {
  // Strip markdown code fences
  let cleaned = raw.trim()
    .replace(/^```json\s*/i, '')
    .replace(/^```\s*/i, '')
    .replace(/\s*```$/i, '')
    .trim();

  // Find JSON array if there's extra text
  const arrStart = cleaned.indexOf('[');
  const arrEnd   = cleaned.lastIndexOf(']');
  if (arrStart !== -1 && arrEnd !== -1) {
    cleaned = cleaned.slice(arrStart, arrEnd + 1);
  }

  let parsed;
  try {
    parsed = JSON.parse(cleaned);
  } catch (e) {
    console.error('[AI] JSON parse error. Raw (first 600 chars):', raw.slice(0, 600));
    throw new Error('AI returned invalid JSON. Try again or switch AI provider.');
  }

  if (!Array.isArray(parsed)) {
    throw new Error('AI response was not a JSON array.');
  }

  return parsed.map(q => ({
    id:           q.id           || 'unknown',
    platform:     q.platform     || 'Unknown',
    language:     q.language     || '',
    type:         q.type         || 'SIEM',
    icon:         q.icon         || (PLATFORM_INFO[q.id] ? PLATFORM_INFO[q.id].icon : '🔍'),
    description:  q.description  || '',
    query:        q.query        || '',
    mitre:        Array.isArray(q.mitre) ? q.mitre : [],
    notes:        Array.isArray(q.notes) ? q.notes : [],
    isCorrelation: !!q.isCorrelation,
    rules:        Array.isArray(q.rules) ? q.rules : [],
    generatedAt:  new Date().toISOString(),
    generatedBy:  getProvider()
  }));
}

// ── Main export ──────────────────────────────────────────────────────────────
async function generateWithAI(context, tools, severity) {
  const name = getProvider();
  const p    = PROVIDERS[name];

  if (!p) {
    throw new Error('Unknown AI provider: "' + name + '". Valid options: ' + Object.keys(PROVIDERS).join(', '));
  }

  const prompt = buildPrompt(context, tools, severity);

  console.log('[AI] Provider:', name, '| Model:', process.env[p.modelEnv] || p.defaultModel);

  let raw;
  try {
    raw = await p.fn(prompt);
  } catch (err) {
    // Give helpful error messages
    if (err.message && err.message.includes('Cannot find module')) {
      throw new Error('Missing package for ' + name + '. Run: npm install ' + p.pkg);
    }
    throw err;
  }

  return parseResponse(raw);
}

module.exports = { generateWithAI, isConfigured, getProviderInfo, PLATFORM_INFO };
