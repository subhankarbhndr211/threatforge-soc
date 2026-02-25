'use strict';

const express = require('express');
const router  = express.Router();
const { v4: uuidv4 } = require('uuid');
const { generateWithAI, isConfigured, getProviderInfo, PLATFORM_INFO } = require('../src/aiEngine');
const { generateQueries } = require('../src/queryEngine');

const VALID_TOOLS = [
  'splunk','elastic','sentinel','qradar','chronicle',
  'arcsight','logrhythm','sumo',
  'crowdstrike','defender','carbonblack','sentinelone','cortex','elastic_edr',
  'correlation'
];

// POST /api/queries/generate
router.post('/generate', async (req, res) => {
  const { context, tools, severity = 'MED' } = req.body;

  if (!context || typeof context !== 'string' || context.trim().length < 5)
    return res.status(400).json({ error: 'Provide at least 5 characters of threat context.' });
  if (context.trim().length > 3000)
    return res.status(400).json({ error: 'Context too long. Max 3000 characters.' });
  if (!tools || !Array.isArray(tools) || tools.length === 0)
    return res.status(400).json({ error: 'Provide at least one tool.' });
  const invalid = tools.filter(t => !VALID_TOOLS.includes(t));
  if (invalid.length > 0)
    return res.status(400).json({ error: 'Invalid tools: ' + invalid.join(', ') });
  if (!['LOW','MED','HIGH','CRIT'].includes(severity))
    return res.status(400).json({ error: 'severity must be: LOW, MED, HIGH, or CRIT' });

  try {
    let queries, engine;

    if (isConfigured()) {
      const info = getProviderInfo();
      console.log('[API] AI provider:', info.name, '| model:', info.model);
      queries = await generateWithAI(context.trim(), tools, severity);
      engine  = info.name + ' (' + info.model + ')';
    } else {
      console.log('[API] No AI provider configured — using templates');
      queries = generateQueries(context.trim(), tools, severity);
      engine  = 'template';
    }

    return res.json({
      requestId:    uuidv4(),
      generatedAt:  new Date().toISOString(),
      severity,
      engine,
      aiEnabled:    isConfigured(),
      totalQueries: queries.length,
      queries
    });

  } catch (err) {
    console.error('[API] Error:', err.message);
    // Fallback to templates
    try {
      const queries = generateQueries(context.trim(), tools, severity);
      return res.json({
        requestId:    uuidv4(),
        generatedAt:  new Date().toISOString(),
        severity,
        engine:       'template-fallback',
        aiEnabled:    false,
        warning:      'AI error: ' + err.message,
        totalQueries: queries.length,
        queries
      });
    } catch (e2) {
      return res.status(500).json({ error: err.message });
    }
  }
});

// GET /api/queries/tools
router.get('/tools', (req, res) => {
  res.json({ total: VALID_TOOLS.length, tools: PLATFORM_INFO, aiEnabled: isConfigured() });
});

// GET /api/queries/status
router.get('/status', (req, res) => {
  const info = getProviderInfo();
  res.json({
    aiEnabled:    isConfigured(),
    provider:     info.name,
    model:        info.model,
    engine:       isConfigured() ? info.name : 'template',
    message:      isConfigured()
      ? 'AI active — ' + info.name + ' (' + info.model + ')'
      : 'Template mode — set AI_PROVIDER and API key in .env to enable AI'
  });
});

module.exports = router;
