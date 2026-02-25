# 🛡️ ThreatForge SOC

> SOC Analyst Query Intelligence Platform — generate detection queries for 14+ SIEM & EDR platforms instantly.

## Supported Platforms

| Type | Platforms |
|------|-----------|
| SIEM | Splunk, Elastic, Azure Sentinel, IBM QRadar, Google Chronicle, ArcSight, LogRhythm, Sumo Logic |
| EDR  | CrowdStrike, Microsoft Defender XDR, Carbon Black, SentinelOne, Cortex XDR, Elastic EDR |
| Special | Cross-Platform Correlation Rules |

## Quick Start (Windows)

```cmd
npm install
npm start
```

Open → http://localhost:3001

## API

```bash
POST /api/queries/generate
Content-Type: application/json

{
  "context": "Suspicious PowerShell with encoded commands",
  "tools": ["splunk", "sentinel", "crowdstrike"],
  "severity": "HIGH"
}
```

```bash
GET /api/queries/tools   # list all platforms
GET /health              # server status
```

## Project Structure

```
threatforge-soc/
├── src/
│   ├── server.js        Express server
│   └── queryEngine.js   Query generators for all platforms
├── routes/
│   └── queries.js       API routes
├── public/
│   └── index.html       Web UI
├── .env                 Configuration (PORT=3001)
└── package.json
```

## License

MIT
