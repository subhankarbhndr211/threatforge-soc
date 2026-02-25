require('dotenv').config();
const express     = require('express');
const helmet      = require('helmet');
const cors        = require('cors');
const compression = require('compression');
const morgan      = require('morgan');
const path        = require('path');
const rateLimit   = require('express-rate-limit');

const app  = express();
const PORT = process.env.PORT || 3001;

app.use(helmet({ contentSecurityPolicy: {
  directives: {
    defaultSrc: ["'self'"],
    styleSrc:   ["'self'","'unsafe-inline'"],
    scriptSrc:  ["'self'","'unsafe-inline'"],
    imgSrc:     ["'self'","data:","https:"],
    connectSrc: ["'self'","https://mb-api.abuse.ch","https://urlhaus-api.abuse.ch",
                 "https://otx.alienvault.com","https://threatfox-api.abuse.ch"]
  }
}}));

app.use(cors({ origin: process.env.CORS_ORIGIN || '*' }));
app.use(rateLimit({ windowMs: 15*60*1000, max: 300, message: { error: 'Rate limit hit' } }));
app.use(compression());
app.use(express.json({ limit: '50kb' }));
app.use(express.urlencoded({ extended: true }));
app.use(morgan('dev'));
app.use(express.static(path.join(__dirname,'..','public')));

// Routes
app.use('/api/queries',  require('../routes/queries'));
app.use('/api/ti',       require('../routes/ti'));
app.use('/api/feed',     require('../routes/feed'));
app.use('/api/enrich',   require('../routes/enrich'));
app.use('/api/logs',     require('../routes/logs'));
app.use('/api/threats',  require('../routes/threats'));
app.use('/api/actors',   require('../routes/actors'));

app.get('/health', (req,res) => res.json({ status:'online', port:PORT, uptime: process.uptime() }));
app.get('*', (req,res) => res.sendFile(path.join(__dirname,'..','public','index.html')));
app.use((err,req,res,next) => res.status(500).json({ error: err.message }));

app.listen(PORT, () => {
  console.log('\n  ╔═══════════════════════════════════════════════════════╗');
  console.log('  ║   🛡  ThreatForge SOC Platform  v2.0                 ║');
  console.log('  ║   http://localhost:' + PORT + '                              ║');
  console.log('  ║   Features: Query · Feed · Enrich · Logs · Threats   ║');
  console.log('  ╚═══════════════════════════════════════════════════════╝\n');
});

module.exports = app;
