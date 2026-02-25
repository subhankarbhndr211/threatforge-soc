'use strict';
const express = require('express');
const router  = express.Router();

const ACTORS = [
  {
    id:'apt29', name:'APT29 / Cozy Bear', origin:'Russia', sponsor:'SVR (Foreign Intelligence)',
    active:true, severity:'CRIT', icon:'🐻',
    targets:['Government','Healthcare','Technology','Think Tanks','Defense'],
    ttps:['T1566.001','T1078','T1021.001','T1003.001','T1071','T1027'],
    tools:['Cobalt Strike','SUNBURST','BEATDROP','MagicWeb','PolyglotDuke'],
    campaigns:['SolarWinds (2020)','Microsoft Email Breach (2024)','COVID-19 Vaccine Research (2020)'],
    iocs:{ domains:['reyweb[.]com','solartrackingsystem[.]net'], hashes:[] },
    desc:'Russian state-sponsored group targeting government and critical infrastructure. Known for supply chain attacks and stealthy long-term espionage.'
  },
  {
    id:'apt28', name:'APT28 / Fancy Bear', origin:'Russia', sponsor:'GRU (Military Intelligence)',
    active:true, severity:'CRIT', icon:'🐻',
    targets:['Government','Military','Political Organizations','Media'],
    ttps:['T1566','T1110','T1059.001','T1078','T1071.001','T1560'],
    tools:['X-Agent','Sofacy','Zebrocy','CHOPSTICK','EVILTOSS'],
    campaigns:['DNC Hack (2016)','Olympics Anti-Doping (2018)','Ukraine Infrastructure (2022)'],
    iocs:{ domains:['adobeupdate[.]org'], hashes:[] },
    desc:'Russian GRU-linked group focused on political interference and military intelligence collection globally.'
  },
  {
    id:'lazarus', name:'Lazarus Group', origin:'North Korea', sponsor:'Reconnaissance General Bureau',
    active:true, severity:'CRIT', icon:'🇰🇵',
    targets:['Financial Institutions','Cryptocurrency','Defense','Healthcare'],
    ttps:['T1566','T1059','T1027','T1041','T1486','T1552'],
    tools:['BLINDINGCAN','HOPLIGHT','ELECTRICFISH','AppleJeus','DTrack'],
    campaigns:['WannaCry (2017)','SWIFT Banking Attacks','Crypto Exchange Heists (2021-2024)','3CX Supply Chain (2023)'],
    iocs:{ domains:[], hashes:[] },
    desc:'North Korean state-sponsored group conducting financial crimes and espionage to fund regime activities.'
  },
  {
    id:'apt41', name:'APT41 / Winnti', origin:'China', sponsor:'MSS (Ministry of State Security)',
    active:true, severity:'CRIT', icon:'🐉',
    targets:['Healthcare','Technology','Telecom','Financial','Gaming'],
    ttps:['T1190','T1078','T1059','T1027','T1003','T1053'],
    tools:['CROSSWALK','MESSAGETAP','LOWKEY','Cobalt Strike','PlugX'],
    campaigns:['Healthcare COVID Data (2020)','Telecom Espionage (2021)','US State Government (2022)'],
    iocs:{ domains:[], hashes:[] },
    desc:'Chinese dual-nexus group conducting both espionage for the state and financially-motivated cybercrime.'
  },
  {
    id:'lockbit', name:'LockBit RaaS', origin:'Russia/Eastern Europe', sponsor:'Criminal',
    active:true, severity:'CRIT', icon:'🔒',
    targets:['Healthcare','Manufacturing','Finance','Legal','Government'],
    ttps:['T1486','T1490','T1078','T1021','T1059','T1041'],
    tools:['LockBit 3.0','StealBit','Cobalt Strike','Mimikatz'],
    campaigns:['ICBC Bank (2023)','Boeing (2023)','Royal Mail UK (2023)','CDW (2023)'],
    iocs:{ domains:[], hashes:[] },
    desc:'Most prolific ransomware-as-a-service operation. Uses affiliates. Exfiltrates data before encryption (double extortion).'
  },
  {
    id:'scattered-spider', name:'Scattered Spider / 0ktapus', origin:'US/UK', sponsor:'Criminal',
    active:true, severity:'HIGH', icon:'🕷️',
    targets:['Financial','Technology','Hospitality','Telecom','Retail'],
    ttps:['T1621','T1528','T1078','T1557','T1199'],
    tools:['ScreenConnect','AnyDesk','OPSEC tooling','Okta exploitation'],
    campaigns:['MGM Resorts (2023)','Caesars Entertainment (2023)','Cloudflare (2023)','Twilio (2022)'],
    iocs:{ domains:[], hashes:[] },
    desc:'English-speaking cybercriminal group specializing in social engineering, MFA bypass, and Okta/identity platform attacks.'
  },
  {
    id:'volt-typhoon', name:'Volt Typhoon', origin:'China', sponsor:'PLA / MSS',
    active:true, severity:'CRIT', icon:'⚡',
    targets:['Critical Infrastructure','Military','Communications','Energy','Water'],
    ttps:['T1190','T1078','T1036','T1140','T1571','T1219'],
    tools:['LOLBins only (living off the land)','FRP','Impacket','Mimikatz'],
    campaigns:['US Critical Infrastructure Pre-positioning (2023-2024)','Guam Military (2023)'],
    iocs:{ domains:[], hashes:[] },
    desc:'Chinese state actor pre-positioning in US critical infrastructure for potential disruption during geopolitical conflict. Exclusively uses LOLBins to avoid detection.'
  },
  {
    id:'cl0p', name:'Cl0p Ransomware', origin:'Russia/Eastern Europe', sponsor:'Criminal',
    active:true, severity:'HIGH', icon:'🦞',
    targets:['Healthcare','Finance','Education','Legal','Government'],
    ttps:['T1190','T1059','T1041','T1486','T1537'],
    tools:['Cl0p ransomware','DEWMODE','LEMURLOOT','Truebot'],
    campaigns:['MOVEit Transfer (2023 — 2000+ orgs)','GoAnywhere MFT (2023)','Accellion FTA (2021)'],
    iocs:{ domains:[], hashes:[] },
    desc:'Ransomware group specializing in zero-day exploitation of managed file transfer software for mass data theft.'
  }
];

router.get('/', (req, res) => {
  res.json(ACTORS.map(a => ({
    id: a.id, name: a.name, origin: a.origin, sponsor: a.sponsor,
    active: a.active, severity: a.severity, icon: a.icon,
    targets: a.targets, campaigns: a.campaigns.slice(0, 2), desc: a.desc
  })));
});

router.get('/:id', (req, res) => {
  const a = ACTORS.find(x => x.id === req.params.id);
  if (!a) return res.status(404).json({ error: 'Actor not found' });
  res.json(a);
});

module.exports = router;
