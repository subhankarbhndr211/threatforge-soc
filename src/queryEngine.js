'use strict';

const SEV_SCORE = { LOW: 40, MED: 60, HIGH: 80, CRIT: 95 };

function clean(str) {
  return String(str).replace(/[`\\]/g, "'").replace(/"/g, "'").slice(0, 400);
}

function now() {
  return new Date().toISOString().slice(0, 19) + 'Z';
}

// ── All Platform Generators ─────────────────────────────────────────────────

const generators = {

  // ── SIEM ──────────────────────────────────────────────────────────────────

  splunk: (ctx, sev) => ({
    platform: 'Splunk',
    language: 'SPL',
    type: 'SIEM',
    icon: '🔍',
    description: 'Splunk SPL detection query — ' + ctx.slice(0, 80),
    query: [
      'index=* sourcetype IN (WinEventLog:Security, XmlWinEventLog:Microsoft-Windows-Sysmon/Operational)',
      '| search (',
      '    (EventCode=4688 (CommandLine="*-enc*" OR CommandLine="*EncodedCommand*" OR CommandLine="*DownloadString*" OR CommandLine="*IEX*"))',
      '    OR (EventCode=4697 OR EventCode=7045)',
      '    OR (EventCode=4776 Status="0xC000006A")',
      '    OR (EventCode=4624 Logon_Type=3)',
      '  )',
      '| eval threat_score=case(',
      '    match(CommandLine,"(?i)-enc|-EncodedCommand|IEX|DownloadString"), 85,',
      '    match(CommandLine,"(?i)WebClient|Invoke-WebRequest|wget|curl"), 75,',
      '    EventCode=4697, 80,',
      '    EventCode=4776 AND Status="0xC000006A", 70,',
      '    true(), 50',
      '  )',
      '| where threat_score >= ' + SEV_SCORE[sev],
      '| stats',
      '    count            AS event_count,',
      '    values(CommandLine) AS commands,',
      '    values(dest)     AS targets,',
      '    dc(dest)         AS unique_targets,',
      '    earliest(_time)  AS first_seen,',
      '    latest(_time)    AS last_seen',
      '    BY user, src_ip, threat_score',
      '| eval severity="' + sev + '"',
      '| eval mitre="T1059.001, T1078, T1021.001"',
      '| sort -threat_score',
      '| table user, src_ip, targets, unique_targets, commands, threat_score, severity, mitre'
    ].join('\n'),
    mitre: ['T1059.001', 'T1078', 'T1021.001'],
    notes: [
      'Use tstats for better performance on large datasets',
      'Scope index= to specific security indexes for speed',
      'Adjust threat_score threshold to reduce false positives'
    ]
  }),

  elastic: (ctx, sev) => ({
    platform: 'Elastic SIEM',
    language: 'KQL',
    type: 'SIEM',
    icon: '⚡',
    description: 'Elastic SIEM KQL detection — ' + ctx.slice(0, 80),
    query: [
      '// Elastic SIEM — KQL Detection',
      '// Severity: ' + sev + ' | Generated: ' + now(),
      '',
      '(',
      '  (',
      '    event.category: "process" AND event.action: "start"',
      '    AND process.name: ("powershell.exe" OR "cmd.exe" OR "wscript.exe" OR "mshta.exe")',
      '    AND (',
      '      process.args: ("*-EncodedCommand*" OR "*-enc*" OR "*DownloadString*" OR "*IEX*")',
      '      OR process.parent.name: ("WINWORD.EXE" OR "EXCEL.EXE" OR "OUTLOOK.EXE")',
      '    )',
      '  )',
      '  OR',
      '  (',
      '    event.category: "network" AND network.direction: "outbound"',
      '    AND destination.port: (4444 OR 8080 OR 8443 OR 1337 OR 9001)',
      '    AND NOT destination.ip: ("10.0.0.0/8" OR "192.168.0.0/16" OR "172.16.0.0/12")',
      '  )',
      '  OR',
      '  (',
      '    event.category: "authentication" AND event.outcome: "failure"',
      '    AND winlog.event_id: (4776 OR 4625)',
      '  )',
      ')',
      'AND host.os.type: "windows"',
      'AND NOT user.name: ("SYSTEM" OR "LOCAL SERVICE" OR "NETWORK SERVICE")'
    ].join('\n'),
    mitre: ['T1059.001', 'T1071', 'T1110'],
    notes: [
      'Pair with ML anomaly detection jobs for baseline deviation',
      'Add threat.indicator enrichment via Threat Intel module',
      'Create as Detection Rule for continuous monitoring'
    ]
  }),

  sentinel: (ctx, sev) => ({
    platform: 'Azure Sentinel',
    language: 'KQL',
    type: 'SIEM',
    icon: '☁️',
    description: 'Azure Sentinel Analytic Rule — ' + ctx.slice(0, 80),
    query: [
      '// Azure Sentinel — Scheduled Analytic Rule',
      '// Severity: ' + sev + ' | Generated: ' + now(),
      '',
      'let timeframe        = 1h;',
      'let threshold        = 5;',
      'let susp_procs       = dynamic(["powershell.exe","cmd.exe","wscript.exe","cscript.exe","mshta.exe"]);',
      'let encoded_patterns = dynamic(["-enc","-EncodedCommand","IEX","DownloadString","WebClient","FromBase64String"]);',
      '',
      'SecurityEvent',
      '| where TimeGenerated >= ago(timeframe)',
      '| where EventID in (4688, 4697, 4698, 4624, 4625, 4776)',
      '| where (Process has_any (susp_procs) and CommandLine has_any (encoded_patterns))',
      '      or EventID == 4697',
      '      or (EventID == 4624 and LogonType == 3',
      '          and IpAddress !startswith "10."',
      '          and IpAddress !startswith "192.168.")',
      '| summarize',
      '    EventCount   = count(),',
      '    FirstSeen    = min(TimeGenerated),',
      '    LastSeen     = max(TimeGenerated),',
      '    Commands     = make_set(CommandLine, 10),',
      '    Hosts        = make_set(Computer, 20),',
      '    UniqueHosts  = dcount(Computer)',
      '    by Account, IpAddress, Process',
      '| where EventCount > threshold or UniqueHosts > 3',
      '| extend',
      '    ThreatScore = case(',
      '      UniqueHosts > 10, 95,',
      '      UniqueHosts > 5,  80,',
      '      EventCount  > 20, 75,',
      '      true(),           60',
      '    ),',
      '    Severity    = "' + sev + '",',
      '    MITRE       = "T1059.001, T1078, T1021"',
      '| project-reorder ThreatScore, Account, UniqueHosts, EventCount, MITRE'
    ].join('\n'),
    mitre: ['T1059.001', 'T1078', 'T1021'],
    notes: [
      'Set as Scheduled Rule — run every 5min, lookback 1hr',
      'Entity mapping: Account→Account, IpAddress→IP',
      'Link Playbook for auto-isolation on CRITICAL alerts'
    ]
  }),

  qradar: (ctx, sev) => ({
    platform: 'IBM QRadar',
    language: 'AQL',
    type: 'SIEM',
    icon: '🔷',
    description: 'IBM QRadar AQL detection — ' + ctx.slice(0, 80),
    query: [
      '-- IBM QRadar AQL Detection Query',
      '-- Severity: ' + sev + ' | Generated: ' + now(),
      '',
      'SELECT',
      '  DATEFORMAT(starttime, \'YYYY-MM-dd HH:mm:ss\') AS "Event Time",',
      '  USERNAME                                       AS "User",',
      '  SOURCEIP                                       AS "Source IP",',
      '  DESTINATIONIP                                  AS "Dest IP",',
      '  "QID_Name"(qid)                               AS "Event Name",',
      '  "UTF8"(payload)                               AS "Raw Payload",',
      '  COUNT(*)                                       AS "Event Count",',
      '  UNIQUECOUNT(DESTINATIONIP)                     AS "Unique Dests",',
      '  magnitude                                      AS "Magnitude"',
      'FROM events',
      'WHERE',
      '  LOGSOURCETYPENAME(devicetype) IN (',
      '    \'Microsoft Windows Security Event Log\',',
      '    \'Microsoft Sysmon\',',
      '    \'Microsoft Windows PowerShell\'',
      '  )',
      '  AND (',
      '    (CATEGORY = \'Authentication\' AND magnitude >= ' + (sev === 'CRIT' ? 8 : sev === 'HIGH' ? 6 : 4) + ')',
      '    OR (RULENAME ILIKE \'%powershell%\' OR RULENAME ILIKE \'%encoded%\')',
      '    OR (RULENAME ILIKE \'%lateral%\' AND magnitude >= 5)',
      '  )',
      '  AND STARTTIME >= NOW() - 3600000',
      'GROUP BY USERNAME, SOURCEIP, DESTINATIONIP, qid, magnitude',
      'HAVING COUNT(*) > 3 OR UNIQUECOUNT(DESTINATIONIP) > 3',
      'ORDER BY magnitude DESC, "Event Count" DESC'
    ].join('\n'),
    mitre: ['T1059', 'T1110', 'T1021'],
    notes: [
      'Configure Offense Rules to auto-escalate high magnitude events',
      'Tune magnitude thresholds to reduce false positives',
      'Enable Reference Sets for dynamic IP/user whitelisting'
    ]
  }),

  chronicle: (ctx, sev) => ({
    platform: 'Google Chronicle',
    language: 'YARA-L',
    type: 'SIEM',
    icon: '🌐',
    description: 'Google Chronicle YARA-L 2.0 rule — ' + ctx.slice(0, 80),
    query: [
      '// Google Chronicle — YARA-L 2.0 Detection Rule',
      '// Severity: ' + sev + ' | Generated: ' + now(),
      '',
      'rule threatforge_detection {',
      '  meta:',
      '    author          = "ThreatForge SOC"',
      '    severity        = "' + sev + '"',
      '    mitre_tactic    = "Execution, Lateral Movement"',
      '    mitre_technique = "T1059.001, T1021.001, T1078"',
      '    version         = "1.0"',
      '',
      '  events:',
      '    $e1.metadata.event_type = "PROCESS_LAUNCH"',
      '    $e1.principal.process.file.full_path =',
      '      /(?i)(powershell|cmd|wscript|mshta)\\.exe/',
      '    $e1.target.process.command_line =',
      '      /(?i)(-enc|-EncodedCommand|IEX|DownloadString|WebClient)/',
      '    $e1.principal.user.userid !=',
      '      /(?i)(SYSTEM|LOCAL SERVICE|NETWORK SERVICE)/',
      '',
      '    $e2.metadata.event_type = "NETWORK_CONNECTION"',
      '    $e2.principal.ip = $e1.principal.ip',
      '    $e2.target.port != 80',
      '    $e2.target.port != 443',
      '    $e2.target.port != 53',
      '    not net.ip_in_range_cidr($e2.target.ip, "10.0.0.0/8")',
      '    not net.ip_in_range_cidr($e2.target.ip, "192.168.0.0/16")',
      '    not net.ip_in_range_cidr($e2.target.ip, "172.16.0.0/12")',
      '',
      '    #user = $e1.principal.user.userid',
      '    #host = $e1.principal.hostname',
      '',
      '  match:',
      '    #user, #host over 15m',
      '',
      '  condition:',
      '    $e1 and $e2',
      '}'
    ].join('\n'),
    mitre: ['T1059.001', 'T1021.001', 'T1078'],
    notes: [
      'Deploy as Detection Rule in Chronicle > Rules Editor',
      'Run retrohunt for 30-day historical analysis',
      'Configure SOAR actions via Chronicle Integrations'
    ]
  }),

  arcsight: (ctx, sev) => ({
    platform: 'ArcSight ESM',
    language: 'CEL',
    type: 'SIEM',
    icon: '🔺',
    description: 'ArcSight ESM Active Channel & Correlation Rule — ' + ctx.slice(0, 80),
    query: [
      '/* ArcSight ESM — Active Channel + Correlation Rule',
      '   Severity: ' + sev + ' | Generated: ' + now() + ' */',
      '',
      '/* ── ACTIVE CHANNEL FILTER ──────────────────────── */',
      'Filter:',
      '  (destinationProcessName CONTAINS "powershell.exe"',
      '   OR destinationProcessName CONTAINS "cmd.exe"',
      '   OR destinationProcessName CONTAINS "wscript.exe")',
      '',
      '  AND (',
      '    message CONTAINS "-EncodedCommand"',
      '    OR message CONTAINS "-enc "',
      '    OR message CONTAINS "DownloadString"',
      '    OR message CONTAINS "IEX("',
      '    OR message CONTAINS "WebClient"',
      '  )',
      '',
      '  AND NOT destinationUserName CONTAINS "SYSTEM"',
      '',
      '  AND (',
      '    deviceEventClassId = "Microsoft-Windows-Security-Auditing:4688"',
      '    OR deviceEventClassId = "Sysmon:1"',
      '  )',
      '',
      'Time Range: Last 3600 seconds',
      '',
      '/* ── CORRELATION RULE ───────────────────────────── */',
      'Rule Name:  "ThreatForge_' + sev + '_Suspicious_Execution"',
      'Rule Type:  Threshold',
      'Condition:  COUNT(events WHERE message CONTAINS "-enc") >= 3',
      '            WITHIN 300 seconds',
      '            GROUPED BY sourceAddress, destinationUserName',
      'Severity:   ' + (sev === 'CRIT' ? 10 : sev === 'HIGH' ? 8 : 5) + ' / 10',
      'Actions:    Send Notification → SOC Team',
      '            Create Case → Tier 2 Analyst'
    ].join('\n'),
    mitre: ['T1059.001', 'T1078'],
    notes: [
      'Import rule XML via ESM Console > Rules > Import',
      'Add to Active Channel Package for real-time visibility',
      'Integrate with ServiceNow via SmartConnector'
    ]
  }),

  logrhythm: (ctx, sev) => ({
    platform: 'LogRhythm SIEM',
    language: 'LQL',
    type: 'SIEM',
    icon: '📊',
    description: 'LogRhythm AI Engine rule — ' + ctx.slice(0, 80),
    query: [
      '// LogRhythm SIEM — Log Search + AI Engine Rule',
      '// Severity: ' + sev + ' | Generated: ' + now(),
      '',
      '/* ── LOG SEARCH QUERY ──────────────────────────── */',
      'logSource:"Windows Security" OR logSource:"Sysmon"',
      'AND (',
      '  message:"powershell.exe"',
      '  AND (',
      '    message:"-EncodedCommand" OR',
      '    message:"-enc "           OR',
      '    message:"DownloadString"  OR',
      '    message:"IEX("            OR',
      '    message:"WebClient"',
      '  )',
      ')',
      'AND NOT login:"SYSTEM"',
      'AND NOT login:"LOCAL SERVICE"',
      'AND date:[NOW-1HOUR TO NOW]',
      '',
      '/* ── AI ENGINE RULE ────────────────────────────── */',
      'Rule Name:   "ThreatForge_Suspicious_PowerShell_' + sev + '"',
      'Rule Type:   Behavioral (Threshold)',
      'Threshold:   3 events within 300 seconds',
      'Group By:    User Login, Origin Host IP',
      'Risk Score:  ' + (sev === 'CRIT' ? 100 : sev === 'HIGH' ? 75 : 50),
      'MITRE:       T1059.001, T1078',
      '',
      '/* ── ALARM ACTIONS ─────────────────────────────── */',
      'Notification: SOC Distribution List',
      'Case:         Create case, Priority ' + sev,
      'SmartResponse: Block-Host (if CRITICAL)'
    ].join('\n'),
    mitre: ['T1059.001', 'T1078'],
    notes: [
      'Enable full PowerShell Script Block Logging (Event 4104)',
      'Configure SmartResponse for automated host blocking',
      'Enable UEBA module for user behavioral baseline'
    ]
  }),

  sumo: (ctx, sev) => ({
    platform: 'Sumo Logic',
    language: 'SuQL',
    type: 'SIEM',
    icon: '🎯',
    description: 'Sumo Logic Cloud SIEM query — ' + ctx.slice(0, 80),
    query: [
      '// Sumo Logic — Log Search + Cloud SIEM Signal',
      '// Severity: ' + sev + ' | Generated: ' + now(),
      '',
      '_sourceCategory=Windows/Security OR _sourceCategory=Sysmon',
      '| where (',
      '    process_name matches /(?i)(powershell|cmd|wscript|mshta)\\.exe/',
      '    and (',
      '      command_line matches /(?i)(-enc|-EncodedCommand|DownloadString|IEX|WebClient)/',
      '      or command_line matches /(?i)(http|https|ftp):\\/\\//',
      '    )',
      '  )',
      '  and !user matches /(?i)(system|local service|network service)/',
      '',
      '| count as event_count,',
      '  first(command_line) as sample_command,',
      '  first(src_ip) as src_ip',
      '  by user, dest_host, process_name',
      '| where event_count > 3',
      '',
      '/* ── CLOUD SIEM RULE ────────────────────────────── */',
      '// Rule Type:  Threshold',
      '// Entity:     User, Hostname',
      '// Severity:   ' + sev,
      '// Tags:       T1059.001, Execution',
      '// Window:     15 minutes',
      '// Threshold:  event_count > 5'
    ].join('\n'),
    mitre: ['T1059.001', 'T1071'],
    notes: [
      'Use Field Extraction Rules (FER) for structured log parsing',
      'Enable Cloud SIEM for automatic signal correlation',
      'Configure Webhook to Slack #soc-alerts'
    ]
  }),

  // ── EDR ───────────────────────────────────────────────────────────────────

  crowdstrike: (ctx, sev) => ({
    platform: 'CrowdStrike Falcon',
    language: 'EQL/FQL',
    type: 'EDR',
    icon: '🦅',
    description: 'CrowdStrike Falcon Event Query — ' + ctx.slice(0, 80),
    query: [
      '// CrowdStrike Falcon — Event Query Language (EQL/FQL)',
      '// Navigate: Falcon > Investigate > Event Search',
      '// Severity: ' + sev + ' | Generated: ' + now(),
      '',
      'event_simpleName IN (ProcessRollup2, SyntheticProcessRollup2)',
      '| where ImageFileName REGEXP "(?i)(powershell|cmd|wscript|mshta|certutil)\\.exe"',
      '| where CommandLine REGEXP "(?i)(-enc|-EncodedCommand|DownloadString|IEX|WebClient|FromBase64String)"',
      '   OR   CommandLine REGEXP "(?i)(http://|https://)[^\\s]+"',
      '   OR   ParentBaseFileName REGEXP "(?i)(WINWORD|EXCEL|OUTLOOK)\\.EXE"',
      '',
      '| eval threat_level = if(',
      '    match(CommandLine, "(?i)-enc|-EncodedCommand"), "CRITICAL",',
      '    if(match(CommandLine, "(?i)DownloadString|WebClient"), "HIGH",',
      '    if(match(ParentBaseFileName, "(?i)WINWORD|EXCEL|OUTLOOK"), "HIGH", "MEDIUM")))',
      '',
      '| stats count()          as EventCount,',
      '        dc(ComputerName) as UniqueHosts,',
      '        values(CommandLine)[0:5] as CommandSamples',
      '        by UserName, FileName, threat_level, aid',
      '',
      '| where EventCount > 2 OR UniqueHosts > 1',
      '| sort -EventCount',
      '',
      '// ── RTR LIVE RESPONSE (run on flagged host) ──────',
      '// netstat -ano  →  active connections',
      '// ps            →  running processes',
      '// get-process   →  process list with memory'
    ].join('\n'),
    mitre: ['T1059.001', 'T1566.001', 'T1204.002'],
    notes: [
      'Scope by aid (Agent ID) or cid for tenant-wide search',
      'Use RTR (Real Time Response) for live host investigation',
      'Build Indicator of Activity (IOA) from this pattern'
    ]
  }),

  defender: (ctx, sev) => ({
    platform: 'Microsoft Defender XDR',
    language: 'KQL',
    type: 'EDR',
    icon: '🛡️',
    description: 'Microsoft Defender Advanced Hunting — ' + ctx.slice(0, 80),
    query: [
      '// Microsoft Defender XDR — Advanced Hunting',
      '// Navigate: security.microsoft.com > Hunting > Advanced Hunting',
      '// Severity: ' + sev + ' | Generated: ' + now(),
      '',
      'let timeRange         = ago(24h);',
      'let encodedPatterns   = dynamic(["-enc","-EncodedCommand","IEX(","FromBase64String","DownloadString"]);',
      'let suspiciousParents = dynamic(["WINWORD.EXE","EXCEL.EXE","OUTLOOK.EXE","MSHTA.EXE","WSCRIPT.EXE"]);',
      'let targetProcs       = dynamic(["powershell.exe","cmd.exe","wscript.exe","cscript.exe","mshta.exe"]);',
      '',
      'DeviceProcessEvents',
      '| where Timestamp >= timeRange',
      '| where (FileName in~ (targetProcs) and ProcessCommandLine has_any (encodedPatterns))',
      '      or (InitiatingProcessFileName has_any (suspiciousParents) and FileName in~ (targetProcs))',
      '| extend ThreatScore = case(',
      '    ProcessCommandLine has_any (["-enc","-EncodedCommand"])',
      '      and InitiatingProcessFileName has_any (suspiciousParents), 95,',
      '    ProcessCommandLine has "DownloadString", 80,',
      '    ProcessCommandLine has "IEX",            75,',
      '    InitiatingProcessFileName has_any (suspiciousParents), 70,',
      '    true(), 50',
      '  )',
      '| where ThreatScore >= ' + SEV_SCORE[sev],
      '| join kind=leftouter (',
      '    DeviceNetworkEvents',
      '    | where Timestamp >= timeRange',
      '    | where ActionType == "ConnectionSuccess"',
      '    | where RemotePort !in (80, 443, 53)',
      '    | project DeviceId, RemoteIP, RemotePort, Timestamp',
      '  ) on DeviceId',
      '| summarize',
      '    Events      = count(),',
      '    UniqueHosts = dcount(DeviceName),',
      '    Commands    = make_set(ProcessCommandLine, 5),',
      '    RemoteIPs   = make_set(RemoteIP, 10),',
      '    MaxThreat   = max(ThreatScore)',
      '    by AccountName, DeviceName, FileName',
      '| where MaxThreat >= ' + SEV_SCORE[sev],
      '| extend Severity = "' + sev + '", MITRE = "T1059.001, T1021, T1078"',
      '| order by MaxThreat desc'
    ].join('\n'),
    mitre: ['T1059.001', 'T1021', 'T1078'],
    notes: [
      'Create Detection Rule from query for continuous alerting',
      'Enable Auto-Investigation on HIGH+ severity detections',
      'Review DeviceLogonEvents for lateral movement correlation'
    ]
  }),

  sentinelone: (ctx, sev) => ({
    platform: 'SentinelOne',
    language: 'DQL',
    type: 'EDR',
    icon: '💜',
    description: 'SentinelOne Deep Visibility DQL hunt — ' + ctx.slice(0, 80),
    query: [
      '// SentinelOne Deep Visibility — DQL',
      '// Navigate: Visibility > Deep Visibility',
      '// Severity: ' + sev + ' | Generated: ' + now(),
      '',
      '/* ── PROCESS EXECUTION ───────────────────────── */',
      'EventType = "Process Creation"',
      'AND (',
      '  TgtProcName ContainsCIS "powershell.exe"',
      '  OR TgtProcName ContainsCIS "cmd.exe"',
      '  OR TgtProcName ContainsCIS "wscript.exe"',
      '  OR TgtProcName ContainsCIS "mshta.exe"',
      ')',
      'AND (',
      '  TgtProcCmdLine ContainsCIS "-EncodedCommand"',
      '  OR TgtProcCmdLine ContainsCIS "-enc "',
      '  OR TgtProcCmdLine ContainsCIS "DownloadString"',
      '  OR TgtProcCmdLine ContainsCIS "IEX("',
      '  OR TgtProcCmdLine ContainsCIS "WebClient"',
      ')',
      'AND NOT SrcProcUser In ("NT AUTHORITY\\\\SYSTEM", "NT AUTHORITY\\\\LOCAL SERVICE")',
      '',
      '| Group By SrcProcUser, TgtProcName, AgentName',
      '| Sort By Count Desc',
      '',
      '/* ── NETWORK CORRELATION ─────────────────────── */',
      '// EventType = "IP Connect"',
      '// AND NetworkDirection = "OUTBOUND"',
      '// AND NOT DstIP In CIDRRange "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16"',
      '// AND DstPort In [4444, 8080, 8443, 1337, 9001]',
      '// | Group By SrcProcName, DstIP, DstPort, AgentName',
      '// | Sort By Count Desc'
    ].join('\n'),
    mitre: ['T1059.001', 'T1071', 'T1547.001'],
    notes: [
      'Enable Full Telemetry collection policy for complete data',
      'Use Storyline to visualize process tree from any event',
      'Configure STAR Rule for continuous detection'
    ]
  }),

  carbonblack: (ctx, sev) => ({
    platform: 'Carbon Black Cloud',
    language: 'CBC Query',
    type: 'EDR',
    icon: '⬛',
    description: 'VMware Carbon Black Cloud query — ' + ctx.slice(0, 80),
    query: [
      '/* Carbon Black Cloud — Process Search',
      '   Severity: ' + sev + ' | Generated: ' + now() + ' */',
      '',
      '/* ── PROCESS SEARCH ─────────────────────────── */',
      '(process_name:powershell.exe OR process_name:cmd.exe OR process_name:wscript.exe)',
      'AND (',
      '  process_cmdline:"-EncodedCommand"',
      '  OR process_cmdline:"-enc "',
      '  OR process_cmdline:"IEX("',
      '  OR process_cmdline:"DownloadString"',
      '  OR process_cmdline:"WebClient"',
      ')',
      'AND NOT process_username:("NT AUTHORITY\\\\SYSTEM")',
      '',
      '/* ── RISK ENRICHMENT ────────────────────────── */',
      '/* Review these fields on results:',
      '   filemod_count:[100 TO *]   → ransomware indicator',
      '   regmod_count:[10 TO *]     → persistence activity',
      '   crossproc_count:[5 TO *]   → process injection',
      '   netconn_count:[1 TO *]     → C2 callback */',
      '',
      '/* ── PARENT-CHILD CHAIN ─────────────────────── */',
      '// parent_name:excel.exe AND process_name:(powershell.exe OR cmd.exe)'
    ].join('\n'),
    mitre: ['T1059.001', 'T1071', 'T1055'],
    notes: [
      'Use Live Response for real-time host investigation',
      'Enable Enhanced EDR sensor for full command-line telemetry',
      'Save as Watchlist for persistent threat hunting'
    ]
  }),

  cortex: (ctx, sev) => ({
    platform: 'Cortex XDR',
    language: 'XQL',
    type: 'EDR',
    icon: '🔶',
    description: 'Palo Alto Cortex XDR XQL query — ' + ctx.slice(0, 80),
    query: [
      '// Palo Alto Cortex XDR — XQL',
      '// Navigate: XDR > Investigation > Query Builder',
      '// Severity: ' + sev + ' | Generated: ' + now(),
      '',
      'dataset = xdr_data',
      '',
      '| filter',
      '    (',
      '      event_type = ENUM.EVENT_TYPE_PROCESS',
      '      and action_process_image_name ~= "(?i)(powershell|cmd|wscript|mshta)\\.exe"',
      '      and (',
      '        action_process_command_line ~= "(?i)(-enc|-EncodedCommand|DownloadString|IEX|WebClient)"',
      '        or actor_process_image_name ~= "(?i)(WINWORD|EXCEL|OUTLOOK)\\.EXE"',
      '      )',
      '    )',
      '    or',
      '    (',
      '      event_type = ENUM.EVENT_TYPE_NETWORK',
      '      and action_network_connection_id != null',
      '      and action_network_remote_port not in (80, 443, 53)',
      '      and not (action_remote_hostname ~= "(?i)(microsoft|windows|google)\\.com$")',
      '    )',
      '',
      '| fields',
      '    _time,',
      '    agent_hostname,',
      '    actor_effective_username,',
      '    action_process_image_name,',
      '    action_process_command_line,',
      '    action_network_remote_ip,',
      '    action_network_remote_port',
      '',
      '| comp',
      '    count()                           as event_count,',
      '    count_distinct(agent_hostname)    as unique_hosts,',
      '    array_agg(action_process_command_line, 5) as sampled_commands',
      '    by actor_effective_username, action_process_image_name',
      '',
      '| filter event_count > 2 or unique_hosts > 1',
      '| sort desc event_count'
    ].join('\n'),
    mitre: ['T1059.001', 'T1071', 'T1566'],
    notes: [
      'Enable Cortex Analytics BIOC rules for ML detection',
      'Configure XSOAR Playbook for automated investigation',
      'Use Live Terminal for remote host access on alerts'
    ]
  }),

  elastic_edr: (ctx, sev) => ({
    platform: 'Elastic EDR',
    language: 'EQL',
    type: 'EDR',
    icon: '⚡',
    description: 'Elastic EDR EQL sequence detection — ' + ctx.slice(0, 80),
    query: [
      '// Elastic EDR — EQL Sequence Detection',
      '// Navigate: Security > Timelines > EQL Search',
      '// Severity: ' + sev + ' | Generated: ' + now(),
      '',
      '/* ── SEQUENCE: Encoded PS → Network Callback ─── */',
      'sequence by process.entity_id with maxspan=2m',
      '',
      '  [process where event.action == "start"',
      '    and process.name : ("powershell.exe","cmd.exe","wscript.exe","mshta.exe")',
      '    and (',
      '      process.args : ("-EncodedCommand","-enc","IEX*","*DownloadString*","*WebClient*")',
      '      or process.parent.name : ("WINWORD.EXE","EXCEL.EXE","OUTLOOK.EXE")',
      '    )',
      '    and not user.name : ("SYSTEM","Local Service","Network Service")',
      '  ]',
      '',
      '  [network where event.action == "connection_attempted"',
      '    and not cidrmatch(destination.ip,',
      '      "10.0.0.0/8","192.168.0.0/16","172.16.0.0/12","127.0.0.0/8")',
      '    and destination.port not in (80, 443, 53)',
      '  ]',
      '',
      '/* ── PERSISTENCE DETECTION (uncomment) ─────────',
      '   registry where registry.path : (',
      '     "HKCU\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run\\\\*",',
      '     "HKLM\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run\\\\*"',
      '   ) */'
    ].join('\n'),
    mitre: ['T1059.001', 'T1566.001', 'T1547.001'],
    notes: [
      'EQL sequences detect multi-stage attack chains powerfully',
      'Create Detection Rule from EQL for continuous monitoring',
      'Tune maxspan based on your environment dwell-time baseline'
    ]
  }),

  // ── Correlation Rules ─────────────────────────────────────────────────────

  correlation: (ctx, sev) => ({
    platform: 'Cross-Platform Correlation',
    language: 'Universal',
    type: 'CORRELATION',
    icon: '🔗',
    description: 'Cross-platform correlation rules — ' + ctx.slice(0, 80),
    isCorrelation: true,
    rules: [
      {
        title: '🔗 Multi-Stage Kill Chain Detection',
        mitre: ['T1078', 'T1059.001', 'T1071', 'T1041'],
        desc: [
          'Detects complete attack chain in a 30-minute sliding window:',
          '',
          '  [1] Auth event (EventID 4624/4776) from unusual external IP',
          '  [2] Within 10min: Encoded command execution on same host',
          '  [3] Within 15min: Unusual outbound connection from process',
          '  [4] Within 30min: Data transfer >10MB to non-corporate dest',
          '',
          'TRIGGER:  2+ stages → HIGH alert',
          '          3+ stages → CRITICAL + auto-isolate',
          'GROUP BY: SourceIP, Username, Hostname',
          'APPLY TO: All SIEM platforms via correlation search'
        ].join('\n')
      },
      {
        title: '🔗 Impossible Travel + Endpoint Anomaly',
        mitre: ['T1078', 'T1110.001'],
        desc: [
          'Correlates geographic auth anomalies with endpoint activity:',
          '',
          '  [1] User authenticates from Location A',
          '  [2] Same user authenticates from Location B within 2 hours',
          '  [3] Distance ÷ Time > 900 km/h (physically impossible)',
          '  [4] Either session triggers suspicious process or data access',
          '',
          'RESPONSE:  Force MFA → Alert Tier 1 SOC → Open incident',
          'EXCEPTION: Known VPN exit nodes, corporate travel policy'
        ].join('\n')
      },
      {
        title: '🔗 Credential Dumping → Lateral Movement',
        mitre: ['T1003.001', 'T1550.002', 'T1021.001'],
        desc: [
          'Detects LSASS access followed by pass-the-hash movement:',
          '',
          '  [A] Sysmon Event 10: LSASS accessed by non-standard process',
          '  [B] EDR: Mimikatz signature or sekurlsa module loaded',
          '  [C] New credential used within 5min from different host',
          '  [D] Multiple 4625 failures → 4624 success on admin account',
          '',
          'TRIGGER:  Any 2 of [A,B,C,D] within 5-minute window',
          'SEVERITY: ' + (sev === 'CRIT' || sev === 'HIGH' ? 'CRITICAL — immediate response required' : 'HIGH')
        ].join('\n')
      },
      {
        title: '🔗 C2 Beaconing Pattern Detection',
        mitre: ['T1071.001', 'T1132', 'T1573'],
        desc: [
          'Statistical detection of command-and-control beaconing:',
          '',
          'ALGORITHM: Standard deviation of connection inter-arrival times',
          'THRESHOLD: stdev(intervals) < 15s AND count > 10 per hour',
          '',
          'INDICATORS:',
          '  - Consistent intervals (jitter < 10%)',
          '  - Consistent payload size (±15% variance)',
          '  - Destination NOT in known-good domain whitelist',
          '  - Connections persist outside business hours (24/7)',
          '',
          'SPLUNK:  | streamstats window=20 stdev(interval) AS beacon_score',
          'ELASTIC: ML job — count_by_bucket + rare destination',
          'SENTINEL: | summarize stdev(interval) by src, dst | where stdev < 15'
        ].join('\n')
      },
      {
        title: '🔗 Ransomware Pre-Encryption Early Warning',
        mitre: ['T1490', 'T1486', 'T1083'],
        desc: [
          'Multi-signal early warning before mass encryption begins:',
          '',
          '  [1] vssadmin delete shadows /all /quiet',
          '  [2] bcdedit /set recoveryenabled No',
          '  [3] Rapid file enumeration: >1000 reads in 60 seconds',
          '  [4] Known ransomware process name or file hash (TI feed)',
          '  [5] MBR/partition table write from unusual process',
          '',
          'TRIGGER:   2+ signals → HIGH alert',
          '           3+ signals → CRITICAL + auto-isolate',
          'AUTO-ACT:  Isolate via EDR API → Snapshot VM → Page on-call'
        ].join('\n')
      }
    ]
  })

};

/**
 * Generate queries for specified platforms
 * @param {string} context - Threat scenario
 * @param {string[]} tools  - Tool IDs to generate for
 * @param {string} severity - LOW | MED | HIGH | CRIT
 * @returns {object[]}
 */
function generateQueries(context, tools, severity) {
  const sev = ['LOW', 'MED', 'HIGH', 'CRIT'].includes(severity) ? severity : 'MED';
  const results = [];

  for (const tool of tools) {
    if (generators[tool]) {
      try {
        results.push({
          id: tool,
          ...generators[tool](clean(context), sev),
          generatedAt: now()
        });
      } catch (err) {
        console.error('Generator error for ' + tool + ':', err.message);
      }
    }
  }

  return results;
}

module.exports = { generateQueries };
