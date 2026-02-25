'use strict';
const express = require('express');
const router  = express.Router();

const THREATS = {
  'windows-ad': {
    label: 'Windows Active Directory', icon: '🪟',
    threats: [
      { id:'kerberoasting',   name:'Kerberoasting',            severity:'HIGH', mitre:'T1558.003', desc:'Attacker requests Kerberos service tickets for offline cracking of service account passwords.', logs:['4769'], detect:'Look for RC4 encryption (0x17) TGS requests from non-service accounts.' },
      { id:'asrep-roast',     name:'AS-REP Roasting',          severity:'HIGH', mitre:'T1558.004', desc:'Accounts with no pre-auth required allow hash retrieval without credentials.', logs:['4768'], detect:'EType 0x17 in TGT requests for non-default accounts.' },
      { id:'dcsync',          name:'DCSync Attack',            severity:'CRIT', mitre:'T1003.006', desc:'Attacker replicates AD database to get all password hashes. Usually via Mimikatz.', logs:['4662'], detect:'Directory service replication from non-DC accounts.' },
      { id:'pass-hash',       name:'Pass-the-Hash',            severity:'CRIT', mitre:'T1550.002', desc:'NTLM hash used to authenticate without plaintext password.', logs:['4624','4648'], detect:'Logon Type 3 with NTLM from workstations to servers.' },
      { id:'golden-ticket',   name:'Golden Ticket',            severity:'CRIT', mitre:'T1558.001', desc:'Forged Kerberos TGT using KRBTGT hash allows persistent domain admin.', logs:['4624','4672'], detect:'Anomalous TGT lifetimes and forged PAC attributes.' },
      { id:'ldap-enum',       name:'LDAP Enumeration',         severity:'MED',  mitre:'T1087.002', desc:'Attacker queries LDAP for users, groups, and GPOs.', logs:['1644'], detect:'High volume LDAP queries from workstations.' },
    ]
  },
  'azure-ad': {
    label: 'Azure AD / Entra ID', icon: '☁️',
    threats: [
      { id:'mfa-fatigue',     name:'MFA Fatigue Attack',       severity:'CRIT', mitre:'T1621',    desc:'Attacker floods user with MFA push notifications until user approves.', logs:['SigninLogs'], detect:'Multiple MFA prompts in short window, approval after many denials.' },
      { id:'aitm-phish',      name:'AiTM Phishing',            severity:'CRIT', mitre:'T1557',    desc:'Adversary-in-the-Middle proxy steals session cookies bypassing MFA.', logs:['SigninLogs'], detect:'Sign-in from unfamiliar IP right after MFA success, new device flag.' },
      { id:'password-spray',  name:'Password Spray',           severity:'HIGH', mitre:'T1110.003', desc:'Single password tried against many accounts to avoid lockout.', logs:['SigninLogs'], detect:'AADSTS50126 errors across many accounts within short window.' },
      { id:'oauth-phish',     name:'OAuth App Consent Phish',  severity:'CRIT', mitre:'T1528',    desc:'Malicious OAuth app tricks user into granting delegated permissions.', logs:['AuditLogs'], detect:'App consent granted to unknown application with high-privilege scopes.' },
      { id:'token-theft',     name:'Token Theft / PRT',        severity:'CRIT', mitre:'T1528',    desc:'PRT or access token stolen and replayed from attacker infrastructure.', logs:['SigninLogs'], detect:'Same user token used from two geographically distant locations.' },
      { id:'priv-esc-pim',    name:'PIM Role Activation Abuse',severity:'HIGH', mitre:'T1078.004', desc:'Attacker activates privileged roles via compromised PIM-eligible account.', logs:['AuditLogs'], detect:'Unusual PIM activation outside business hours or from new location.' },
    ]
  },
  'aws': {
    label: 'AWS Cloud', icon: '🟠',
    threats: [
      { id:'cred-exposure',   name:'Credential Exposure',      severity:'CRIT', mitre:'T1552.001', desc:'IAM keys exposed in code repos, env vars, or S3 buckets.', logs:['CloudTrail'], detect:'API calls from unknown IPs with valid keys. GuardDuty CredentialAccess findings.' },
      { id:'priv-esc-iam',    name:'IAM Privilege Escalation',  severity:'CRIT', mitre:'T1548',    desc:'Attacker abuses IAM misconfigs to escalate to admin privileges.', logs:['CloudTrail'], detect:'CreatePolicyVersion, AttachUserPolicy, PutUserPolicy from non-admin.' },
      { id:'s3-data-theft',   name:'S3 Data Exfiltration',     severity:'HIGH', mitre:'T1530',    desc:'Mass download from S3 buckets by compromised credentials.', logs:['CloudTrail','S3'], detect:'GetObject from unusual IP or at unusual volume. S3 server access logs.' },
      { id:'ec2-imds',        name:'IMDS Credential Theft',     severity:'HIGH', mitre:'T1552.005', desc:'SSRF or container escape used to steal EC2 instance metadata credentials.', logs:['CloudTrail'], detect:'AssumeRole from EC2 followed by API calls from external IP.' },
      { id:'lambda-inject',   name:'Lambda Function Injection', severity:'HIGH', mitre:'T1648',    desc:'Attacker modifies Lambda function code to exfiltrate data or maintain access.', logs:['CloudTrail'], detect:'UpdateFunctionCode or UpdateFunctionConfiguration from unusual principal.' },
    ]
  },
  'gcp': {
    label: 'GCP Cloud', icon: '🔵',
    threats: [
      { id:'sa-key-abuse',    name:'Service Account Key Abuse', severity:'HIGH', mitre:'T1098',    desc:'Long-lived service account keys used for persistent access.', logs:['Audit Logs'], detect:'SA key creation outside CI/CD pipeline, key usage from unusual IPs.' },
      { id:'iam-abuse',       name:'IAM Policy Manipulation',   severity:'CRIT', mitre:'T1548',    desc:'IAM bindings modified to grant attacker project owner access.', logs:['Audit Logs'], detect:'setIamPolicy with owner/editor role binding to external account.' },
      { id:'metadata-ssrf',   name:'Metadata Server SSRF',      severity:'HIGH', mitre:'T1552.005', desc:'SSRF to GCP metadata server to steal OAuth tokens.', logs:['Audit Logs'], detect:'API calls from service accounts from external IPs.' },
    ]
  },
  'linux': {
    label: 'Linux Server', icon: '🐧',
    threats: [
      { id:'ssh-brute',       name:'SSH Brute Force',           severity:'HIGH', mitre:'T1110',    desc:'Automated SSH login attempts against accounts.', logs:['auth.log'], detect:'Multiple "Failed password" from same IP. >10 in 60s = brute force.' },
      { id:'priv-esc-suid',   name:'SUID Binary Abuse',         severity:'HIGH', mitre:'T1548.001', desc:'SUID-bit set binaries used to escalate privileges.', logs:['auditd'], detect:'execve on known SUID binaries (find, vim, bash, python) by non-root.' },
      { id:'cron-persist',    name:'Cron Persistence',          severity:'HIGH', mitre:'T1053.003', desc:'Attacker adds cron job for persistence or execution.', logs:['syslog','auth.log'], detect:'crontab modification by non-standard user. /etc/cron.d changes.' },
      { id:'rev-shell',       name:'Reverse Shell',             severity:'CRIT', mitre:'T1059',    desc:'Attacker spawns shell connecting back to their infrastructure.', logs:['auditd','syslog'], detect:'bash/nc/python with /dev/tcp or outbound on ports 4444, 8080, 1337.' },
      { id:'ld-preload',      name:'LD_PRELOAD Hijack',         severity:'HIGH', mitre:'T1574.006', desc:'Malicious shared library loaded to intercept function calls.', logs:['auditd'], detect:'LD_PRELOAD env var set with unusual path. /etc/ld.so.preload modification.' },
    ]
  },
  'endpoint': {
    label: 'Endpoint (Windows)', icon: '💻',
    threats: [
      { id:'lolbins',         name:'Living off the Land (LOLBins)',severity:'HIGH',mitre:'T1218',   desc:'Attacker uses legitimate Windows binaries to execute malicious code.', logs:['Sysmon 1','4688'], detect:'certutil, regsvr32, mshta, wscript, cscript executing unusual payloads.' },
      { id:'macro-exec',      name:'Malicious Office Macro',      severity:'HIGH', mitre:'T1566.001', desc:'Office document macro spawns child processes.', logs:['Sysmon 1'], detect:'WINWORD/EXCEL parent spawning cmd, PowerShell, wscript, mshta.' },
      { id:'ransomware',      name:'Ransomware Pre-Encryption',   severity:'CRIT', mitre:'T1486',   desc:'Pre-encryption behaviors: shadow deletion, backup kill, rapid writes.', logs:['Sysmon','4688'], detect:'vssadmin delete shadows, bcdedit /set recoveryenabled no, rapid file extensions change.' },
      { id:'hollowing',       name:'Process Hollowing',           severity:'CRIT', mitre:'T1055.012',desc:'Legitimate process memory replaced with malicious code.', logs:['Sysmon 8,25'], detect:'CreateRemoteThread + WriteProcessMemory into svchost, explorer, lsass.' },
      { id:'dll-side-load',   name:'DLL Side-Loading',            severity:'HIGH', mitre:'T1574.002', desc:'Malicious DLL placed alongside legitimate app to be loaded.', logs:['Sysmon 7'], detect:'DLL loaded from user-writable path by signed application.' },
    ]
  }
};

router.get('/', (req, res) => {
  const summary = {};
  for (const [k, v] of Object.entries(THREATS)) {
    summary[k] = { label: v.label, icon: v.icon, count: v.threats.length };
  }
  res.json(summary);
});

router.get('/:platform', (req, res) => {
  const p = THREATS[req.params.platform];
  if (!p) return res.status(404).json({ error: 'Platform not found' });
  res.json(p);
});

module.exports = router;
