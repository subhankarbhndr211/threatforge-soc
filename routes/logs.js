'use strict';
const express = require('express');
const router  = express.Router();

const LOG_LIBRARY = {
  windows: {
    label: 'Windows', icon: '🪟', color: '#0078d4',
    categories: {
      security: {
        label: 'Security Events', source: 'WinEventLog:Security',
        events: [
          { id:'4624', name:'Successful Logon',          severity:'INFO', threat:'Baseline / Lateral Movement', mitre:'T1078',    desc:'User successfully logged on. Monitor Logon Type 3 (network) and Type 10 (remote).' },
          { id:'4625', name:'Failed Logon',              severity:'MED',  threat:'Brute Force / Password Spray',mitre:'T1110',    desc:'Failed logon attempt. High frequency = brute force. Same password diff accounts = spray.' },
          { id:'4648', name:'Logon with Explicit Creds', severity:'HIGH', threat:'Lateral Movement / PTH',      mitre:'T1550.002',desc:'runas or credential passed explicitly. Common in pass-the-hash attacks.' },
          { id:'4662', name:'Object Access',             severity:'MED',  threat:'Credential Dumping',          mitre:'T1003',    desc:'Active Directory object accessed. Watch for lsadump or DCSync patterns.' },
          { id:'4672', name:'Special Privileges Assigned',severity:'HIGH',threat:'Privilege Escalation',        mitre:'T1068',    desc:'Admin-equivalent privileges assigned at logon. Monitor non-standard accounts.' },
          { id:'4688', name:'Process Created',           severity:'MED',  threat:'Execution / Malware',         mitre:'T1059',    desc:'New process created. Enable command line audit. Key for detecting LOLBins.' },
          { id:'4697', name:'Service Installed',         severity:'HIGH', threat:'Persistence',                 mitre:'T1543.003',desc:'New service installed. Common persistence mechanism for malware.' },
          { id:'4698', name:'Scheduled Task Created',    severity:'HIGH', threat:'Persistence / Execution',     mitre:'T1053.005',desc:'Scheduled task created. Attacker persistence mechanism.' },
          { id:'4720', name:'User Account Created',      severity:'HIGH', threat:'Persistence / Backdoor',      mitre:'T1136.001',desc:'New local user created. Watch for accounts created outside normal processes.' },
          { id:'4732', name:'User Added to Group',       severity:'HIGH', threat:'Privilege Escalation',        mitre:'T1098',    desc:'User added to security group. Critical for Administrators group changes.' },
          { id:'4768', name:'TGT Requested (Kerberos)',  severity:'MED',  threat:'Kerberoasting / Recon',       mitre:'T1558.003',desc:'Kerberos TGT request. AS-REP roasting and Kerberoasting start here.' },
          { id:'4776', name:'NTLM Auth Attempt',         severity:'MED',  threat:'Brute Force / Relay',         mitre:'T1110',    desc:'NTLM credential validation. 0xC000006A = wrong password. Watch for NTLM relay.' },
          { id:'4778', name:'Session Reconnected',       severity:'INFO', threat:'Lateral Movement',            mitre:'T1021.001',desc:'RDP session reconnected. Baseline for unusual source IPs.' },
          { id:'4964', name:'Special Groups Logon',      severity:'HIGH', threat:'Privilege Abuse',             mitre:'T1078',    desc:'Logon with special group membership. Configure for critical admin groups.' },
        ]
      },
      sysmon: {
        label: 'Sysmon Events', source: 'XmlWinEventLog:Microsoft-Windows-Sysmon/Operational',
        events: [
          { id:'1',  name:'Process Create',        severity:'MED',  threat:'Execution',            mitre:'T1059',    desc:'Full command line logged with parent process. Best event for detecting LOLBins.' },
          { id:'3',  name:'Network Connection',    severity:'MED',  threat:'C2 / Exfiltration',   mitre:'T1071',    desc:'Outbound network connections per process. Detect beaconing and C2.' },
          { id:'7',  name:'Image Loaded',          severity:'HIGH', threat:'DLL Injection',        mitre:'T1055.001',desc:'DLL loaded into process. Detect injection and malicious DLL side-loading.' },
          { id:'8',  name:'CreateRemoteThread',    severity:'HIGH', threat:'Process Injection',    mitre:'T1055',    desc:'Remote thread created in another process. Classic injection indicator.' },
          { id:'10', name:'ProcessAccess',         severity:'HIGH', threat:'Credential Dumping',   mitre:'T1003.001',desc:'Process accessed another process memory. LSASS access = credential dump.' },
          { id:'11', name:'FileCreate',            severity:'MED',  threat:'Dropper / Persistence',mitre:'T1105',    desc:'File created. Watch for files in temp, startup, and system directories.' },
          { id:'12', name:'RegistryCreate/Delete', severity:'HIGH', threat:'Persistence',          mitre:'T1547.001',desc:'Registry key created or deleted. Monitor Run keys and IFEO.' },
          { id:'13', name:'RegistrySet',           severity:'HIGH', threat:'Persistence',          mitre:'T1547.001',desc:'Registry value set. Common for autorun persistence.' },
          { id:'15', name:'FileCreateStreamHash',  severity:'HIGH', threat:'ADS / Hiding',         mitre:'T1564.004',desc:'Alternate Data Stream created. Used to hide malicious payloads.' },
          { id:'17', name:'PipeCreated',           severity:'HIGH', threat:'Lateral Movement',     mitre:'T1021',    desc:'Named pipe created. Cobalt Strike uses named pipes for C2.' },
          { id:'22', name:'DNSQuery',              severity:'MED',  threat:'C2 / DNS Tunnel',     mitre:'T1071.004',desc:'DNS query logged with process name. Detect DNS tunneling and DGA domains.' },
          { id:'23', name:'FileDelete',            severity:'HIGH', threat:'Defense Evasion',      mitre:'T1070',    desc:'File deleted. Log clearing and evidence removal.' },
          { id:'25', name:'ProcessTampering',      severity:'HIGH', threat:'Defense Evasion',      mitre:'T1055',    desc:'Process image replaced or hollowed. Process hollowing detection.' },
        ]
      },
      powershell: {
        label: 'PowerShell Logs', source: 'WinEventLog:Microsoft-Windows-PowerShell/Operational',
        events: [
          { id:'4103', name:'Module Logging',         severity:'MED',  threat:'Execution',          mitre:'T1059.001',desc:'PowerShell module pipeline execution. Enable for full command visibility.' },
          { id:'4104', name:'Script Block Logging',   severity:'HIGH', threat:'Obfuscated Execution',mitre:'T1059.001',desc:'Full script block content logged, even if obfuscated. Best PS detection.' },
          { id:'4105', name:'Script Block Invocation',severity:'MED',  threat:'Execution',          mitre:'T1059.001',desc:'Script block start/stop events.' },
          { id:'400',  name:'Engine State Changed',   severity:'INFO', threat:'Execution Baseline',  mitre:'T1059.001',desc:'PowerShell engine started. Baseline for unusual hosts/users.' },
        ]
      }
    }
  },
  linux: {
    label: 'Linux', icon: '🐧', color: '#f5a623',
    categories: {
      auth: {
        label: 'Authentication Logs', source: '/var/log/auth.log',
        events: [
          { id:'ssh_success', name:'SSH Login Success',    severity:'INFO', threat:'Baseline / Brute Force',  mitre:'T1078',    desc:'Successful SSH login. Monitor root logins and logins from unusual IPs.' },
          { id:'ssh_fail',    name:'SSH Login Failure',    severity:'MED',  threat:'Brute Force',             mitre:'T1110',    desc:'Failed SSH auth. High frequency from one IP = brute force attack.' },
          { id:'su_success',  name:'su Success',           severity:'HIGH', threat:'Privilege Escalation',    mitre:'T1548',    desc:'User switched to another account with su. Root su is critical.' },
          { id:'sudo',        name:'sudo Command',         severity:'MED',  threat:'Privilege Escalation',    mitre:'T1548.003',desc:'sudo command executed. Log full command for detection.' },
          { id:'useradd',     name:'User Created',         severity:'HIGH', threat:'Persistence',             mitre:'T1136.001',desc:'New user account created. Common attacker persistence technique.' },
          { id:'passwd',      name:'Password Changed',     severity:'HIGH', threat:'Credential Access',       mitre:'T1098',    desc:'Password changed. Monitor for changes to privileged accounts.' },
        ]
      },
      syslog: {
        label: 'Syslog', source: '/var/log/syslog',
        events: [
          { id:'cron',       name:'Cron Job',              severity:'HIGH', threat:'Persistence / Execution', mitre:'T1053.003',desc:'Cron job added or executed. Common persistence mechanism.' },
          { id:'kernel',     name:'Kernel Messages',       severity:'MED',  threat:'Rootkit / Exploit',       mitre:'T1014',    desc:'Kernel-level messages. Module loading may indicate rootkit.' },
          { id:'systemd',    name:'Service Start/Stop',    severity:'MED',  threat:'Persistence',             mitre:'T1543.002',desc:'Systemd service events. New services = persistence.' },
        ]
      },
      auditd: {
        label: 'Auditd', source: 'auditd / /var/log/audit/audit.log',
        events: [
          { id:'execve',     name:'Command Execution',     severity:'MED',  threat:'Execution',               mitre:'T1059',    desc:'All command executions. Essential for Linux threat hunting.' },
          { id:'open',       name:'File Open',             severity:'INFO', threat:'Data Access',              mitre:'T1083',    desc:'File opened. Monitor /etc/shadow, /etc/passwd access.' },
          { id:'ptrace',     name:'Ptrace Syscall',        severity:'HIGH', threat:'Credential Dump / Debug', mitre:'T1003',    desc:'Process tracing. Can be used for credential dumping from processes.' },
          { id:'connect',    name:'Network Connect',       severity:'MED',  threat:'C2',                      mitre:'T1071',    desc:'Network connections from processes. Detect reverse shells.' },
          { id:'chmod',      name:'Permission Change',     severity:'HIGH', threat:'Defense Evasion',          mitre:'T1222',    desc:'File permission changed. SUID bit set = privilege escalation risk.' },
        ]
      }
    }
  },
  azure: {
    label: 'Azure / M365', icon: '☁️', color: '#00bcf2',
    categories: {
      aad: {
        label: 'Azure AD / Entra ID', source: 'SigninLogs, AuditLogs',
        events: [
          { id:'signin_success', name:'Sign-in Success',      severity:'INFO', threat:'Baseline',               mitre:'T1078.004',desc:'AAD user sign-in. Monitor for impossible travel and unfamiliar locations.' },
          { id:'signin_fail',    name:'Sign-in Failure',      severity:'MED',  threat:'Password Spray / BF',    mitre:'T1110',    desc:'Failed sign-in. AADSTS50126 = wrong password. AADSTS50053 = locked.' },
          { id:'mfa_bypass',     name:'MFA Bypass / Fatigue', severity:'CRIT', threat:'MFA Fatigue Attack',     mitre:'T1621',    desc:'MFA prompt answered after many denials = MFA fatigue attack.' },
          { id:'cond_access',    name:'Conditional Access Block',severity:'HIGH',threat:'Policy Bypass',         mitre:'T1078',    desc:'Conditional Access blocked. Repeated = attacker probing policies.' },
          { id:'guest_add',      name:'Guest User Added',      severity:'HIGH', threat:'Persistence',            mitre:'T1136',    desc:'External guest added to tenant. Monitor for unauthorized access grants.' },
          { id:'app_consent',    name:'App Consent Grant',     severity:'CRIT', threat:'OAuth Phishing',         mitre:'T1528',    desc:'App granted delegated permissions. Consent phishing attack vector.' },
          { id:'priv_role',      name:'Privileged Role Assigned',severity:'CRIT',threat:'Privilege Escalation',  mitre:'T1078.004',desc:'Global Admin, PIM, or privileged role assigned. Critical to monitor.' },
          { id:'prt_token',      name:'PRT Token Used',        severity:'HIGH', threat:'Token Theft',            mitre:'T1528',    desc:'Primary Refresh Token used from new device. Evilginx/AiTM attack.' },
        ]
      },
      activity: {
        label: 'Azure Activity Log', source: 'AzureActivity',
        events: [
          { id:'vm_create',   name:'VM Created',            severity:'HIGH', threat:'Resource Hijack / Crypto',mitre:'T1578',    desc:'New VM created. Attackers create VMs for cryptomining or C2.' },
          { id:'nsg_change',  name:'NSG Rule Changed',      severity:'HIGH', threat:'Defense Evasion',         mitre:'T1562',    desc:'Network Security Group modified. Opening ports = attack prep.' },
          { id:'kv_access',   name:'Key Vault Accessed',    severity:'HIGH', threat:'Credential Access',       mitre:'T1552',    desc:'Key Vault secrets accessed. Mass access = credential harvesting.' },
          { id:'policy_del',  name:'Policy Deleted',        severity:'CRIT', threat:'Defense Evasion',         mitre:'T1562',    desc:'Azure Policy deleted. Attacker removing security guardrails.' },
          { id:'diag_del',    name:'Diagnostic Setting Del',severity:'CRIT', threat:'Defense Evasion',         mitre:'T1562.008',desc:'Logging disabled. Attacker covering tracks.' },
        ]
      }
    }
  },
  aws: {
    label: 'AWS', icon: '🟠', color: '#ff9900',
    categories: {
      cloudtrail: {
        label: 'CloudTrail', source: 'AWS CloudTrail',
        events: [
          { id:'console_login',    name:'Console Login',         severity:'INFO', threat:'Baseline',           mitre:'T1078.004',desc:'AWS Console login. Monitor root logins and logins without MFA.' },
          { id:'assume_role',      name:'AssumeRole',            severity:'HIGH', threat:'Lateral Movement',   mitre:'T1548',    desc:'IAM role assumed. Cross-account AssumeRole = lateral movement.' },
          { id:'create_user',      name:'CreateUser',            severity:'HIGH', threat:'Persistence',        mitre:'T1136',    desc:'New IAM user created. Monitor for unauthorized account creation.' },
          { id:'create_key',       name:'CreateAccessKey',       severity:'HIGH', threat:'Persistence',        mitre:'T1098',    desc:'Access key created. Attacker creating long-term credentials.' },
          { id:'s3_public',        name:'S3 Bucket Made Public', severity:'CRIT', threat:'Data Exposure',      mitre:'T1530',    desc:'S3 bucket ACL set to public. Immediate data exposure risk.' },
          { id:'guardduty_find',   name:'GuardDuty Finding',     severity:'HIGH', threat:'Various',            mitre:'T1078',    desc:'GuardDuty threat detected. Correlate with CloudTrail for context.' },
          { id:'secgroup_change',  name:'Security Group Change',  severity:'HIGH', threat:'Defense Evasion',   mitre:'T1562',    desc:'EC2 security group modified. 0.0.0.0/0 ingress = exposed port.' },
          { id:'disable_logging',  name:'CloudTrail Disabled',   severity:'CRIT', threat:'Defense Evasion',   mitre:'T1562.008',desc:'CloudTrail logging stopped. Attacker covering tracks.' },
        ]
      }
    }
  },
  gcp: {
    label: 'GCP', icon: '🔵', color: '#4285f4',
    categories: {
      audit: {
        label: 'Cloud Audit Logs', source: 'GCP Cloud Audit Logs',
        events: [
          { id:'iam_change',    name:'IAM Policy Change',    severity:'CRIT', threat:'Privilege Escalation',  mitre:'T1548',    desc:'IAM policy modified. Granting owner/admin roles = critical.' },
          { id:'sa_key',        name:'Service Account Key',  severity:'HIGH', threat:'Persistence',           mitre:'T1098',    desc:'Service account key created. Long-term credential = persistence.' },
          { id:'fw_change',     name:'Firewall Rule Change',  severity:'HIGH', threat:'Defense Evasion',      mitre:'T1562',    desc:'VPC firewall rule modified. Ingress 0.0.0.0/0 = exposed service.' },
          { id:'bucket_public', name:'GCS Bucket Made Public',severity:'CRIT', threat:'Data Exposure',        mitre:'T1530',    desc:'Cloud Storage bucket made public. Immediate data exposure.' },
          { id:'org_policy',    name:'Org Policy Violation',  severity:'CRIT', threat:'Defense Evasion',      mitre:'T1562',    desc:'Organization policy violated or deleted.' },
        ]
      }
    }
  },
  network: {
    label: 'Network', icon: '🌐', color: '#39ff14',
    categories: {
      firewall: {
        label: 'Firewall Logs', source: 'Palo Alto / Fortinet / Cisco',
        events: [
          { id:'deny_out',  name:'Outbound Denied',       severity:'MED',  threat:'C2 Block',              mitre:'T1071',    desc:'Outbound connection blocked. High frequency to same IP = C2 attempt.' },
          { id:'allow_out', name:'Suspicious Outbound',   severity:'HIGH', threat:'Exfiltration / C2',     mitre:'T1048',    desc:'Large outbound transfer to unusual destination. Exfiltration indicator.' },
          { id:'port_scan', name:'Port Scan Detected',    severity:'HIGH', threat:'Reconnaissance',        mitre:'T1046',    desc:'Sequential port connections from single source = port scan.' },
          { id:'geo_block', name:'Geo-blocked Country',   severity:'MED',  threat:'Access from High-risk', mitre:'T1078',    desc:'Access attempt from high-risk country. Correlate with auth events.' },
        ]
      },
      dns: {
        label: 'DNS Logs', source: 'DNS Server / Proxy',
        events: [
          { id:'dga',       name:'DGA Domain Query',      severity:'HIGH', threat:'C2 / Malware',          mitre:'T1568.002',desc:'Domain Generation Algorithm detected. Random-looking domains = malware C2.' },
          { id:'dns_tunnel',name:'DNS Tunneling',          severity:'HIGH', threat:'Exfiltration / C2',     mitre:'T1071.004',desc:'Unusually long DNS queries or high volume = DNS tunneling.' },
          { id:'nxdomain',  name:'High NXDOMAIN Rate',    severity:'MED',  threat:'DGA / Recon',           mitre:'T1568',    desc:'Many non-existent domain queries from one host = DGA malware.' },
        ]
      }
    }
  }
};

router.get('/', (req, res) => {
  const platform = req.query.platform;
  if (platform && LOG_LIBRARY[platform]) {
    return res.json(LOG_LIBRARY[platform]);
  }
  const summary = {};
  for (const [k, v] of Object.entries(LOG_LIBRARY)) {
    let total = 0;
    for (const cat of Object.values(v.categories)) total += cat.events.length;
    summary[k] = { label: v.label, icon: v.icon, color: v.color, totalEvents: total };
  }
  res.json({ platforms: summary });
});

router.get('/all', (req, res) => res.json(LOG_LIBRARY));

module.exports = router;
