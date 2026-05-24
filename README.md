# SIEM Attack Detection Lab

A home lab simulating a real-world attacker vs. defender scenario using Splunk as the SIEM. Attacks are launched from a Kali Linux machine against Windows Server 2022 and Ubuntu LAMP targets. Attack activity is observed through Splunk dashboards and detection searches, demonstrating how a SOC analyst would identify and attribute each attack.

---

## Architecture

![Topology](architecture/topology.png)

| VM | Role | Log Network | Attack Network |
|---|---|---|---|
| Kali Linux | Attacker | — | 10.10.10.10 |
| Windows Server 2022 | Target | 192.168.100.20 | 10.10.10.20 |
| Ubuntu LAMP | Target | 192.168.100.30 | 10.10.10.30 |
| Splunk Server | SIEM / Indexer | 192.168.100.10 | — |

**Network segmentation logic:** The attack network isolates Kali from Splunk — the attacker can reach both targets but has no visibility into the monitoring system. Logs travel over a separate internal network unreachable from Kali.

---

## Stack

| Component | Technology |
|---|---|
| SIEM | Splunk Enterprise |
| Log forwarding | Splunk Universal Forwarder |
| Windows telemetry | Sysmon + SwiftOnSecurity config |
| Web server | Apache 2.4 + PHP |
| Attacker tools | Nmap, Nikto, Hydra, CrackMapExec, enum4linux, Evil-WinRM |
| Hypervisor | VirtualBox |
| OS — Targets | Windows Server 2022, Ubuntu Server 24 |
| OS — Attacker | Kali Linux |

---

## Log Sources Configured

### Ubuntu LAMP (`inputs.conf`)
- `/var/log/apache2/access.log` → `access_combined`
- `/var/log/apache2/error.log` → `apache_error`
- `/var/log/auth.log` → `linux_secure`
- `/var/log/syslog` → `linux_syslog`

### Windows Server (`inputs.conf`)
- Windows Security Event Log → `WinEventLog:Security`
- Windows System Event Log → `WinEventLog:System`
- Windows Application Event Log → `WinEventLog:Application`
- Sysmon Operational → `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`

---

## SOC Monitoring Dashboard

Built before any attacks were run. The dashboard is what an analyst stares at — anomalies surface automatically without knowing an attack is happening.

All Splunk search queries used to build each panel are documented in [`configs/splunk-server/dashboard-searches.md`](configs/splunk-server/dashboard-searches.md).

![Dashboard Overview](images/splunk-dashboard-top.png)
![Dashboard Panels](images/splunk-dashboard-bottom.png)

| Panel | Data Source | What it detects |
|---|---|---|
| HTTP Request Volume Over Time | `access_combined` | Scanning spikes from a single IP |
| Top Attacked URIs | `access_combined` (404s) | Automated probing of known vulnerable paths |
| Failed SSH Logins Over Time | `linux_secure` | SSH brute force patterns |
| Windows Failed Logins Over Time | `WinEventLog:Security` EventCode=4625 | SMB/RDP brute force |
| XSS and Injection Attempts | `access_combined` uri_query | Injection payloads in plain text |
| Apache Error Rate Over Time | `apache_error` | Server-side errors from scanning and probing |
| Suspicious Process Activity | Sysmon EventID=1 | Post-exploitation command execution |

---

## Attacks and Detections

### 1. Nmap Reconnaissance — LAMP

```bash
nmap -sV -A 10.10.10.30
```

![Nmap Attack](images/nmap-lamp.png)

**Findings:** Port 22 (OpenSSH 10.0p2) and Port 80 (Apache 2.4.64) open. Server header exposing exact Apache version. OS fingerprinted as Linux.

**Detection:** Flat baseline → sudden spike to 29 requests in under a minute from 10.10.10.10.

![Nmap Splunk](images/splunk-nmap-lamp.png)

---

### 2. Nikto Vulnerability Scan — LAMP

```bash
nikto -h http://10.10.10.30
```

![Nikto Attack](images/nikto-lamp.png)

**Vulnerabilities found:**
- Missing `X-Frame-Options` — clickjacking risk
- Missing `X-Content-Type-Options` — MIME sniffing risk
- ETag header leaking inode data (CVE-2003-1418)
- Multiple index files present
- `OPTIONS` method enabled — exposing allowed HTTP methods

**Detection:** 8,046 requests in 30 seconds. The spike is unmistakable against a flat baseline.

![Nikto Spike](images/splunk-nikto-spike.png)

Nikto spoofs a normal browser user agent — it cannot be blocked by user agent filtering alone. Its signature is in the URL patterns it probes.

![Nikto URIs](images/splunk-nikto-uris.png)

The Apache error log captures the same attack from a different angle — nearly 900 server-side errors in under a minute, corroborating the access log spike across two independent log sources.

![Nikto Apache Errors](images/splunk-nikto-apache-errors.png)

---

### 3. XSS Injection — LAMP

```bash
curl "http://10.10.10.30/index.php?user=%3Cscript%3Ealert(1)%3C%2Fscript%3E"
# URL decoded: user=<script>alert(1)</script>
```

![XSS Attack](images/xss-attack.png)

The server echoed the payload back unescaped — the script tag was reflected in the response without sanitisation. Status 200 confirms the attack succeeded.

**Detection:** The injection payload is visible in plain text in the `uri_query` field. A status 200 response distinguishes this successful manual attack from Nikto's automated XSS probes which all returned 404.

![XSS Detected](images/splunk-xss-detected.png)

---

### 4. SSH Brute Force — LAMP

```bash
hydra -l shreyank -P /usr/share/wordlists/rockyou.txt ssh://10.10.10.30 -t 1 -w 3
```

![Hydra SSH](images/hydra-ssh-lamp.png)

**Detection:** Flat baseline with zero SSH failures until Hydra starts. The moment the attack begins, the line climbs to 23 failed attempts per minute from 10.10.10.10 — the exact start time of the attack is visible on the chart.

![SSH Brute Force](images/splunk-ssh-bruteforce.png)

---

### 5. SMB Enumeration — Windows Server

```bash
enum4linux -a 10.10.10.20
```

![Enum4linux](images/enum4linux-windows.png)

Windows Server 2022 **blocked the null session** — anonymous SMB sessions are disabled out of the box. No user enumeration was possible. This is a default Windows Server 2022 hardening behaviour.

---

### 6. SMB Brute Force — Windows Server

```bash
crackmapexec smb 10.10.10.20 -u Administrator -p /usr/share/wordlists/rockyou.txt
```

![CrackMapExec](images/crackmapexec-windows.png)

**Detection:** Windows Security EventCode 4625 (failed logon) fires on every attempt. Over 1,100 failed logins in under two minutes, all attributed to 10.10.10.10.

![SMB Brute Force](images/splunk-smb-bruteforce.png)

---

### 7. Remote Access + Post-Exploitation — Windows Server

After obtaining valid credentials, Evil-WinRM was used to establish a remote PowerShell session over WinRM:

```bash
evil-winrm -i 10.10.10.20 -u Shreyank -p <password>
```

Post-exploitation reconnaissance commands run through the remote shell:

```powershell
whoami
ipconfig
net user
net localgroup administrators
```

![Evil-WinRM Attack](images/evilwinrm-attack.png)

**Detection:** Sysmon EventID 1 (process creation) captured every command in sequence — `whoami.exe`, `ipconfig.exe`, `net.exe` — all attributed to `WIN-CV0RLQJNE47\Shreyank`. The exact time of each command is logged.

![Sysmon Processes](images/splunk-sysmon-processes.png)

This is why Sysmon matters: standard Windows Event Logs would not capture these process executions at all.

---

## Key Findings Summary

| Attack | Tool | Events Generated | Attribution |
|---|---|---|---|
| Recon scan | Nmap | 29 HTTP requests | 10.10.10.10 |
| Vulnerability scan | Nikto | 8,046 HTTP requests | 10.10.10.10 |
| XSS injection | curl | Payload in uri_query, status 200 | 10.10.10.10 |
| SSH brute force | Hydra | ~23 failed attempts/min | 10.10.10.10 |
| SMB enumeration | enum4linux | Blocked — null session denied | Windows hardening |
| SMB brute force | CrackMapExec | ~1,100 EventCode 4625 failures | 10.10.10.10 |
| Remote execution | Evil-WinRM | Process chain in Sysmon | WIN-CV0RLQJNE47\Shreyank |

---

## Security Observations

**What worked well:**
- Network segmentation protected Splunk — the attacker had no path to the monitoring system
- Sysmon with SwiftOnSecurity config dramatically reduced noise while capturing meaningful events
- Dashboard anomaly detection surfaced attacks visually — spikes stand out against a flat baseline

**What a hardened version would add:**
- Account lockout policy after 5 failed attempts — would have stopped both Hydra and CrackMapExec
- Input sanitisation on the PHP application — `htmlspecialchars()` would have blocked the XSS
- Apache headers: add `X-Frame-Options`, `X-Content-Type-Options`, disable server version disclosure
- Disable WinRM if not required — used as the remote access vector
- Splunk alerts with automatic triggers rather than dashboard-only monitoring

---

## Lessons Learned

- **Nikto spoofs its user agent** — you cannot detect scanners by user agent alone; the URL patterns are the signature
- **SMB null sessions are blocked by default on Windows Server 2022** — enum4linux failed completely without credentials
- **Sysmon is essential** — without it, the remote execution phase would have been invisible in Windows logs
- **A dashboard changes everything** — the Nikto spike is obvious at a glance; the same data buried in raw logs would take minutes to find
- **Status codes tell the story** — XSS returning 200 vs 404 immediately distinguishes a successful attack from a failed probe

---

## Repo Structure

```
siem-attack-detection-lab/
├── README.md
├── architecture/
│   └── topology.png
├── configs/
│   ├── splunk-server/
│   │   ├── server.conf
│   │   └── dashboard-searches.md
│   ├── windows-server/
│   │   ├── inputs.conf
│   │   ├── outputs.conf
│   │   └── sysmon-config.xml
│   └── lamp-server/
│       ├── inputs.conf
│       └── outputs.conf
└── images/
    ├── nmap-lamp.png
    ├── splunk-nmap-lamp.png
    ├── nikto-lamp.png
    ├── splunk-nikto-spike.png
    ├── splunk-nikto-uris.png
    ├── splunk-nikto-apache-errors.png
    ├── xss-attack.png
    ├── splunk-xss-detected.png
    ├── hydra-ssh-lamp.png
    ├── splunk-ssh-bruteforce.png
    ├── enum4linux-windows.png
    ├── crackmapexec-windows.png
    ├── splunk-smb-bruteforce.png
    ├── evilwinrm-attack.png
    ├── splunk-sysmon-processes.png
    ├── splunk-dashboard-top.png
    └── splunk-dashboard-bottom.png
```