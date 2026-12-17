

# Lab 06: SOC Alert Triage & Incident Investigation (Splunk)

**Analyst:** Mohamed Koko

**Date:** December 2026

**Role Focus:** Tier 1 SOC Analyst / Security Operations  

**Tools:** Splunk Enterprise (Docker), SPL (Search Processing Language)  

**Focus Areas:** Log Ingestion, Alert Triage, False vs. True Positive Analysis, IOC Extraction, Incident Timeline & Reporting  

## Overview
This lab simulates a Tier 1 Security Operations Center (SOC) investigation workflow using a locally hosted Splunk Enterprise instance. Raw security telemetry is ingested into Splunk, queried with SPL to filter normal activity, and triaged to determine whether alerts represent benign false positives or true security incidents. Identified threats are scoped through Indicators of Compromise (IOCs), reconstructed into an attack timeline, and documented with actionable remediation recommendations.

## Objectives
- Deploy and manage a containerized Splunk Enterprise SIEM instance via Docker Desktop.
- Ingest and normalize security log datasets for structured searching.
- Write SPL queries to hunt for anomalies, brute-force attempts, suspicious execution, and lateral movement.
- Classify alerts accurately as true positives or false positives with supporting evidence.
- Produce a clear incident triage report detailing root cause, impact, IOCs, and remediation steps.

## Lab Environment
- **SIEM Platform:** Splunk Enterprise (`splunk/splunk:latest`)
- **Hosting:** Docker Desktop on Windows (WSL 2 backend)
- **Web Interface:** `http://localhost:8000`


---

Failed Authentication Analysis

Filtered failed authentication events by source IP, target host, and username to identify brute-force activity and separate external threats from internal scanning noise.

source="soc_logs.csv" event_type="auth" status="failed"
| stats count by src_ip, host, user
| sort -count

<img width="2310" height="2052" alt="image" src="https://github.com/user-attachments/assets/b299b4fd-9aa0-4048-a63a-0624a8b96b94" />

Findings:

185.220.101.45: Recorded 5 failed login attempts across five accounts (root, admin, deploy, ubuntu, and j.miller), consistent with credential guessing/brute-force activity.

10.0.2.50: Recorded 2 failed login attempts under svc_nessus, consistent with authorized vulnerability scanner activity rather than an attack.

---

Successfull access

Queried all activity associated with 185.220.101.45 and SRV-WEB01 to determine whether credential-guessing attempts resulted in a successful login and what actions followed.

source="soc_logs.csv" (src_ip="185.220.101.45" OR dest_ip="185.220.101.45" OR host="SRV-WEB01")
| table timestamp, src_ip, dest_ip, user, event_type, action, status, process, details
| sort timestamp

<img width="2558" height="2049" alt="image" src="https://github.com/user-attachments/assets/9397d7e2-7d37-435d-8432-fe15c99e0d08" />

Findings:

Account Compromise (j.miller): Following five failed SSH attempts across root, admin, deploy, ubuntu, and j.miller, 185.220.101.45 achieved a successful login as j.miller (Accepted password for j.miller) on SRV-WEB01. Because it immediately followed multi-account guessing from an external IP, this is flagged as a true-positive compromise.

Execution & Exfiltration: After the login, SRV-WEB01 executed hidden, Base64-encoded PowerShell (powershell -nop -w hidden -enc ...) under j.miller, followed by an allowed outbound transfer of 482MB from 10.0.0.12 (SRV-WEB01) to 185.220.101.45 on port 4444.


---

Containment & Remediation

Terminate active sessions for j.miller: Immediately cuts off any ongoing interactive or scripted access tied to the compromised account.

Disable j.miller's credentials: Prevents the attacker from re-authenticating while investigation and cleanup are underway.

Reset j.miller's credentials (with MFA enforced): Ensures the guessed/compromised password can no longer be used once the account is restored.

Block 185.220.101.45 at the firewall: Stops further inbound attempts and outbound traffic to the known malicious external IP.

Assess business impact before isolating SRV-WEB01 (10.0.0.12) and verify usage of TCP port 4444: Balances operational continuity with containment by confirming critical server dependencies and ensuring blocking port 4444 will not disrupt legitimate services.

---

Impact Scoping & Data Limitations

Lab Data Limitation: Due to the scope and telemetry limitations of soc_logs.csv, file-level details, command payloads, and network packet contents for the 482MB outbound transfer to 185.220.101.45 on TCP port 4444 cannot be determined from the available dataset alone.

Severity Assessment Objective: Establishing the exact data or files included in the outbound transfer is necessary to evaluate confidentiality impact, regulatory or business exposure, and overall incident severity.

Planned Network Telemetry Review (PCAP & Proxy Logs): In an environment with full packet captures (PCAP) or proxy/network logs, the next step is to inspect traffic sent over TCP port 4444 to identify file transfers, compressed archives (such as .zip, .7z, or .tar), database dumps, or raw payload streams.

Planned Host & Endpoint Telemetry Review: Where host file-access, audit, or endpoint logs are available, the next step is to examine activity on SRV-WEB01 (10.0.0.12) prior to 08:46:19Z to identify files read, archived, or staged under the j.miller context or by powershell.exe.











