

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

















