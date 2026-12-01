# Sysmon-Splunk-SOC-Triage-Enrichment
SOC L1 triage workflow detecting obfuscated PowerShell via Sysmon and Splunk with simulated AlienVault OTX threat intel enrichment.

# SOC L1 Triage Workflow: Sysmon-to-Splunk Detection & Simulated Threat Intel Enrichment
To build hands-on experience with threat detection and incident response, I configured an end-to-end telemetry and triage workflow in a virtualized Windows environment (**X-Alpha**).

## The Challenge
Attackers frequently use obfuscated PowerShell executions (`powershell.exe -enc`) to execute payloads in memory and bypass basic detection controls. In high-volume enterprise environments, identifying these events quickly and extracting actionable context is critical for SOC analysts.

## Key Implementation Steps
* **Endpoint Telemetry:** Deployed Sysmon64 on Windows 11 (`X-Alpha`) to capture detailed process creation events (`EventCode=1`).
* **SIEM Ingestion:** Configured Splunk Enterprise inputs (`inputs.conf`) to stream `Microsoft-Windows-Sysmon/Operational` event logs directly into a dedicated `sysmon` index.
* **Detection Logic:** Engineered targeted Splunk Search Processing Language (SPL) queries targeting obfuscated command-line execution parameters.
* **Threat Intel Enrichment:** Implemented inline SPL conditional logic simulating open-source threat intelligence (OTX) enrichment, dynamically appending threat labels, severity levels (`High`), and response playbooks directly into raw telemetry.
  
## SPL Queries & Results

### 1. Sysmon Log Ingestion Verification
Configured Splunk Enterprise Data Inputs to collect `Microsoft-Windows-Sysmon/Operational` logs from `X-Alpha` into the `sysmon` index.

![Sysmon Event Log Collection Setup](screenshots/01-sysmon-log-ingestion.png)

### 2. Obfuscated PowerShell Detection Query
Targeted process creation events (`EventCode=1`) filtering for `powershell.exe` running with encoded command-line flags (`-enc` or `-encodedcommand`).

```spl
index=sysmon EventCode=1 Image="*powershell.exe" (CommandLine="*-enc*" OR CommandLine="*-encodedcommand*")
```

### 3. Inline Threat Intel Enrichment & Triage Table
Enriched matching process creation events at search time with simulated AlienVault OTX threat context, severity ratings, and recommended L1 containment actions.

```spl
index=sysmon EventCode=1 CommandLine="*-enc *"
| eval threat_label="Suspicious Encoded Command"
| eval severity="High"
| eval recommendation="Decode payload and isolate host"
| eval ThreatIntelSource="AlienVault OTX(Open Source TI)"
| table _time Computer User Image CommandLine threat_label severity recommendation ThreatIntelSource
```

![Host and Process Triage Output](screenshots/02-encoded-powershell-detection.png)

![Threat Intel Enrichment and Recommendation Output](screenshots/03-threat-intel-enrichment.png)

---

## Key Outcome
By enriching process telemetry at search time, Tier-1 analysts gain single-pane visibility into execution context, threat severity, and recommended playbooks—reducing triage time from minutes to seconds.
