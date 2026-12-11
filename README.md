# Wazuh SIEM Custom Detection Engineering Lab: Endpoint Telemetry & Adversary Emulation

## Overview
This project demonstrates end-to-end SIEM deployment, endpoint telemetry ingestion, and custom detection rule engineering using **Wazuh v4.14.11** and **Sysmon** in an isolated virtualized Active Directory lab. Custom XML detection rules mapped to the **MITRE ATT&CK** framework were authored, validated, and tested against live adversary simulations on a Windows Server 2022 Domain Controller (`DC-01`) to detect unauthorized file tampering and obfuscated PowerShell execution in real time.

---

## Lab Architecture

| Component | Hostname / IP | OS / Platform | Role & Telemetry |
| :--- | :--- | :--- | :--- |
| **SIEM Manager & Indexer** | `wazuh-server` (`10.0.2.5`) | Linux (Wazuh v4.14.11 OVA) | Centralized log analysis, custom rules engine (`wazuh-analysisd`), and Wazuh Dashboard |
| **Monitored Endpoint** | `DC-01` (`10.0.2.3`) | Windows Server 2022 Datacenter | Wazuh Agent v4.14.11, Sysmon (Process Creation Event ID 1), Real-Time File Integrity Monitoring (`syscheck`) |
| **Hypervisor Network** | Isolated NAT Network (`10.0.2.0/24`) | Oracle VirtualBox | Encrypted agent-to-manager telemetry over TCP port `1514` |

### Telemetry Flow
1. **Endpoint Instrumentation:** `DC-01` runs the Wazuh Agent alongside Sysmon to capture granular process creation command lines (`Microsoft-Windows-Sysmon/Operational`) and real-time filesystem events (`syscheck`).
2. **Secure Log Forwarding:** Endpoint events are streamed over encrypted TCP port `1514` to the Wazuh Manager (`10.0.2.5`).
3. **Rule Evaluation & Alerting:** `wazuh-analysisd` evaluates incoming JSON events against custom rules in `/var/ossec/etc/rules/local_rules.xml`, escalating matching behaviors to **Level 12 (High)** alerts enriched with MITRE ATT&CK technique IDs.

---

## Deployment & Agent Enrollment

1. **Manager Deployment (`v4.14.11`):** Deployed the Wazuh `v4.14.11` virtual appliance on an isolated host-only/NAT network (`10.0.2.5`) and verified dashboard access over HTTPS (`https://10.0.2.5`).
2. **Windows Agent Enrollment (`DC-01`):** Generated the enrollment command from **Endpoints > Deploy new agent** in the Wazuh Dashboard (`v4.14.11`) targeting Windows Server 2022 (`10.0.2.3`), installed the MSI package (`wazuh-agent-4.14.11-1.msi`) with `WAZUH_MANAGER="10.0.2.5"`, and started the service (`NET START WazuhSvc`).
3. **Sysmon & FIM Configuration:** Installed Sysmon on `DC-01` to forward `Microsoft-Windows-Sysmon/Operational` events and enabled real-time File Integrity Monitoring (`realtime="yes"`) with content diff tracking (`report_changes="yes"`) inside `C:\Program Files (x86)\ossec-agent\ossec.conf`:

```xml
<syscheck>
  <directories check_all="yes" realtime="yes" report_changes="yes">C:\SensitiveData</directories>
  <disabled>no</disabled>
</syscheck>
```

---

## Custom Detection Rules (`local_rules.xml`)

Custom rules were authored in `/var/ossec/etc/rules/local_rules.xml` under the `local,custom_lab` group and syntax-validated using `/var/ossec/bin/wazuh-analysisd -t` prior to reloading `wazuh-manager`.

### Baseline Validated Ruleset (Tested in Lab)

```xml
<group name="local,custom_lab,">
  <rule id="100002" level="12">
    <if_sid>550,553,554</if_sid>
    <field name="file" type="pcre2">(?i)C:\\SensitiveData\\</field>
    <description>HIGH: SensitiveData modified ($(file))</description>
    <mitre><id>T1565.001</id></mitre>
  </rule>

  <rule id="100003" level="12">
    <if_group>sysmon_event1</if_group>
    <field name="win.eventdata.image" type="pcre2">(?i)powershell\.exe$</field>
    <field name="win.eventdata.commandLine" type="pcre2">(?i)(-enc|-w\s+hidden)</field>
    <description>HIGH: Obfuscated Powershell on $(agent.name)</description>
    <mitre><id>T1059.001</id></mitre>
  </rule>
</group>
```

### Detection Logic Summary

| Rule ID | Severity | Parent Trigger | Detection Logic (`PCRE2`) | MITRE ATT&CK |
| :--- | :--- | :--- | :--- | :--- |
| **`100002`** | Level 12 (High) | Built-in FIM rules `550`, `553`, `554` (added/modified/deleted) | Case-insensitive match on file paths inside `C:\SensitiveData\` | **T1565.001** — Data Manipulation: Stored Data Manipulation |
| **`100003`** | Level 12 (High) | `sysmon_event1` (Sysmon Process Creation) | Target image matches PowerShell and command line flags Base64 encoding or hidden window execution | **T1059.001** — Command and Scripting Interpreter: PowerShell |

### Detection Tuning & False-Positive Reduction (Rule `100003`)
During post-validation review, an important false-positive vector was identified in the initial `(?i)(-enc|-w\s+hidden)` pattern:
* **Benign `-Encoding` Overlap:** Because `-enc` was not boundary-delimited, standard administrative commands such as `Out-File -Encoding utf8` or `Get-Content -Encoding UTF8` would trigger false positives.
* **Evasion Variants:** Attackers frequently use full parameter names (`-EncodedCommand`, `-WindowStyle Hidden`) or PowerShell Core (`pwsh.exe`) rather than only `-enc`, `-w hidden`, and `powershell.exe`.

**Hardened Production-Ready Rule `100003`:**
```xml
<rule id="100003" level="12">
  <if_group>sysmon_event1</if_group>
  <field name="win.eventdata.image" type="pcre2">(?i)(powershell|pwsh)\.exe$</field>
  <field name="win.eventdata.commandLine" type="pcre2">(?i)(\s-(enc|encodedcommand)(\s|$)|\s-(w|windowstyle)\s+hidden(\s|$))</field>
  <description>HIGH: Obfuscated or Hidden PowerShell Execution on $(agent.name)</description>
  <mitre><id>T1059.001</id></mitre>
</rule>
```

---

## Adversary Emulation & Validation

### 1. Stored Data Tampering Simulation (Rule `100002`)
A baseline sensitive file (`C:\SensitiveData\payroll.txt`) was created and subsequently appended with unauthorized data on `DC-01`:

```powershell
mkdir C:\SensitiveData -Force
"Confidential Payroll Q4" | Out-File C:\SensitiveData\payroll.txt
"FINAL LAB TEST" | Out-File C:\SensitiveData\payroll.txt -Append
```

* **Result:** Real-time FIM detected the hash and content modification immediately, triggering **Rule `100002`** at **Level 12 (High)** in the Wazuh Threat Hunting console.

### 2. Obfuscated & Hidden PowerShell Execution (Rule `100003`)
A benign Base64-encoded command (`Write-Host "Simulated Attack"`) was executed with a hidden window flag (`-w hidden -enc`) to emulate defense evasion and script obfuscation:

```powershell
powershell.exe -w hidden -enc VwByAGkAdABlAC0ASABvAHMAdAAgACIAUwBpAG0AdQBsAGEAdABlAGQAIABBAHQAdABhAGMAawAiAA==
```

* **Result:** Sysmon Event ID 1 captured the full execution string and process telemetry, triggering **Rule `100003`** at **Level 12 (High)**.

---

## Detection Proof & Telemetry Screenshots

### 1. Active Wazuh Agent Status (`DC-01` Connected — Wazuh `v4.14.11`)
![Wazuh Agent Summary](screenshots/Wazuh_01.png)

### 2. Threat Hunting Console Overview (Rules `100002` & `100003`)
![Threat Hunting Events View](screenshots/Wazuh_02_2.png)

### 3. Expanded Rule `100002` Alert Details (Real-Time FIM & Diff Telemetry)
![Rule 100002 FIM Detail](screenshots/Wazuh_03_FIM_detail.png)

### 4. Expanded Rule `100003` Alert Details (Sysmon Event ID 1 Telemetry)
![Rule 100003 Sysmon Detail](screenshots/Wazuh_04_Sysmon_detail.png)

### 5. Custom Detection Rules Configuration (`local_rules.xml`)
![Custom Detection Rules XML](screenshots/Wazuh_05_xmlfile.png)

### 6. Endpoint Real-Time FIM Configuration (`ossec.conf`)
![Endpoint Syscheck Configuration](screenshots/Wazuh_06_syscheck.png)

---

## Repository Structure

```text
├── configs/
│   ├── local_rules.xml              # Custom Wazuh XML detection rules (100002 & 100003)
│   └── ossec_fim_snippet.conf       # Windows agent real-time syscheck configuration
├── screenshots/
│   ├── Wazuh_01.png                 # Active Wazuh v4.14.11 agent registration for DC-01 (10.0.2.3)
│   ├── Wazuh_02_2.png               # Threat Hunting dashboard showing Level 12 alerts (100002 & 100003)
│   ├── Wazuh_03_FIM_detail.png      # Expanded JSON telemetry for Rule 100002 (syscheck attributes & diff)
│   ├── Wazuh_04_Sysmon_detail.png   # Expanded JSON telemetry for Rule 100003 (Sysmon Event ID 1)
│   ├── Wazuh_05_xmlfile.png         # Custom XML rules authored in /var/ossec/etc/rules/local_rules.xml
│   └── Wazuh_06_syscheck.png        # Real-time FIM directory configuration in ossec.conf
└── README.md
```

---

## Key Takeaways & Blue Team Mitigations
* **Reducing Alert Fatigue:** Default FIM rules (`550`–`554`) generate low-to-medium severity noise across broad system paths; scoping child rules with `PCRE2` path filters elevates high-business-impact directories to actionable Level 12 alerts.
* **Command-Line Visibility:** Native Windows Security logs omit granular process arguments unless explicit audit policies are enabled; pairing **Sysmon** with Wazuh provides full visibility into encoded payloads (`-enc`) and window-hiding flags (`-w hidden`).
* **Recommended Hardening:** Enforce PowerShell Constrained Language Mode, enable Script Block Logging (Event ID 4104), and restrict write permissions on sensitive directories via NTFS Access Control Lists (ACLs).

---

## Lab Scope & Limitations
* **Single Monitored Endpoint:** Telemetry was collected from one Windows Server 2022 Domain Controller (`DC-01`) rather than a multi-tier enterprise fleet with workstations and member servers.
* **Synthetic Attack Simulations:** Validation relied on controlled, benign PowerShell and file-modification commands rather than full multi-stage adversary frameworks or live malware samples.
* **Baseline Production Tuning:** Aside from the regex hardening documented for Rule `100003`, these rules have not yet been baselined against sustained enterprise administrative traffic (such as automated SCCM/GPO scripts or backup agents) that could require additional allowlisting in production.
