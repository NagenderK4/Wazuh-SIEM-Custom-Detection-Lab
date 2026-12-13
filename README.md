# Wazuh SIEM Custom Detection Engineering Lab: Endpoint Telemetry & Adversary Emulation

Custom Wazuh SIEM detection rules (MITRE T1565.001 & T1059.001) using Sysmon telemetry and real-time File Integrity Monitoring on Windows Server 2022.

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
3. **Rule Evaluation & Alerting:** `wazuh-analysisd` evaluates incoming JSON events against custom rules in `/var/ossec/etc/rules/local_rules.xml`, escalating matching behaviors to **Level 12** alerts enriched with MITRE ATT&CK technique IDs.

---

## Deployment & Agent Enrollment

1. **Manager Deployment (`v4.14.11`):** Deployed the Wazuh `v4.14.11` virtual appliance (`10.0.2.5`) and verified dashboard access at `https://10.0.2.5`.
2. **Windows Agent Enrollment (`DC-01`):** Generated the enrollment command from **Endpoints > Deploy new agent** in the Wazuh Dashboard, installed the Windows MSI package targeting `WAZUH_MANAGER="10.0.2.5"`, and started the `WazuhSvc` service.
3. **Endpoint FIM Configuration (`DC-01`):** Enabled real-time File Integrity Monitoring (`realtime="yes"`) with content diff tracking (`report_changes="yes"`) inside `C:\Program Files (x86)\ossec-agent\ossec.conf`:

```xml
<syscheck>
  <directories check_all="yes" realtime="yes" report_changes="yes">C:\SensitiveData</directories>
  <disabled>no</disabled>
</syscheck>
```

---

## Custom Detection Rules (`local_rules.xml`)

Custom rules were authored in `/var/ossec/etc/rules/local_rules.xml` under the `local,custom_lab` group and syntax-validated using `/var/ossec/bin/wazuh-analysisd -t` prior to reloading `wazuh-manager`.

```xml
<group name="local,custom_lab,">
  <rule id="100002" level="12">
    <if_sid>550,553,554</if_sid>
    <field name="file" type="pcre2">(?i)C:\\SensitiveData\\</field>
    <description>CRITICAL: SensitiveData modified ($(file))</description>
    <mitre><id>T1565.001</id></mitre>
  </rule>

  <rule id="100003" level="12">
    <if_group>sysmon_event1</if_group>
    <field name="win.eventdata.image" type="pcre2">(?i)(powershell|pwsh)\.exe$</field>
    <field name="win.eventdata.commandLine" type="pcre2">(?i)(\s-(e|ec|enc|encodedcommand)\s|\s-w(indowstyle)?\s+hidden)</field>
    <description>HIGH: Obfuscated Powershell on $(agent.name)</description>
    <mitre><id>T1059.001</id></mitre>
  </rule>
</group>

```

### Detection Logic Summary

| Rule ID | Severity | Parent Trigger | Detection Logic (`PCRE2`) | MITRE ATT&CK |
| :--- | :--- | :--- | :--- | :--- |
| **`100002`** | Level 12 | Built-in FIM rules `550`, `553`, `554` (modified/deleted/added) | Case-insensitive match on file paths inside `C:\SensitiveData\` | **T1565.001**: Data Manipulation: Stored Data Manipulation |
| **`100003`** | Level 12 | `sysmon_event1` (Sysmon Process Creation) | Image ends with `powershell.exe` or `pwsh.exe` and the command line contains the whole flags `-e`, `-ec`, `-enc`, `-EncodedCommand`, `-w hidden`, or `-WindowStyle Hidden` | **T1059.001**: Command and Scripting Interpreter: PowerShell |

### Tuning Note & Known Pattern Limitations
- **False-positive reduction (`-Encoding` vs. `-EncodedCommand`):** An unanchored pattern such as `-enc` would also match benign administrative parameters like `-Encoding` (for example, `Out-File -Encoding utf8`). Rule `100003` matches the encoded-command abbreviations (`-e`, `-ec`, `-enc`, `-EncodedCommand`) only as whole whitespace-delimited flags. This was tested: the benign `Out-File -Encoding utf8` command did not trigger the rule.
- **Sysmon launch behavior:** Depending on the Sysmon configuration, direct `powershell.exe` to `powershell.exe` launches may be filtered as interactive noise. The hardened-rule retests were therefore launched through `cmd.exe /c`, which also resembles real attacker process trees (scheduled tasks, Office macros, batch stagers) and reliably produces Sysmon Event ID 1 telemetry.
- **Known evasion limits:** PowerShell accepts other partial parameter prefixes (such as `-en` or `-enco`) and string concatenation or tick/caret obfuscation that can bypass a static command-line regex. Legitimate admin scripts that use `-WindowStyle Hidden` can also trigger this rule, so a production deployment would allow-list approved parent processes or signed script paths. Pairing this rule with **PowerShell Script Block Logging (Event ID 4104)** and behavior-based detections closes the gap.

---

## Adversary Emulation & Validation

### 1. Stored Data Tampering Simulation (Rule `100002`)
A baseline sensitive file (`C:\SensitiveData\payroll.txt`) was created and then appended with unauthorized data on `DC-01`:

```powershell
mkdir C:\SensitiveData -Force
"Confidential Payroll Q4" | Out-File C:\SensitiveData\payroll.txt
"FINAL LAB TEST" | Out-File C:\SensitiveData\payroll.txt -Append
```

- **Result:** Real-time FIM detected the hash and content modification immediately, triggering **Rule `100002`** (`CRITICAL: SensitiveData modified (c:\sensitivedata\payroll.txt)`) at Level 12 in the Wazuh Threat Hunting console.

### 2. Obfuscated & Hidden PowerShell Execution (Rule `100003`)
**Initial test:** a benign Base64-encoded command (`Write-Host "Simulated Attack"`) was launched with a hidden window and encoded command flags to emulate defense evasion:

```powershell
powershell.exe -w hidden -enc VwByAGkAdABlAC0ASABvAHMAdAAgACIAUwBpAG0AdQBsAGEAdABlAGQAIABBAHQAdABhAGMAawAiAA==
```

**Hardened-rule retest:** after tightening the regex, three variants were launched through `cmd.exe /c`, plus one benign command to confirm it is excluded:

```powershell
# True-positive variants (each triggered Rule 100003 at Level 12)
cmd.exe /c "powershell.exe -ec VwByAGkAdABlAC0ASABvAHMAdAAgACIAVABlAHMAdAAiAA=="
cmd.exe /c "powershell.exe -e VwByAGkAdABlAC0ASABvAHMAdAAgACIAVABlAHMAdAAiAA=="
cmd.exe /c "powershell.exe -WindowStyle Hidden -Command Write-Host HiddenTest"

# False-positive exclusion check (did NOT trigger Rule 100003)
"benign test" | Out-File C:\test.txt -Encoding utf8
Remove-Item C:\test.txt -Force
```

- **Result:** Sysmon Event ID 1 captured the full execution strings and **Rule `100003`** (`HIGH: Obfuscated Powershell on DC-01`) fired at Level 12 for every obfuscated or hidden-window variant, while `Out-File -Encoding utf8` was ignored.

---

## SOC Triage Notes

| Alert | What to check | Likely response |
| :--- | :--- | :--- |
| **Rule `100002`** (sensitive file modified) | Who changed the file and which process did it (`syscheck` attributes); compare the content diff against the previous version; check for an approved change | Restore the file from backup, identify the account that made the change, review that account's recent logons |
| **Rule `100003`** (encoded or hidden PowerShell) | Parent process, full command line, decoded Base64 payload, the user and host involved | Decode the payload first; if it enumerates the host, downloads content, or dumps credentials, isolate the host and escalate |

---

## Detection Proof & Telemetry Screenshots

### 1. Active Wazuh Agent Status (`DC-01` Connected, `v4.14.11`)
![Wazuh Agent Summary](screenshots/Wazuh_01.png)

### 2. Threat Hunting Console: FIM & Initial Detections (Rules `100002` & `100003`)
![Threat Hunting Events View - FIM and Initial Alerts](screenshots/Wazuh_02.png)

### 3. Threat Hunting Console: Hardened PowerShell Detection (Rule `100003`, 3 True Positives)
![Threat Hunting Events View - Hardened Rule 100003](screenshots/Wazuh_02-A.png)

### 4. Expanded Rule `100002` Alert Details (Real-Time FIM & Diff Telemetry)
![Rule 100002 FIM Detail](screenshots/Wazuh_03_FIM_detail.png)

### 5. Expanded Rule `100003` Alert Details (Sysmon Event ID 1 Telemetry)
![Rule 100003 Sysmon Detail](screenshots/Wazuh_04_Sysmon_detail.png)

### 6. Custom Detection Rules Configuration (`local_rules.xml`)
![Custom Detection Rules XML](screenshots/Wazuh_05_xmlfile.png)

### 7. Endpoint Real-Time FIM Configuration (`ossec.conf`)
![Endpoint Syscheck Configuration](screenshots/Wazuh_06_syscheck.png)

---

## Related Lab: Cross-SIEM Comparison
The same encoded PowerShell technique (`T1059.001`) was also detected on the same Domain Controller in my [Splunk & Sysmon SOC Threat Detection Lab](https://github.com/NagenderK4/Splunk-SOC-Threat-Detection-Lab) using an SPL search over Sysmon Event ID 1. In Splunk, the detection is an analyst-authored search run on demand or as a scheduled alert. In Wazuh, it is an XML rule evaluated automatically by `wazuh-analysisd` as events arrive, with the MITRE ATT&CK technique attached directly to the alert.

---

## Limitations
- **Single monitored endpoint:** All telemetry comes from one Domain Controller (`DC-01`) in an isolated lab rather than a multi-tier enterprise fleet.
- **Simulated attacks only:** Validation used benign test payloads, not multi-stage adversary frameworks or live malware.
- **Not production-tuned:** Rules were validated against lab traffic and would need enterprise baselining, agent groups, and allow-lists for approved administrative scripts.

---

## Repository Structure

```text
├── configs/
│   ├── local_rules.xml              # Custom Wazuh XML detection rules (100002 & 100003)
│   └── ossec_fim_snippet.conf       # Windows agent real-time syscheck configuration
├── screenshots/
│   ├── Wazuh_01.png                 # Active Wazuh v4.14.11 agent registration for DC-01 (10.0.2.3)
│   ├── Wazuh_02.png                 # Threat Hunting dashboard: Rule 100002 (FIM) & initial detections
│   ├── Wazuh_02-A.png               # Threat Hunting dashboard: 3 validated Rule 100003 alerts
│   ├── Wazuh_03_FIM_detail.png      # Expanded JSON telemetry for Rule 100002 (syscheck attributes & diff)
│   ├── Wazuh_04_Sysmon_detail.png   # Expanded JSON telemetry for Rule 100003 (Sysmon Event ID 1)
│   ├── Wazuh_05_xmlfile.png         # Custom XML rules in /var/ossec/etc/rules/local_rules.xml
│   └── Wazuh_06_syscheck.png        # Real-time FIM directory configuration in ossec.conf
└── README.md
```

---

## Key Takeaways & Blue Team Mitigations
- **Reducing alert fatigue:** Default FIM rules (`550`–`554`) generate low-to-medium severity noise across broad system paths; scoping child rules with `PCRE2` path filters elevates high-business-impact directories to actionable Level 12 alerts.
- **Command-line visibility:** Native Windows Security logs omit granular process arguments unless explicit audit policies are enabled; pairing **Sysmon** with Wazuh gives full visibility into encoded payloads (`-e`, `-ec`, `-enc`, `-EncodedCommand`) and window-hiding flags (`-w hidden`, `-WindowStyle Hidden`).
- **Recommended hardening:** Enforce PowerShell Constrained Language Mode, enable Script Block Logging (Event ID 4104), and restrict write permissions on sensitive directories via NTFS Access Control Lists (ACLs).
