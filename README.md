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
3. **Rule Evaluation & Alerting:** `wazuh-analysisd` evaluates incoming JSON events against custom rules in `/var/ossec/etc/rules/local_rules.xml`, escalating matching behaviors to **Level 12** alerts enriched with MITRE ATT&CK technique IDs.

---

## Deployment & Agent Enrollment

1. **Manager Deployment (`v4.14.11`):** Deployed the Wazuh `v4.14.11` virtual appliance (`10.0.2.5`) and verified dashboard access at `https://10.0.2.5`.
2. **Windows Agent Enrollment (`DC-01`):** Generated the enrollment command from **Endpoints > Deploy new agent** in the Wazuh Dashboard (`v4.14.11`), installed the Windows MSI package targeting `WAZUH_MANAGER="10.0.2.5"`, and started the `WazuhSvc` service.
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
    <description>HIGH: SensitiveData modified ($(file))</description>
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
| **`100002`** | Level 12 | Built-in FIM rules `550`, `553`, `554` (modified/deleted/added) | Case-insensitive match on file paths inside `C:\SensitiveData\` | **T1565.001** — Data Manipulation: Stored Data Manipulation |
| **`100003`** | Level 12 | `sysmon_event1` (Sysmon Process Creation) | Image ends with `powershell.exe` or `pwsh.exe` and command line contains whole flags `-e`, `-ec`, `-enc`, `-EncodedCommand`, `-w hidden`, or `-WindowStyle Hidden` | **T1059.001** — Command and Scripting Interpreter: PowerShell |

### Tuning Note & Known Pattern Limitations
* **False-Positive Reduction (`-Encoding` vs. `-EncodedCommand`):** An unanchored pattern such as `-enc` would also match benign administrative parameters like `-Encoding` (for example, `Out-File -Encoding utf8`). Rule `100003` matches the common encoded-command abbreviations (`-e`, `-ec`, `-enc`, `-EncodedCommand`) only as whole whitespace-delimited flags, which was verified not to trigger on `Out-File -Encoding utf8`.
* **Sysmon Parent-Child Telemetry Behavior:** Modular Sysmon configurations frequently exclude direct `powershell.exe` -> `powershell.exe` child console spawns to reduce interactive noise while capturing `cmd.exe` -> `powershell.exe` spawns. Emulating execution via `cmd.exe /c` mirrors realistic attacker process trees (such as scheduled tasks, Office macros, or batch stagers) and ensures Sysmon Event ID 1 telemetry is generated.
* **Known Pattern Evasion Limits:** PowerShell accepts additional partial parameter prefixes (such as `-en` or `-enco`) as well as string concatenation and tick/caret obfuscation that can bypass static command-line regexes. Furthermore, legitimate administrative scripts using `-WindowStyle Hidden` can still trigger this rule and would require baseline allowlisting by parent process or signed script path in production. Pairing Sysmon process creation rules with **PowerShell Script Block Logging (Event ID 4104)** and behavior-based detections closes this visibility gap.

---

## Adversary Emulation & Validation

### 1. Stored Data Tampering Simulation (Rule `100002`)
A baseline sensitive file (`C:\SensitiveData\payroll.txt`) was created and subsequently appended with unauthorized data on `DC-01`:

```powershell
mkdir C:\SensitiveData -Force
"Confidential Payroll Q4" | Out-File C:\SensitiveData\payroll.txt
"FINAL LAB TEST" | Out-File C:\SensitiveData\payroll.txt -Append
```

* **Result:** Real-time FIM detected the hash and content modification immediately, triggering **Rule `100002`** (`HIGH: SensitiveData modified (c:\sensitivedata\payroll.txt)`) at Level 12 in the Wazuh Threat Hunting console.

### 2. Obfuscated & Hidden PowerShell Execution (Rule `100003`)
Benign Base64-encoded commands (`Write-Host "Test"` / `Write-Host "Simulated Attack"`) and hidden-window flags were executed via `cmd.exe /c` across common parameter abbreviations (`-ec`, `-e`, `-w hidden -enc`, and `-WindowStyle Hidden`), alongside a benign `-Encoding utf8` command to confirm exclusion:

```powershell
# True-positive variants (all triggered Rule 100003 at Level 12)
cmd.exe /c "powershell.exe -ec VwByAGkAdABlAC0ASABvAHMAdAAgACIAVABlAHMAdAAiAA=="
cmd.exe /c "powershell.exe -e VwByAGkAdABlAC0ASABvAHMAdAAgACIAVABlAHMAdAAiAA=="
cmd.exe /c "powershell.exe -WindowStyle Hidden -Command Write-Host HiddenTest"

# False-positive exclusion check (did NOT trigger Rule 100003)
"benign test" | Out-File C:\test.txt -Encoding utf8
Remove-Item C:\test.txt -Force
```

* **Result:** Sysmon Event ID 1 captured the full execution strings and triggered **Rule `100003`** (`HIGH: Obfuscated Powershell on DC-01`) at Level 12 for all tested obfuscated/hidden variants while ignoring `Out-File -Encoding utf8`.

---

## Detection Proof & Telemetry Screenshots


### 1. Active Wazuh Agent Status (`DC-01` Connected — `v4.14.11`)
![Wazuh Agent Summary](screenshots/Wazuh_01.png)

### 2. Threat Hunting Console Overview — FIM & Initial Detections (`Rule 100002` & `100003`)
![Threat Hunting Events View - FIM and Initial Alerts](screenshots/Wazuh_02.png)

### 3. Threat Hunting Console Overview — Hardened PowerShell Detection (`Rule 100003` — 3 True Positives)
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
The same encoded PowerShell technique (`T1059.001`) was also detected on the same Domain Controller in my **Splunk & Sysmon SOC Threat Detection Lab** using an SPL search over Sysmon Event ID 1. In Splunk, the detection is an analyst-authored search query executed on demand or via scheduled alerts, whereas in Wazuh it is an inline XML rule evaluated automatically by `wazuh-analysisd` as events arrive, with MITRE ATT&CK metadata enriched directly into the alert payload.

---

## Limitations
* **Single Monitored Endpoint:** All telemetry comes from one Domain Controller (`DC-01`) in an isolated lab rather than a multi-tier enterprise fleet.
* **Simulated Attacks Only:** Validation relied on benign test payloads rather than multi-stage adversary frameworks or live malware.
* **Not Production-Tuned:** Rules were validated against lab traffic and would require enterprise baselining, agent configuration groups, and allowlists for approved administrative scripts in a production environment.

---
## Repository Structure

```text
├── configs/
│   ├── local_rules.xml              # Custom Wazuh XML detection rules (100002 & 100003)
│   └── ossec_fim_snippet.conf       # Windows agent real-time syscheck configuration
├── screenshots/
│   ├── Wazuh_01.png                 # Active Wazuh v4.14.11 agent registration for DC-01 (10.0.2.3)
│   ├── Wazuh_02.png                 # Threat Hunting dashboard showing Rule 100002 (FIM) & initial detections
│   ├── Wazuh_02-A.png               # Threat Hunting dashboard showing all 3 validated Rule 100003 alerts
│   ├── Wazuh_03_FIM_detail.png      # Expanded JSON telemetry for Rule 100002 (syscheck attributes & diff)
│   ├── Wazuh_04_Sysmon_detail.png   # Expanded JSON telemetry for Rule 100003 (Sysmon Event ID 1)
│   ├── Wazuh_05_xmlfile.png         # Custom XML rules authored in /var/ossec/etc/rules/local_rules.xml
│   └── Wazuh_06_syscheck.png        # Real-time FIM directory configuration in ossec.conf
└── README.md
```
---

## Key Takeaways & Blue Team Mitigations
* **Reducing Alert Fatigue:** Default FIM rules (`550`–`554`) generate low-to-medium severity noise across broad system paths; scoping child rules with `PCRE2` path filters elevates high-business-impact directories to actionable Level 12 alerts.
* **Command-Line Visibility:** Native Windows Security logs omit granular process arguments unless explicit audit policies are enabled; pairing **Sysmon** with Wazuh provides full visibility into encoded payloads (`-e`, `-ec`, `-enc`, `-EncodedCommand`) and window-hiding flags (`-w hidden`, `-WindowStyle Hidden`).
* **Recommended Hardening:** Enforce PowerShell Constrained Language Mode, enable Script Block Logging (Event ID 4104), and restrict write permissions on sensitive directories via NTFS Access Control Lists (ACLs).
