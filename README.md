# SOC-NextStep (v1.0.0) — Multi-SIEM SOC Alert Helper

**SOC-NextStep** helps L1 SOC analysts and cybersecurity beginners triage Windows and Linux alerts faster, correlate multi-step attacks, check external IP reputation in one click, and copy ready-to-run hunting queries matched to their team's SIEM.

- **Live Demo:** https://soc-nextstep.streamlit.app *(update after deploying if your URL differs)*
- **Repository:** https://github.com/Rajan7409/SOC-NextStep
- **Status:** `v1.0.0` (Windows & Linux Endpoints) | **`v2.0` Cloud Log Support (AWS CloudTrail) coming soon**

> **Privacy Note:** This public demo is designed for training labs, interviews, and synthetic logs. Never upload confidential corporate logs to a public web app—run the tool locally for private investigations.

---

## Key Features (v1.0.0)

- **Multi-SIEM Query Selector:** Switch all hunting queries in 1 click between **Splunk (SPL)** *(default)*, **Microsoft Sentinel (KQL)**, **IBM QRadar (AQL)**, **Elastic Security (KQL)**, and **Wazuh (Lucene)**—plus Windows PowerShell / Linux commands.
- **Multi-Row Triage & Full Log View:** Check one or multiple rows in the log table to filter the alert cards, L2 handover summary, and Navigator export strictly to your selected lines, with full horizontal scrolling for raw log entries.
- **Smart Rule-Based Incident Correlation:** Click **Auto-Correlate Incidents** to link related logs sharing suspect IPs, accounts, hosts, or `CORR-*` IDs within a 60-minute window into prioritized attack stories with chronological brute-force compromise checks and 1-click focus filtering.
- **Clean Threat Intel Enrichment:** 1-click **VirusTotal** and **AbuseIPDB** redirect buttons appear next to external public IPs (no API keys required), while private internal LAN IPs are displayed quietly as plain text.
- **Auto-Decoded PowerShell Payloads:** Decodes Base64 `-enc` / `-EncodedCommand` strings in memory and surfaces hidden attacker/C2 IPs for enrichment.
- **Beginner-Friendly L1 Guidance:** Every alert includes a plain-English *"What happened"* explanation, **30-Second L1 Checklist**, **Real Attack vs. Normal Activity**, and an **Escalate or Close?** decision guide.
- **Multi-Format Log Parser:** Handles standard (`YYYY-MM-DD HH:MM:SS`), ISO 8601 (`T`, ms, `Z`/offsets), Syslog (`Dec 23 14:05:04`), pipe-delimited, and `[HOST]` bracketed formats, with UTF-8 BOM stripping and false-positive guards for benign `.docx`/`.xlsx` files and firewall drops.
- **12 Mapped MITRE ATT&CK Chains:** Covers Brute Force (`T1110`, `T1110.001`), Encoded PowerShell (`T1059.001`), Registry Run Keys (`T1547.001`), PsExec/New Service (`T1569.002`), LSASS Dumping (`T1003.001`), RDP Lateral Movement (`T1021.001`), Scheduled Tasks (`T1053.005`), Account Creation (`T1136.001`), Phishing Macros (`T1566.001`), Unsigned Drivers (`T1562`), and Discovery (`T1087`).
- **Handover & Attack Map Export:** Generates a plain-English L1-to-L2 ticket summary and an in-memory **MITRE ATT&CK Navigator** JSON layer (`attack_layer.json`, ATT&CK v20 / Navigator v5.3.2).
- **Built-In Interview & Lab Datasets:** Includes `samples/interview_incident_case.txt` (170 lines, 3 realistic SOC cases) and `samples/enterprise_soc_logs_400.txt` (426 lines).
- **Quick Lookup & CLI Modes:** Look up Event IDs or beginner aliases (`winword`, `powershell`, `4625`, `7045`, `HIGH`) in the web dashboard, or run `attack.py` in your terminal.

---

## Project Structure

```text
SOC-NextStep/
├── .streamlit/config.toml              # Dark slate-navy & sky theme
├── data/attack_chains.json             # 12 ATT&CK chains, checklists & multi-SIEM queries
├── samples/
│   ├── interview_incident_case.txt     # 170-line 3-case interview demo dataset
│   └── enterprise_soc_logs_400.txt     # 426-line synthetic enterprise log dataset
├── app.py                              # Streamlit web dashboard
├── attack.py                           # Core matching engine & CLI mode
├── generate_logs.py                    # Synthetic enterprise log generator
└── requirements.txt                    # Pinned Python dependencies
```

---

## Run Locally

```bash
git clone [https://github.com/Rajan7409/SOC-NextStep.git](https://github.com/Rajan7409/SOC-NextStep.git)
cd SOC-NextStep
python -m pip install -r requirements.txt
python -m streamlit run app.py
```

*(On Windows, use `py` instead of `python` if needed.)*

---

## Roadmap — Coming in v2.0

- **Cloud Log Parsing:** `.json` / `.jsonl` support for **AWS CloudTrail** (`eventTime`, `eventName`, `sourceIPAddress`, `userIdentity`).
- **Cloud ATT&CK Rules:** `T1078.004` (Cloud Accounts), `T1098.001` (Additional Cloud Credentials), and `T1562.008` (Disable Cloud Logs) with cloud hunting queries.
- **Broader CSV / SIEM export normalization.**