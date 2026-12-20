# Microsoft Sentinel SOC Monitoring & Brute-Force Detection

## Project Overview

This hands-on cybersecurity home lab demonstrates a Security Operations Center (SOC) investigation workflow using Microsoft Sentinel, Azure Log Analytics, and Kusto Query Language (KQL).

The objective was to identify repeated authentication failures, detect potential brute-force activity, and investigate successful authentication following repeated failed login attempts.

The investigation uses synthetic Windows authentication events created through KQL datatable.

| Project Details | Description |
|---|---|
| Project Type | Cybersecurity Home Lab |
| SIEM Platform | Microsoft Sentinel |
| Query Language | Kusto Query Language (KQL) |
| Data Source | Synthetic Windows Authentication Events |
| Security Focus | Threat Detection, Alert Triage, Incident Investigation |
| Investigation Type | Potential Brute-Force Authentication Activity |
| Environment | Simulated Lab Environment |
| MITRE ATT&CK | T1110 - Brute Force |

## Tools and Technologies

- Microsoft Sentinel
- Azure Log Analytics
- Kusto Query Language (KQL)
- Windows Security Event IDs 4625 and 4624
- KQL Datatable
- KQL Join Operations
- MITRE ATT&CK Framework

## Project Objectives

- Create synthetic Windows authentication events.
- Identify failed and successful authentication events.
- Detect repeated authentication failures.
- Investigate suspicious source IP addresses and accounts.
- Analyze authentication timestamps.
- Correlate failed authentication with subsequent successful authentication.
- Assess potential security risks.
- Document investigation findings and recommended response actions.

## Investigation Workflow

1. Synthetic authentication event creation
2. Initial KQL query execution
3. Failed authentication detection
4. Source IP and account investigation
5. Authentication timeline analysis
6. Successful login correlation
7. Incident triage and severity assessment
8. Investigation documentation

## 1. Initial KQL Query

An initial KQL print query was executed to verify query execution within the Microsoft Sentinel Logs environment.

Synthetic authentication events were subsequently created using the KQL datatable operator.

### Windows Security Event IDs

| Event ID | Description |
|---|---|
| 4625 | Failed account logon |
| 4624 | Successful account logon |

### Investigation Evidence

![Initial KQL Query](./screenshots/01-Sentinel-First-KQL-Query.png)

## 2. Potential Brute-Force Detection

KQL was used to identify repeated failed authentication attempts associated with the same source IP address and user account.

The original detection query filtered Windows Event ID 4625, grouped authentication events by account and IP address, and identified groups containing five or more failed attempts.

### Observed Detection Results

| Investigation Field | Observed Value |
|---|---|
| Account | admin |
| Source IP Address | 192.0.2.10 |
| Failed Authentication Attempts | 6 |
| Detection Threshold | 5 failed attempts |
| First Failed Login | 10:00 UTC |
| Last Failed Login | 10:05 UTC |
| Activity Duration | 5 minutes |

The source IP address 192.0.2.10 belongs to a range reserved for documentation purposes and does not represent a confirmed malicious source.

### Detection Evidence

![Brute-Force Detection](./screenshots/02-Sentinel-Brute-Force-Detection.png)

### Enhanced Detection Logic

The enhanced KQL query introduces:

- Configurable failed authentication threshold.
- Fixed 10-minute detection buckets.
- First and last failed authentication timestamps.
- Authentication failure duration.
- Structured detection output.

[View Brute-Force Detection Query](./KQL-Queries/Brute-Force-Detection.kql)

The enhanced query requires execution and validation against the synthetic dataset. The screenshot above documents the original tested query.

## 3. Authentication Event Investigation

Further investigation focused on the timing and frequency of failed authentication events.

KQL aggregation functions were used to calculate the first failed authentication timestamp, last failed authentication timestamp, total failed attempts, and activity duration.

### Investigation Results

| Investigation Field | Observed Value |
|---|---|
| Account | admin |
| Source IP | 192.0.2.10 |
| Failed Attempts | 6 |
| First Failure | 10:00 UTC |
| Last Failure | 10:05 UTC |
| Duration | 5 minutes |

### Investigation Evidence

![Authentication Event Investigation](./screenshots/03-Sentinel-Login-Investigation.png)

Repeated authentication failures within a short period may indicate potential password-guessing activity. Additional context is required to determine whether the activity is malicious.

## 4. Successful Login Correlation

Further investigation identified successful authentication following repeated failed login attempts.

The KQL inner join operator was used to correlate failed and successful authentication events using the same account and source IP address.

### Correlation Logic

- Identify failed authentication events using Event ID 4625.
- Identify successful authentication events using Event ID 4624.
- Match failed and successful events by account and source IP address.
- Require successful authentication to occur after the last failed login.
- Require successful authentication to occur within 10 minutes of the last failure.

### Authentication Timeline

Date: November 17, 2026

| Time (UTC) | Observed Activity |
|---|---|
| 10:00 | First failed authentication |
| 10:01 | Second failed authentication |
| 10:02 | Third failed authentication |
| 10:03 | Fourth failed authentication |
| 10:04 | Fifth failed authentication |
| 10:05 | Sixth and final failed authentication |
| 10:06 | Successful authentication |

### Correlation Results

| Investigation Field | Result |
|---|---|
| Affected Account | admin |
| Source IP Address | 192.0.2.10 |
| Total Failed Attempts | 6 |
| Subsequent Successful Login | Observed |
| Time Between Last Failure and Success | 1 minute |
| Account Compromise | Not Confirmed |

### Correlation Evidence

![Successful Login Correlation](./screenshots/04-Sentinel-Successful-Login-Detection.png)

### Enhanced Correlation Logic

The enhanced KQL correlation query introduces configurable detection parameters, fixed 10-minute failure buckets, first and last failure timestamps, time-to-success calculations, and suggested severity fields.

[View Successful Login Correlation Query](./KQL-Queries/Successful-Login-Correlation.kql)

The enhanced query requires retesting. The screenshot documents the original successful correlation result.

## 5. MITRE ATT&CK Mapping

| Category | Mapping |
|---|---|
| Tactic | Credential Access |
| Tactic ID | TA0006 |
| Technique | Brute Force |
| Technique ID | T1110 |
| Potential Sub-technique | Password Guessing |
| Sub-technique ID | T1110.001 |

The observed authentication pattern is consistent with potential password-guessing activity.

This mapping represents a suspected adversary technique rather than confirmed malicious activity.

### References

- [Credential Access - TA0006](https://attack.mitre.org/tactics/TA0006/)
- [Brute Force - T1110](https://attack.mitre.org/techniques/T1110/)
- [Password Guessing - T1110.001](https://attack.mitre.org/techniques/T1110/001/)

## 6. SOC Incident Triage

| Incident Field | Assessment |
|---|---|
| Incident ID | SOC-LAB-001 |
| Detection Name | Potential Brute-Force Activity Followed by Successful Login |
| Category | Suspicious Authentication |
| Suggested Severity | Medium |
| Source IP Address | 192.0.2.10 |
| Affected Account | admin |
| Failed Authentication Attempts | 6 |
| Subsequent Successful Login | Observed |
| Classification | Suspicious Authentication Pattern |
| Account Compromise | Not Confirmed |
| Lab Investigation Status | Completed |
| Recommended Action | Further Investigation in a Real SOC |

### Severity Justification

Repeated failed authentication followed by successful authentication may indicate an increased risk of unauthorized access.

The admin account warrants additional investigation, although its actual privileges have not been verified.

Medium severity is an illustrative lab assessment rather than a production incident classification.

## 7. Recommended SOC Response

If similar activity were detected in a production environment:

1. Validate the original authentication events and timestamps.
2. Review the affected account's authentication history.
3. Investigate the source endpoint and associated network activity.
4. Verify whether the successful authentication was authorized.
5. Confirm the privileges associated with the affected account.
6. Review available endpoint and identity security telemetry.
7. Investigate activity following the successful authentication.
8. Escalate unresolved suspicious activity according to incident response procedures.
9. Recommend credential reset, session revocation, or appropriate containment if unauthorized activity is confirmed.
10. Document investigation findings and recommended actions.

These actions are recommendations only. No production containment, escalation, or remediation was performed.

## 8. Potential False Positives

Repeated authentication failures may also result from:

- Incorrect passwords entered by legitimate users.
- Expired passwords.
- Outdated stored credentials.
- Misconfigured applications or services.
- Automated authentication retries.
- Legitimate administrative activity.

Additional evidence is required to distinguish suspicious authentication from confirmed malicious activity.

## 9. Detection Limitations

- The investigation uses a limited synthetic dataset rather than production security logs.
- No live Windows log ingestion was demonstrated.
- Account privileges were not independently verified.
- Endpoint and identity security telemetry were unavailable.
- The source IP address is reserved for documentation purposes.
- Fixed detection buckets may miss activity across time boundaries.
- Detection thresholds require validation and tuning before operational use.
- The enhanced KQL queries require execution and retesting.
- No scheduled Sentinel analytics rule or automated incident creation was demonstrated.
- Successful authentication following repeated failures does not confirm account compromise.

## 10. SOC Incident Investigation Report

A structured SOC incident investigation report documents the investigation findings, supporting screenshot evidence, analytical methodology, severity assessment, MITRE ATT&CK mapping, and recommended response actions.

[View Full SOC Incident Investigation Report (PDF)](./Microsoft_Sentinel_SOC_Incident_Report.pdf)

## 11. Reusable KQL Queries

| Query File | Purpose |
|---|---|
| [Brute-Force Detection](./KQL-Queries/Brute-Force-Detection.kql) | Identify repeated failed authentication attempts |
| [Successful Login Correlation](./KQL-Queries/Successful-Login-Correlation.kql) | Correlate failed authentication with subsequent successful authentication |

### Query Validation Status

The original KQL query outputs are documented in the investigation screenshots.

Enhanced versions are included for further lab testing and are not represented as production-validated detection rules.

## 12. Future Improvements

- Execute and validate the enhanced KQL detection queries.
- Test detection logic against additional benign and suspicious authentication scenarios.
- Evaluate false positives and threshold tuning.
- Integrate Windows Security Event Logs into Azure Log Analytics.
- Configure scheduled Microsoft Sentinel analytics rules.
- Develop Microsoft Sentinel workbooks for authentication monitoring.
- Incorporate additional identity and endpoint telemetry.
- Explore automated incident response using Microsoft Sentinel playbooks.

## 13. Skills Demonstrated

- Security Information and Event Management (SIEM)
- Microsoft Sentinel
- Azure Log Analytics
- Kusto Query Language (KQL)
- Authentication Log Analysis
- Security Monitoring
- Threat Detection
- Brute-Force Pattern Detection
- Authentication Event Correlation
- KQL Aggregation and Join Operations
- SOC Alert Triage
- Incident Investigation
- MITRE ATT&CK Mapping
- Incident Reporting
- Security Investigation Documentation

## Repository Structure

```text
Microsoft-Sentinel-SOC-Detection/
├── README.md
├── Microsoft_Sentinel_SOC_Incident_Report.pdf
├── KQL-Queries/
│   ├── Brute-Force-Detection.kql
│   └── Successful-Login-Correlation.kql
└── screenshots/
    ├── 01-Sentinel-First-KQL-Query.png
    ├── 02-Sentinel-Brute-Force-Detection.png
    ├── 03-Sentinel-Login-Investigation.png
    └── 04-Sentinel-Successful-Login-Detection.png
```

## Project Outcome

This project demonstrates foundational SOC Analyst Level 1 competencies through Microsoft Sentinel, KQL-based authentication analysis, suspicious activity detection, event correlation, and incident investigation documentation.

### Key Results

- Successfully executed KQL queries in Microsoft Sentinel.
- Created and investigated synthetic Windows authentication events.
- Identified six failed authentication attempts involving the admin account.
- Analyzed authentication failures spanning five minutes.
- Correlated successful authentication occurring one minute after the final failure.
- Mapped the suspected authentication pattern to MITRE ATT&CK.
- Documented investigation findings and supporting evidence.
- Developed reusable KQL queries for further detection testing.
- Created a structured SOC incident investigation report.

## Disclaimer

This project was conducted in a controlled cybersecurity learning environment for educational and professional portfolio development purposes.

All authentication events are synthetic.

This investigation does not represent an actual organizational security breach, confirmed account compromise, or production incident response activity.

## Author

**Fhariyazunnisa Abdul**

M.S. in Management Information Systems  
Auburn University at Montgomery

Entry-Level Cybersecurity | Security Operations | Threat Detection

### Professional Links

- [Portfolio](https://fhariyaz0802-dev.github.io/portfolio-site/)
- [GitHub](https://github.com/fhariyaz0802-dev)
- [TryHackMe](https://tryhackme.com/p/fhariyazabdul)


