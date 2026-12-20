# Microsoft Sentinel SOC Monitoring & Brute-Force Detection

## Project Overview

This hands-on cybersecurity portfolio project demonstrates a Security Operations Center (SOC) monitoring and investigation workflow using Microsoft Sentinel, Azure Log Analytics, and Kusto Query Language (KQL).

The objective was to identify repeated authentication failures, detect potential brute-force activity, investigate suspicious login patterns, and correlate failed authentication attempts with subsequent successful authentication.

The investigation was conducted using simulated Windows authentication events created through KQL datatable.

| Project Details | Description |
|---|---|
| Project Type | Cybersecurity Home Lab |
| Platform | Microsoft Sentinel |
| Query Language | Kusto Query Language (KQL) |
| Data Source | Synthetic Windows Authentication Events |
| Security Focus | Security Monitoring, Threat Detection, Incident Triage |
| Investigation Type | Potential Brute-Force Activity |
| Environment | Simulated Lab Environment |
| MITRE ATT&CK | T1110 - Brute Force |

## Tools and Technologies

- Microsoft Sentinel
- Azure Log Analytics
- Kusto Query Language (KQL)
- Windows Security Event ID 4625
- Windows Security Event ID 4624
- KQL Datatable
- KQL Join Operations
- MITRE ATT&CK Framework

## Project Objectives

- Create synthetic Windows authentication events using KQL.
- Identify failed authentication attempts.
- Detect repeated authentication failures.
- Investigate suspicious source IP addresses and user accounts.
- Analyze authentication event timestamps.
- Correlate failed authentication with subsequent successful authentication.
- Assess potential brute-force activity.
- Document investigation findings and recommended response actions.

## Investigation Scenario

Six failed login attempts targeted the admin account from the source IP address 192.0.2.10.

A successful authentication event occurred one minute after the final failed login attempt.

This authentication pattern was investigated as potential brute-force or password-guessing activity.

The source IP address belongs to a range reserved for documentation and testing purposes.

## Investigation Workflow

1. Synthetic authentication event creation
2. Initial KQL query execution
3. Failed authentication event identification
4. Threshold-based brute-force detection
5. Authentication timestamp investigation
6. Successful login correlation
7. Incident triage and severity assessment
8. Investigation documentation

## 1. Initial KQL Query

Synthetic Windows authentication events were created using the KQL datatable operator.

This approach provides a controlled dataset for practicing security monitoring and authentication event investigation without requiring production security telemetry.

### Windows Authentication Event IDs

| Event ID | Description |
|---|---|
| 4625 | Failed account logon |
| 4624 | Successful account logon |

### Investigation Evidence

![First KQL Query](screenshots/01-Sentinel-First-KQL-Query.png)

## 2. Potential Brute-Force Detection

KQL was used to identify repeated failed authentication events associated with the same source IP address and user account.

The investigation focused on Windows Security Event ID 4625.

### Detection Results

| Investigation Field | Observed Value |
|---|---|
| User Account | admin |
| Source IP Address | 192.0.2.10 |
| Failed Authentication Attempts | 6 |
| First Failed Login | 10:00 UTC |
| Last Failed Login | 10:05 UTC |
| Detection Category | Potential Brute-Force Activity |

The repeated authentication failures represent a potentially suspicious authentication pattern requiring additional investigation.

### Detection Evidence

![Brute-Force Detection](screenshots/02-Sentinel-Brute-Force-Detection.png)

### KQL Detection Query

[View Brute-Force Detection Query](./KQL-Queries/Brute-Force-Detection.kql)

## 3. Authentication Event Investigation

The authentication events were investigated to identify the relationship between the source IP address, affected account, and event timestamps.

### Investigated Entities

| Investigation Field | Observed Value |
|---|---|
| Source IP Address | 192.0.2.10 |
| User Account | admin |
| Failed Login Count | 6 |
| Authentication Activity | Repeated Failed Logins |
| Environment | Simulated Windows Authentication Events |

### Investigation Evidence

![Login Investigation](screenshots/03-Sentinel-Login-Investigation.png)

The authentication pattern was prioritized for further investigation because repeated login failures may indicate potential password-guessing activity.

## 4. Successful Login Correlation

Further investigation focused on identifying successful authentication following repeated failed login attempts.

Windows Security Event ID 4624 was used to identify successful authentication.

The KQL join operator was used to correlate failed and successful authentication activity.

### Authentication Timeline

| Time (UTC) | Authentication Activity |
|---|---|
| 10:00 | First failed authentication |
| 10:00 - 10:05 | Six failed authentication attempts in total |
| 10:05 | Final failed authentication |
| 10:06 | Successful authentication |

### Correlation Results

| Investigation Field | Observed Value |
|---|---|
| Source IP Address | 192.0.2.10 |
| User Account | admin |
| Failed Login Attempts | 6 |
| Subsequent Successful Login | Observed |
| Time Between Final Failure and Success | 1 minute |
| Account Compromise | Not Confirmed |

### Correlation Evidence

![Successful Login Correlation](screenshots/04-Sentinel-Successful-Login-Detection.png)

### KQL Correlation Query

[View Successful Login Correlation Query](./KQL-Queries/Successful-Login-Correlation.kql)

### Analyst Assessment

Repeated authentication failures followed by successful authentication may indicate potential brute-force or password-guessing activity.

However, this pattern alone does not establish unauthorized access or account compromise.

Additional identity, endpoint, and authentication context would be required in a production environment.

## 5. MITRE ATT&CK Mapping

| Category | Mapping |
|---|---|
| Tactic | Credential Access |
| Tactic ID | TA0006 |
| Technique | Brute Force |
| Technique ID | T1110 |
| Potential Sub-technique | Password Guessing |
| Sub-technique ID | T1110.001 |

The observed authentication pattern is consistent with potential password-guessing behavior.

This mapping represents a possible adversary technique and does not confirm malicious intent.

### References

- [MITRE ATT&CK - Credential Access](https://attack.mitre.org/tactics/TA0006/)
- [MITRE ATT&CK - Brute Force](https://attack.mitre.org/techniques/T1110/)
- [MITRE ATT&CK - Password Guessing](https://attack.mitre.org/techniques/T1110/001/)

## 6. SOC Incident Triage

| Investigation Field | Assessment |
|---|---|
| Alert Name | Potential Brute-Force Activity Followed by Successful Login |
| Alert Category | Suspicious Authentication |
| Suggested Severity | Medium |
| Investigation Priority | High for the admin account |
| Source IP Address | 192.0.2.10 |
| Affected Account | admin |
| Failed Authentication Attempts | 6 |
| Subsequent Successful Authentication | Observed |
| Classification | Suspicious Activity |
| Account Compromise | Not Confirmed |
| Recommended Action | Further Investigation |

### Severity Justification

Repeated authentication failures followed by a successful login increase the potential security risk.

The account name admin warrants additional attention, although its actual privileges have not been independently verified.

The suggested severity is a lab-based assessment. Production severity would depend on organizational policies, account privileges, asset criticality, and supporting evidence.

## 7. Recommended SOC Response

If similar activity were detected in a production environment, the following actions would be recommended:

1. Review the affected account's authentication history.
2. Investigate the source IP address and associated endpoint.
3. Verify whether the successful authentication was authorized.
4. Review related identity and endpoint security telemetry.
5. Confirm the privileges associated with the affected account.
6. Investigate activity following the successful authentication.
7. Escalate suspicious findings according to incident response procedures.
8. Document investigation findings and recommended remediation.

If unauthorized access were confirmed, additional containment measures could include account restrictions, password resets, session revocation, and endpoint investigation according to organizational policies.

These actions are recommendations only. No production containment or remediation was performed during this lab.

## 8. Potential False Positives

Repeated authentication failures followed by successful authentication may also result from legitimate activities, including:

- Incorrect passwords entered by legitimate users.
- Expired passwords.
- Outdated stored credentials.
- Misconfigured applications or services.
- Automated authentication retries.
- Legitimate administrative activities.

Additional investigation is required before classifying the observed activity as malicious.

## 9. Detection Limitations

- The investigation uses synthetic authentication events.
- Live production Windows authentication telemetry was not available.
- The simulated dataset contains a limited number of events.
- The source IP address is reserved for documentation purposes.
- Endpoint and identity security telemetry were not available.
- Account privileges were not independently verified.
- Detection logic requires validation and tuning before production use.
- Successful authentication following repeated failures does not confirm unauthorized access.

## 10. SOC Incident Investigation Report

A structured SOC incident investigation report was created to document the simulated authentication investigation, detection findings, and incident assessment.

**[View Full SOC Incident Investigation Report (PDF)](./Microsoft_Sentinel_SOC_Incident_Report_All_Black.pdf)**

## 11. Reusable KQL Detection Queries

The repository includes separate KQL query files for authentication monitoring and investigation.

| Query | Purpose |
|---|---|
| [Brute-Force Detection](./KQL-Queries/Brute-Force-Detection.kql) | Identify repeated failed authentication attempts |
| [Successful Login Correlation](./KQL-Queries/Successful-Login-Correlation.kql) | Correlate failed authentication with subsequent successful authentication |

[Browse KQL Queries Folder](./KQL-Queries/)

## 12. Future Improvements

- Integrate real Windows Security Event Logs into Azure Log Analytics.
- Validate and tune authentication detection thresholds.
- Configure scheduled Microsoft Sentinel analytics rules.
- Develop automated incident creation workflows.
- Expand authentication event correlation.
- Incorporate Microsoft Defender endpoint telemetry.
- Investigate additional identity-based attack scenarios.
- Develop Microsoft Sentinel workbooks for authentication monitoring.
- Explore automated response using Microsoft Sentinel playbooks.

## 13. Skills Demonstrated

- Security Information and Event Management (SIEM)
- Microsoft Sentinel
- Azure Log Analytics
- Kusto Query Language (KQL)
- Synthetic Security Event Analysis
- Windows Authentication Log Analysis
- Security Monitoring
- Threat Detection
- Brute-Force Pattern Detection
- Authentication Event Correlation
- KQL Join Operations
- SOC Alert Triage
- Incident Investigation
- MITRE ATT&CK Mapping
- Security Investigation Documentation
- Incident Reporting

## Repository Structure

```text
Microsoft-Sentinel-SOC-Detection/
├── README.md
├── Microsoft_Sentinel_SOC_Incident_Report_All_Black.pdf
├── KQL-Queries/
│   ├── Brute-Force-Detection.kql
│   └── Successful-Login-Correlation.kql
└── screenshots/
    ├── 01-Sentinel-First-KQL-Query.png
    ├── 02-Sentinel-Brute-Force-Detection.png
    ├── 03-Sentinel-Login-Investigation.png
    └── 04-Sentinel-Successful-Login-Detection.png
```

The repository contains project documentation, reusable KQL queries, investigation evidence, and a SOC incident investigation report.

## Project Outcome

This project demonstrates foundational SOC Analyst Level 1 capabilities through Microsoft Sentinel, KQL-based security event analysis, suspicious authentication investigation, brute-force pattern detection, and incident reporting.

### Key Results

- Created synthetic Windows authentication events using KQL.
- Investigated six failed authentication attempts.
- Identified repeated authentication failures associated with the admin account.
- Investigated authentication activity from a simulated source IP address.
- Correlated a successful login occurring one minute after the final failed authentication attempt.
- Mapped potential adversary behavior to the MITRE ATT&CK framework.
- Documented investigation findings and recommended response actions.
- Created reusable KQL detection and investigation queries.

## Disclaimer

This project was conducted in a controlled cybersecurity learning environment for educational and professional portfolio development purposes.

All authentication events are simulated.

The findings do not represent an actual organizational security breach, confirmed account compromise, or production incident response activity.

## Author

**Fhariyazunnisa Abdul**

M.S. in Management Information Systems  
Auburn University at Montgomery

Aspiring SOC Analyst | Cybersecurity | Security Monitoring | Threat Detection

### Professional Links

- [Portfolio](https://fhariyaz0802-dev.github.io/portfolio-site/)
- [LinkedIn](https://www.linkedin.com/in/fhariyazunnisa/)
- [GitHub](https://github.com/fhariyaz0802-dev)
- [TryHackMe](https://tryhackme.com/p/fhariyazabdul)

