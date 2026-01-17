from datetime import datetime
import pandas as pd

# Load cleaned dataset
df = pd.read_csv('Attack_Dataset_CLEANED.csv')

# Generate professional audit report
report = f"""
{'='*80}
CYBERSECURITY ATTACK PATTERN ANALYSIS
IT/IS & Cybersecurity Audit Report
{'='*80}

Report Date: {datetime.now().strftime('%B %d, %Y')}
Auditor: Tumininu Akinola
Scope: Analysis of 14,133 cybersecurity attack scenarios
Framework: MITRE ATT&CK, NIST Cybersecurity Framework
Objective: Identify security control gaps, assess IAM risks, and provide remediation


{'='*80}
EXECUTIVE SUMMARY
{'='*80}

This audit analyzed 14,133 documented cybersecurity attack scenarios spanning 63 
attack categories and 8,833 distinct attack types. The analysis identified critical 
security control gaps and high-risk attack vectors that require immediate remediation.

KEY FINDINGS:
- 1,158 high-severity attack scenarios identified (8.2% of total)
- Insider Threats represent the highest category risk (569 incidents)
- 5,232 distinct MITRE ATT&CK techniques documented
- Hardware Interface Exploitation is the most common attack type (161 occurrences)
- 86.2% of attacks rated low severity, indicating effective baseline controls but 
  critical gaps in advanced threat detection

RISK RATING: MEDIUM-HIGH
Immediate action required on high-severity findings and insider threat controls.


{'='*80}
SECTION 1: HIGH-RISK ATTACK IDENTIFICATION
{'='*80}

FINDING 1.1: High-Severity Attack Distribution
Total High-Severity Attacks: 1,158 (8.2%)

Risk Assessment:
While the majority of attacks are low-severity, the presence of 1,158 high-severity 
attack scenarios indicates significant gaps in preventive controls, particularly in:
- Privilege escalation pathways
- Data exfiltration vectors
- Critical system access controls

Top High-Risk Categories:
"""

# Add top high-risk categories
high_risk_attacks = df[df['Severity'] == 'High']
high_risk_by_category = high_risk_attacks['Category'].value_counts().head(5)

for idx, (category, count) in enumerate(high_risk_by_category.items(), 1):
    percentage = (count / len(high_risk_attacks)) * 100
    report += f"{idx}. {category}: {count} attacks ({percentage:.1f}%)\n"

report += f"""

RECOMMENDATION 1.1:
- Implement enhanced monitoring for high-risk categories
- Deploy behavioral analytics to detect anomalous patterns
- Conduct quarterly penetration testing focused on these attack vectors
- Review and strengthen access controls for critical systems


{'='*80}
SECTION 2: INSIDER THREAT ASSESSMENT
{'='*80}

FINDING 2.1: Insider Threat Prevalence
Total Insider Threat Scenarios: 569 (highest category)

Risk Assessment:
Insider threats represent the single largest attack category, indicating potential 
weaknesses in:
- Identity and Access Management (IAM) controls
- Privilege access monitoring
- User behavior analytics
- Data loss prevention (DLP) controls

"""

# Insider threat breakdown
insider_threats = df[df['Category'] == 'Insider Threat']
insider_severity = insider_threats['Severity'].value_counts()

report += "Insider Threat Severity Breakdown:\n"
for severity, count in insider_severity.items():
    percentage = (count / len(insider_threats)) * 100
    report += f"• {severity}: {count} incidents ({percentage:.1f}%)\n"

report += """
RECOMMENDATION 2.1:
- Implement Privileged Access Management (PAM) solution
- Deploy User and Entity Behavior Analytics (UEBA)
- Enforce principle of least privilege (PoLP) across all systems
- Implement mandatory access recertification quarterly
- Enable detailed audit logging for privileged account activity
- Deploy Data Loss Prevention (DLP) controls on endpoints and network egress


{'='*80}
SECTION 3: MITRE ATT&CK TECHNIQUE ANALYSIS
{'='*80}

FINDING 3.1: Most Common Attack Techniques

The following MITRE ATT&CK techniques were most frequently observed:

"""

# Top MITRE techniques
mitre_counts = df['Primary_MITRE'].value_counts().head(10)
for idx, (technique, count) in enumerate(mitre_counts.items(), 1):
    percentage = (count / len(df)) * 100
    report += f"{idx:2d}. {technique}: {count} occurrences ({percentage:.2f}%)\n"

report += """
Risk Assessment:
High frequency of specific MITRE techniques indicates predictable attack patterns that 
can be proactively defended against through targeted control implementation.

RECOMMENDATION 3.1:
- Map existing security controls to MITRE ATT&CK framework
- Identify control gaps for top 10 techniques
- Implement detection rules in SIEM for these techniques
- Conduct red team exercises targeting these specific TTPs
- Develop playbooks for incident response to each technique


{'='*80}
SECTION 4: TARGET VULNERABILITY ASSESSMENT
{'='*80}

FINDING 4.1: Most Targeted Systems

"""

# Top targets
target_analysis = df['Target Type'].value_counts().head(10)
report += "Systems with Highest Attack Frequency:\n"
for idx, (target, count) in enumerate(target_analysis.items(), 1):
    percentage = (count / len(df)) * 100
    report += f"{idx:2d}. {target}: {count} attacks ({percentage:.2f}%)\n"

report += """
Risk Assessment:
Concentration of attacks on specific target types indicates either high-value targets 
or inadequate baseline security controls for these systems.

RECOMMENDATION 4.1:
- Implement defense-in-depth strategy for top 10 target types
- Conduct vulnerability assessments on these systems quarterly
- Deploy endpoint detection and response (EDR) on all endpoints
- Harden configurations following CIS Benchmarks
- Implement network segmentation to limit lateral movement


{'='*80}
SECTION 5: DETECTION CONTROL EFFECTIVENESS
{'='*80}

FINDING 5.1: Detection Method Coverage

"""

# Detection analysis
attacks_with_detection = df[df['Detection Method'] != 'Not Specified']
attacks_without_detection = len(df) - len(attacks_with_detection)

report += f"""Attacks with defined detection methods: {len(attacks_with_detection):,} ({len(attacks_with_detection)/len(df)*100:.1f}%)
Attacks without detection methods: {attacks_without_detection:,} ({attacks_without_detection/len(df)*100:.1f}%)

Risk Assessment:
{attacks_without_detection/len(df)*100:.1f}% of attack scenarios lack documented detection methods, representing 
a significant blind spot in security monitoring capabilities.

RECOMMENDATION 5.1:
- Deploy Security Information and Event Management (SIEM) solution
- Implement continuous monitoring for all critical assets
- Develop use cases for top attack patterns
- Enable log aggregation from all security-relevant systems
- Establish 24/7 Security Operations Center (SOC) or managed service
- Implement automated alerting for high-severity events


{'='*80}
SECTION 6: ATTACK COMPLEXITY ANALYSIS
{'='*80}

FINDING 6.1: Tool Usage Patterns

"""

# Complexity stats
complexity_counts = df['Complexity'].value_counts()
report += "Attack Complexity Distribution:\n"
for complexity, count in complexity_counts.items():
    percentage = (count / len(df)) * 100
    report += f"• {complexity}: {count:,} attacks ({percentage:.1f}%)\n"

report += """
Risk Assessment:
The prevalence of simple attacks (1-2 tools) suggests that basic security hygiene 
can prevent a significant portion of threats. However, complex multi-tool attacks 
require advanced detection capabilities.

RECOMMENDATION 6.1:
- Focus on basic security hygiene to eliminate simple attack vectors:
  - Patch management
  - Strong authentication (MFA)
  - Email security (anti-phishing)
  - Endpoint protection
- For complex attacks, implement:
  - Advanced threat detection (EDR/XDR)
  - Threat intelligence feeds
  - Behavioral analytics


{'='*80}
SECTION 7: CONTROL GAP SUMMARY
{'='*80}

Based on this analysis, the following control gaps were identified:

IDENTITY & ACCESS MANAGEMENT (IAM):
- Insufficient privileged access monitoring
- Lack of automated access recertification
- Weak authentication controls (missing MFA)
- Inadequate least privilege enforcement

DETECTION & RESPONSE:
- Limited security event monitoring coverage
- Absence of behavioral analytics
- Insufficient incident response playbooks
- Delayed threat detection capabilities

PREVENTIVE CONTROLS:
- Inadequate network segmentation
- Missing data loss prevention (DLP)
- Insufficient endpoint hardening
- Lack of application whitelisting


{'='*80}
REMEDIATION ROADMAP
{'='*80}

IMMEDIATE ACTIONS (0-30 days):
1. Enable MFA for all privileged accounts
2. Implement basic SIEM logging and alerting
3. Deploy endpoint protection on all devices
4. Conduct emergency access review for privileged accounts
5. Enable detailed audit logging for critical systems

SHORT-TERM ACTIONS (30-90 days):
1. Deploy PAM solution for privileged access
2. Implement UEBA for insider threat detection
3. Establish SOC or engage managed security service
4. Develop incident response playbooks for top 10 MITRE techniques
5. Conduct penetration test on high-risk systems

MEDIUM-TERM ACTIONS (90-180 days):
1. Implement comprehensive IAM solution with automated workflows
2. Deploy EDR/XDR across all endpoints
3. Implement network segmentation for critical assets
4. Establish threat hunting program
5. Integrate threat intelligence feeds
6. Conduct red team exercise

LONG-TERM ACTIONS (180-365 days):
1. Achieve continuous compliance monitoring
2. Implement zero-trust architecture
3. Deploy advanced DLP solution
4. Establish security awareness training program
5. Obtain relevant security certifications (ISO 27001, SOC 2)


{'='*80}
CONCLUSION
{'='*80}

This audit identified significant security control gaps requiring immediate attention, 
particularly in IAM controls, insider threat detection, and security monitoring. The 
high prevalence of insider threats (569 incidents) and hardware exploitation attacks 
(161 incidents) indicates systematic weaknesses in access controls and endpoint security.

Implementation of the recommended controls will significantly reduce organizational 
risk and improve security posture across the MITRE ATT&CK framework.

The remediation roadmap provides a phased approach to address these gaps within 12 
months, prioritizing high-impact, quick-win initiatives while building toward a 
comprehensive security program.


{'='*80}
APPENDICES
{'='*80}

Appendix A: Detailed Attack Data (Attack_Dataset_CLEANED.csv)
Appendix B: Severity Distribution Chart (01_severity_distribution.png)
Appendix C: Attack Categories Analysis (02_top_attack_categories.png)
Appendix D: MITRE ATT&CK Heatmap (03_mitre_techniques.png)
Appendix E: Attack Complexity Chart (04_attack_complexity.png)
Appendix F: Target Systems Analysis (05_target_types.png)


{'='*80}
AUDITOR CERTIFICATION
{'='*80}

This analysis was conducted using industry-standard frameworks including MITRE ATT&CK 
and NIST Cybersecurity Framework. All findings are based on documented attack scenarios 
and represent realistic threat vectors requiring mitigation.

Prepared by: Tumininu Akinola
Date: {datetime.now().strftime('%B %d, %Y')}
Certifications: Cisco Network Data Analytics Essentials, 
               Alex The Analyst Data Analytics Bootcamp
Framework: MITRE ATT&CK, NIST CSF, ISO 27001 principles

{'='*80}
END OF REPORT
{'='*80}
"""

# Save report
with open('CYBERSECURITY_AUDIT_REPORT.txt', 'w', encoding='utf-8') as f:
    f.write(report)

print("AUDIT REPORT GENERATED SUCCESSFULLY!")
print("\nFile saved: CYBERSECURITY_AUDIT_REPORT.txt")
print(f"\nReport contains:")
print("  • Executive Summary")
print("  • 7 Detailed Sections with Findings")
print("  • Risk Assessments")
print("  • Remediation Recommendations")
print("  • Implementation Roadmap")
print("  • References to all visualizations")
print("\nThis is a professional IT audit report ready to show employers!")