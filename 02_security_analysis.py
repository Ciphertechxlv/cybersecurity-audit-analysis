import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
from datetime import datetime
import warnings
warnings.filterwarnings('ignore')

# Set style for professional-looking charts
sns.set_style("whitegrid")
plt.rcParams['figure.figsize'] = (12, 6)

print("="*80)
print("CYBERSECURITY ATTACK PATTERN ANALYSIS")
print("IAM Control Testing & Security Audit Report")
print("="*80)

# Load cleaned dataset
df = pd.read_csv('Attack_Dataset_CLEANED.csv')

print(f"\n Dataset: {len(df):,} attack scenarios analyzed")
print(f" Analysis Date: {datetime.now().strftime('%B %d, %Y')}")

# ===== SECTION 1: HIGH-RISK ATTACK IDENTIFICATION =====
print("\n" + "="*80)
print("SECTION 1: HIGH-RISK ATTACK IDENTIFICATION")
print("="*80)

high_risk_attacks = df[df['Severity'] == 'High']
print(f"\n High-Severity Attacks Identified: {len(high_risk_attacks):,} ({len(high_risk_attacks)/len(df)*100:.1f}%)")

print("\n--- Top 10 High-Risk Attack Categories ---")
high_risk_by_category = high_risk_attacks['Category'].value_counts().head(10)
print(high_risk_by_category)

print("\n--- Top 10 High-Risk Attack Types ---")
high_risk_by_type = high_risk_attacks['Attack Type'].value_counts().head(10)
print(high_risk_by_type)

# ===== SECTION 2: MITRE ATT&CK TECHNIQUE ANALYSIS =====
print("\n" + "="*80)
print("SECTION 2: MITRE ATT&CK TECHNIQUE FREQUENCY ANALYSIS")
print("="*80)

mitre_counts = df['Primary_MITRE'].value_counts().head(15)
print("\n--- Top 15 Most Common MITRE Techniques ---")
for idx, (technique, count) in enumerate(mitre_counts.items(), 1):
    percentage = (count / len(df)) * 100
    print(f"{idx:2d}. {technique:20s} | Count: {count:4d} | {percentage:5.2f}%")

# ===== SECTION 3: ATTACK TOOL ANALYSIS =====
print("\n" + "="*80)
print("SECTION 3: ATTACK TOOL USAGE ANALYSIS")
print("="*80)

# Extract and count individual tools
all_tools = []
for tools in df['Tools Used'].dropna():
    if tools != 'Not Specified':
        tool_list = [t.strip() for t in str(tools).split(',')]
        all_tools.extend(tool_list)

tools_series = pd.Series(all_tools)
top_tools = tools_series.value_counts().head(15)

print("\n--- Top 15 Most Used Attack Tools ---")
for idx, (tool, count) in enumerate(top_tools.items(), 1):
    print(f"{idx:2d}. {tool:30s} | Used in {count:4d} attacks")

# ===== SECTION 4: TARGET TYPE VULNERABILITY ASSESSMENT =====
print("\n" + "="*80)
print("SECTION 4: TARGET TYPE VULNERABILITY ASSESSMENT")
print("="*80)

target_analysis = df['Target Type'].value_counts().head(15)
print("\n--- Top 15 Most Targeted Systems ---")
for idx, (target, count) in enumerate(target_analysis.items(), 1):
    percentage = (count / len(df)) * 100
    print(f"{idx:2d}. {target:35s} | {count:4d} attacks ({percentage:5.2f}%)")

# ===== SECTION 5: ATTACK COMPLEXITY ANALYSIS =====
print("\n" + "="*80)
print("SECTION 5: ATTACK COMPLEXITY ANALYSIS")
print("="*80)

complexity_stats = df['Tool_Count'].describe()
print("\n--- Attack Tool Complexity Statistics ---")
print(f"Average tools per attack: {complexity_stats['mean']:.2f}")
print(f"Minimum tools used: {int(complexity_stats['min'])}")
print(f"Maximum tools used: {int(complexity_stats['max'])}")
print(f"Median tools used: {complexity_stats['50%']:.0f}")

# Categorize by complexity
df['Complexity'] = pd.cut(df['Tool_Count'], 
                          bins=[0, 2, 4, 100], 
                          labels=['Simple (1-2 tools)', 'Moderate (3-4 tools)', 'Complex (5+ tools)'])

print("\n--- Attack Complexity Distribution ---")
print(df['Complexity'].value_counts())

# ===== SECTION 6: INSIDER THREAT ANALYSIS =====
print("\n" + "="*80)
print("SECTION 6: INSIDER THREAT ANALYSIS")
print("="*80)

insider_threats = df[df['Category'] == 'Insider Threat']
print(f"\n Total Insider Threat Scenarios: {len(insider_threats):,}")

if len(insider_threats) > 0:
    print("\n--- Top 10 Insider Threat Attack Types ---")
    insider_types = insider_threats['Attack Type'].value_counts().head(10)
    print(insider_types)
    
    print("\n--- Insider Threat Severity Breakdown ---")
    print(insider_threats['Severity'].value_counts())

# ===== SECTION 7: DETECTION METHOD ANALYSIS =====
print("\n" + "="*80)
print("SECTION 7: DETECTION METHOD EFFECTIVENESS")
print("="*80)

# Count attacks with specified detection methods
attacks_with_detection = df[df['Detection Method'] != 'Not Specified']
print(f"\nAttacks with defined detection methods: {len(attacks_with_detection):,} ({len(attacks_with_detection)/len(df)*100:.1f}%)")
print(f"Attacks without detection methods: {len(df) - len(attacks_with_detection):,} ({(len(df) - len(attacks_with_detection))/len(df)*100:.1f}%)")

# ===== SECTION 8: CONTROL GAPS & VULNERABILITIES =====
print("\n" + "="*80)
print("SECTION 8: CONTROL GAPS & COMMON VULNERABILITIES")
print("="*80)

vulnerabilities = df[df['Vulnerability'] != 'Not Specified']['Vulnerability'].value_counts().head(15)
print("\n--- Top 15 Exploited Vulnerabilities ---")
for idx, (vuln, count) in enumerate(vulnerabilities.items(), 1):
    print(f"{idx:2d}. {vuln[:60]:60s} | {count:4d} instances")

# ===== GENERATE VISUALIZATIONS =====
print("\n" + "="*80)
print("GENERATING VISUALIZATIONS...")
print("="*80)

# Visualization 1: Severity Distribution
plt.figure(figsize=(10, 6))
severity_counts = df['Severity'].value_counts()
colors = ['#d32f2f', '#ff9800', '#4caf50', '#9e9e9e']
plt.bar(severity_counts.index, severity_counts.values, color=colors)
plt.title('Attack Severity Distribution', fontsize=16, fontweight='bold')
plt.xlabel('Severity Level', fontsize=12)
plt.ylabel('Number of Attacks', fontsize=12)
plt.xticks(fontsize=11)
for i, v in enumerate(severity_counts.values):
    plt.text(i, v + 100, str(v), ha='center', fontweight='bold')
plt.tight_layout()
plt.savefig('01_severity_distribution.png', dpi=300, bbox_inches='tight')
print(" Saved: 01_severity_distribution.png")
plt.close()

# Visualization 2: Top 10 Attack Categories
plt.figure(figsize=(12, 8))
top_categories = df['Category'].value_counts().head(10)
plt.barh(range(len(top_categories)), top_categories.values, color='#1976d2')
plt.yticks(range(len(top_categories)), top_categories.index)
plt.xlabel('Number of Attacks', fontsize=12)
plt.title('Top 10 Attack Categories', fontsize=16, fontweight='bold')
plt.gca().invert_yaxis()
for i, v in enumerate(top_categories.values):
    plt.text(v + 10, i, str(v), va='center', fontweight='bold')
plt.tight_layout()
plt.savefig('02_top_attack_categories.png', dpi=300, bbox_inches='tight')
print(" Saved: 02_top_attack_categories.png")
plt.close()

# Visualization 3: MITRE ATT&CK Heatmap
plt.figure(figsize=(12, 8))
top_mitre = df['Primary_MITRE'].value_counts().head(15)
plt.barh(range(len(top_mitre)), top_mitre.values, color='#e91e63')
plt.yticks(range(len(top_mitre)), top_mitre.index, fontsize=10)
plt.xlabel('Frequency', fontsize=12)
plt.title('Top 15 MITRE ATT&CK Techniques', fontsize=16, fontweight='bold')
plt.gca().invert_yaxis()
for i, v in enumerate(top_mitre.values):
    plt.text(v + 5, i, str(v), va='center', fontweight='bold')
plt.tight_layout()
plt.savefig('03_mitre_techniques.png', dpi=300, bbox_inches='tight')
print(" Saved: 03_mitre_techniques.png")
plt.close()

# Visualization 4: Attack Complexity
plt.figure(figsize=(10, 6))
complexity_counts = df['Complexity'].value_counts()
plt.pie(complexity_counts.values, labels=complexity_counts.index, autopct='%1.1f%%',
        colors=['#4caf50', '#ff9800', '#d32f2f'], startangle=90, textprops={'fontsize': 11, 'fontweight': 'bold'})
plt.title('Attack Complexity Distribution', fontsize=16, fontweight='bold')
plt.tight_layout()
plt.savefig('04_attack_complexity.png', dpi=300, bbox_inches='tight')
print(" Saved: 04_attack_complexity.png")
plt.close()

# Visualization 5: Top Target Types
plt.figure(figsize=(12, 8))
top_targets = df['Target Type'].value_counts().head(15)
plt.barh(range(len(top_targets)), top_targets.values, color='#9c27b0')
plt.yticks(range(len(top_targets)), top_targets.index, fontsize=10)
plt.xlabel('Number of Attacks', fontsize=12)
plt.title('Top 15 Targeted Systems', fontsize=16, fontweight='bold')
plt.gca().invert_yaxis()
for i, v in enumerate(top_targets.values):
    plt.text(v + 5, i, str(v), va='center', fontweight='bold')
plt.tight_layout()
plt.savefig('05_target_types.png', dpi=300, bbox_inches='tight')
print(" Saved: 05_target_types.png")
plt.close()

print("\n" + "="*80)
print("ANALYSIS COMPLETE")
print("="*80)
print("\nGenerated Files:")
print(" Attack_Dataset_CLEANED.csv (cleaned data)")
print(" 01_severity_distribution.png")
print(" 02_top_attack_categories.png")
print(" 03_mitre_techniques.png")
print(" 04_attack_complexity.png")
print(" 05_target_types.png")
print("\nNext Step: Generate audit report with findings and recommendations")