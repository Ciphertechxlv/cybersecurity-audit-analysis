import pandas as pd
import numpy as np

# Load the dataset
print("Loading Attack Dataset...")
df = pd.read_csv('Attack_Dataset.csv')

print(f"Original dataset: {len(df):,} rows, {len(df.columns)} columns")

# ===== DATA CLEANING =====

# 1. Remove the unnamed column (it's empty)
df = df.drop(columns=['Unnamed: 15'], errors='ignore')

# 2. Clean up missing values
print("\n--- Handling Missing Values ---")
print("Missing values before cleaning:")
print(df.isnull().sum())

# Fill missing values with "Unknown" or "Not Specified"
text_columns = ['Tools Used', 'Target Type', 'Vulnerability', 'MITRE Technique', 
                'Impact', 'Detection Method', 'Solution', 'Tags', 'Source']

for col in text_columns:
    if col in df.columns:
        df[col] = df[col].fillna('Not Specified')

# 3. Standardize text (remove extra spaces, convert to title case where appropriate)
print("\n--- Standardizing Text Fields ---")
df['Category'] = df['Category'].str.strip()
df['Attack Type'] = df['Attack Type'].str.strip()
df['Target Type'] = df['Target Type'].str.strip()

# 4. Create additional analysis columns
print("\n--- Creating Analysis Columns ---")

# Extract primary MITRE technique (if multiple techniques listed)
df['Primary_MITRE'] = df['MITRE Technique'].str.split(',').str[0].str.strip()

# Count number of tools used
df['Tool_Count'] = df['Tools Used'].str.split(',').str.len()

# Categorize attack severity based on Impact keywords
def categorize_severity(impact_text):
    if pd.isna(impact_text) or impact_text == 'Not Specified':
        return 'Unknown'
    impact_lower = str(impact_text).lower()
    
    high_keywords = ['full', 'complete', 'total', 'critical', 'catastrophic', 'severe']
    medium_keywords = ['partial', 'moderate', 'limited', 'compromise']
    
    if any(keyword in impact_lower for keyword in high_keywords):
        return 'High'
    elif any(keyword in impact_lower for keyword in medium_keywords):
        return 'Medium'
    else:
        return 'Low'

df['Severity'] = df['Impact'].apply(categorize_severity)

# Create Complexity column
df['Complexity'] = pd.cut(df['Tool_Count'], 
                          bins=[0, 2, 4, 100], 
                          labels=['Simple (1-2 tools)', 'Moderate (3-4 tools)', 'Complex (5+ tools)'])

# 5. Save cleaned dataset
print("\n--- Saving Cleaned Dataset ---")
df.to_csv('Attack_Dataset_CLEANED.csv', index=False)
print(f"✅ Cleaned dataset saved: {len(df):,} rows, {len(df.columns)} columns")

print("\n" + "="*80)
print("CLEANED DATASET SUMMARY")
print("="*80)
print(f"\nTotal Attack Scenarios: {len(df):,}")
print(f"\nAttack Categories: {df['Category'].nunique()}")
print(f"Attack Types: {df['Attack Type'].nunique()}")
print(f"Target Types: {df['Target Type'].nunique()}")
print(f"MITRE Techniques: {df['Primary_MITRE'].nunique()}")

print("\n--- Top 10 Attack Categories ---")
print(df['Category'].value_counts().head(10))

print("\n--- Top 10 Attack Types ---")
print(df['Attack Type'].value_counts().head(10))

print("\n--- Severity Distribution ---")
print(df['Severity'].value_counts())

print("\n✅ Data cleaning complete! Next step: Analysis")