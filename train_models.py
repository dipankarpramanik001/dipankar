# Standalone training script for the three fraud-detection models.
# Run this directly to (re)generate the .pkl files that app.py loads at
# runtime. Each block below synthesizes some fake training data that matches
# a specific rule, fits a small random forest on it, and saves it out.
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
import pickle

print("🚀 Initializing Random Forest Training Pipeline for 3 Rules...")

# =========================================================================
# RULE 1 DATASET & TRAINING (GST Refund)
# Conditions: account_opening_days < 90 AND narration == 'gst' AND dr_cr == 'cr'
# =========================================================================
np.random.seed(42)
n_samples = 1000

age_1 = np.random.randint(5, 365, n_samples)
gst_1 = np.random.choice([0, 1], n_samples, p=[0.8, 0.2])
credit_1 = np.random.choice([0, 1], n_samples, p=[0.3, 0.7])
# Exact mapping: age < 90, gst narration active (1), and transaction is credit (1)
y_1 = ((age_1 < 90) & (gst_1 == 1) & (credit_1 == 1)).astype(int)

X_1 = pd.DataFrame({'account_age': age_1, 'is_gst_narration': gst_1, 'is_credit': credit_1})
rf_model_1 = RandomForestClassifier(n_estimators=50, random_state=42)
rf_model_1.fit(X_1, y_1)

# FIXED: Native pickle dump to prevent corrupting pickle.load function reference
with open('model_rule1_gst.pkl', 'wb') as f:
    pickle.dump(rf_model_1, f)
print("📦 Model 1 Saved: model_rule1_gst.pkl")


# =========================================================================
# RULE 2 DATASET & TRAINING (High value credit in new account)
# Conditions: account_opening_days < 90 AND narration != 'premature' AND cumulative_credit_amount > 500000
# =========================================================================
age_2 = np.random.randint(5, 365, n_samples)
premature_2 = np.random.choice([0, 1], n_samples, p=[0.9, 0.1])
cum_credit_2 = np.random.exponential(scale=200000, size=n_samples).astype(int)
# Exact mapping: age < 90, NOT premature (0), and credit amount > 500000
y_2 = ((age_2 < 90) & (premature_2 == 0) & (cum_credit_2 > 500000)).astype(int)

X_2 = pd.DataFrame({'account_age': age_2, 'is_premature_narration': premature_2, 'cumulative_credit_amount': cum_credit_2})
rf_model_2 = RandomForestClassifier(n_estimators=50, random_state=42)
rf_model_2.fit(X_2, y_2)

with open('model_rule2_high_credit.pkl', 'wb') as f:
    pickle.dump(rf_model_2, f)
print("📦 Model 2 Saved: model_rule2_high_credit.pkl")


# =========================================================================
# RULE 3 DATASET & TRAINING (New account followed by ATM withdrawal)
# Conditions: account_opening_days < 30 AND cumulative_credit_amount > 50000 AND cumulative_debit_amount > 40000 AND channel == 'atm'
# =========================================================================
age_3 = np.random.randint(5, 180, n_samples)
cum_credit_3 = np.random.randint(5000, 150000, n_samples)
cum_debit_3 = np.random.randint(5000, 150000, n_samples)
atm_3 = np.random.choice([0, 1], n_samples, p=[0.7, 0.3])
# Exact mapping: age < 30, credit > 50000, debit > 40000, and channel is ATM (1)
y_3 = ((age_3 < 30) & (cum_credit_3 > 50000) & (cum_debit_3 > 40000) & (atm_3 == 1)).astype(int)

X_3 = pd.DataFrame({
    'account_age': age_3, 
    'cumulative_credit_amount': cum_credit_3, 
    'cumulative_debit_amount': cum_debit_3, 
    'is_atm_channel': atm_3
})
rf_model_3 = RandomForestClassifier(n_estimators=50, random_state=42)
rf_model_3.fit(X_3, y_3)

with open('model_rule3_atm_withdrawal.pkl', 'wb') as f:
    pickle.dump(rf_model_3, f)
print("📦 Model 3 Saved: model_rule3_atm_withdrawal.pkl")
print("✅ All 3 intelligence vectors compiled successfully.")
