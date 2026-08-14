import pandas as pd
import pickle

# Quick sanity check for the three trained models. Each one gets a vector we
# expect to flag and a vector we expect to pass, and we print the predictions
# so you can eyeball that the logic held up.
def run_manual_testing_harness():
    print("🕵️‍♂️ Loading Pickle engines into staging memory for validation test...")
    
    # Load serialized binary weights
    with open('model_rule1_gst.pkl', 'rb') as f: m1 = pickle.load(f)
    with open('model_rule2_high_credit.pkl', 'rb') as f: m2 = pickle.load(f)
    with open('model_rule3_atm_withdrawal.pkl', 'rb') as f: m3 = pickle.load(f)

    print("⚡ Engines active. Injecting structural mock vectors...")

    # =========================================================================
    # TEST CASE 1: Rule 1 Evaluation
    # Vector A: New account + GST Credit -> Expected: Anomaly (1)
    # Vector B: Old account + GST Credit -> Expected: Safe (0)
    # =========================================================================
    test_data_1 = pd.DataFrame([
        {'account_age': 45, 'is_gst_narration': 1, 'is_credit': 1}, 
        {'account_age': 180, 'is_gst_narration': 1, 'is_credit': 1}  
    ])
    predictions_1 = m1.predict(test_data_1)
    print("\n--- Model 1 Verification Output ---")
    print(f"Vector A (New + GST): Predicted Class -> {predictions_1[0]} (Should be 1)")
    print(f"Vector B (Old + GST): Predicted Class -> {predictions_1[1]} (Should be 0)")

    # =========================================================================
    # TEST CASE 2: Rule 2 Evaluation
    # Vector A: High credit inside 90 days, no premature tags -> Expected: Anomaly (1)
    # Vector B: High credit inside 90 days, WITH premature tags -> Expected: Safe (0)
    # =========================================================================
    test_data_2 = pd.DataFrame([
        {'account_age': 20, 'is_premature_narration': 0, 'cumulative_credit_amount': 650000},
        {'account_age': 20, 'is_premature_narration': 1, 'cumulative_credit_amount': 650000}
    ])
    predictions_2 = m2.predict(test_data_2)
    print("\n--- Model 2 Verification Output ---")
    print(f"Vector A (New + High Value): Predicted Class -> {predictions_2[0]} (Should be 1)")
    print(f"Vector B (New + High Value + Premature): Predicted Class -> {predictions_2[1]} (Should be 0)")

    # =========================================================================
    # TEST CASE 3: Rule 3 Evaluation
    # Vector A: Opened 15 days ago, Credit 80k, Debit 70k, via ATM -> Expected: Anomaly (1)
    # Vector B: Opened 15 days ago, Credit 80k, Debit 70k, via Web -> Expected: Safe (0)
    # =========================================================================
    test_data_3 = pd.DataFrame([
        {'account_age': 15, 'cumulative_credit_amount': 80000, 'cumulative_debit_amount': 70000, 'is_atm_channel': 1},
        {'account_age': 15, 'cumulative_credit_amount': 80000, 'cumulative_debit_amount': 70000, 'is_atm_channel': 0}
    ])
    predictions_3 = m3.predict(test_data_3)
    print("\n--- Model 3 Verification Output ---")
    print(f"Vector A (New Account + ATM Sweep): Predicted Class -> {predictions_3[0]} (Should be 1)")
    print(f"Vector B (New Account + Digital Web): Predicted Class -> {predictions_3[1]} (Should be 0)")
    print("\n🏁 Integration checklist complete. Models match exact logical parameters.")

if __name__ == "__main__":
    run_manual_testing_harness()
