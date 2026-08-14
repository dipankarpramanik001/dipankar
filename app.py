# Fraud Detection Dashboard - the whole Flask app lives in this one file.
# DB bootstrap, background workers, auth, and every API endpoint the
# frontend talks to, all together so it's easy to deploy anywhere.
from flask import Flask, render_template, request, redirect, url_for, jsonify, session
from functools import wraps
import hashlib
import re
import pandas as pd
import os
import glob
import random
import traceback
import pickle
import threading
import time
from datetime import datetime, timedelta
from collections import defaultdict
import sqlite3
# from functools import wraps

# Safe import for MySQL Connector
try:
    import mysql.connector
    MYSQL_AVAILABLE = True
except ImportError:
    MYSQL_AVAILABLE = False
    print("[WARNING] mysql-connector-python is not installed. Defaulting exclusively to SQLite.")

app = Flask(__name__)
app.secret_key = 'fraud_detection_secret_key'

# Kaggle Configuration Stream
KAGGLE_DATASET_URL = "https://www.kaggle.com/datasets/mizna/bank-transaction-dataset"
os.environ['KAGGLE_API_TOKEN'] = 'KGAT_ad039189937182d6a86c5dd2e34c9154'

# Core DB Config
DB_CONFIG = {
    "host": "localhost",
    "user": "root",
    "password": "1234",
    "database": "login_system1"
}

DB_TYPE = "mysql"  # Default but will auto-switch to "sqlite" if needed
SQLITE_DB_NAME = "database.db"

def check_db_connection():
    """Checks MySQL availability and switches dynamically to SQLite if connection fails"""
    global DB_TYPE
    if not MYSQL_AVAILABLE:
        DB_TYPE = "sqlite"
        print("[INFO] Working in SQLite Local Mode.")
        return

    try:
        conn = mysql.connector.connect(
            host=DB_CONFIG["host"],
            user=DB_CONFIG["user"],
            password=DB_CONFIG["password"]
        )
        cursor = conn.cursor()
        cursor.execute(f"CREATE DATABASE IF NOT EXISTS {DB_CONFIG['database']}")
        cursor.close()
        conn.close()
        DB_TYPE = "mysql"
        print("[INFO] Connection established with Live MySQL Engine.")
    except Exception as e:
        print(f"[WARNING] MySQL unavailable ({e}). Falling back to Local SQLite.")
        DB_TYPE = "sqlite"

def get_db_conn():
    """Generates database connection according to current adapter state"""
    if DB_TYPE == "mysql":
        return mysql.connector.connect(**DB_CONFIG)
    else:
        conn = sqlite3.connect(SQLITE_DB_NAME)
        conn.row_factory = sqlite3.Row
        return conn

def execute_write(query, params=()):
    """Adapter-aware database writer engine with automatic SQLite compatibility handling"""
    conn = get_db_conn()
    cursor = conn.cursor()
    
    if DB_TYPE == "sqlite":
        query = query.replace('%s', '?')
        query = query.replace('INSERT IGNORE', 'INSERT OR IGNORE')
        query = query.replace('INT AUTO_INCREMENT PRIMARY KEY', 'INTEGER PRIMARY KEY AUTOINCREMENT')
        query = query.replace('DOUBLE', 'REAL')
    
    cursor.execute(query, params)
    conn.commit()
    cursor.close()
    conn.close()

def execute_read(query, params=(), dictionary=True):
    """Adapter-aware database reader engine"""
    conn = get_db_conn()
    if DB_TYPE == "mysql":
        cursor = conn.cursor(dictionary=dictionary)
        cursor.execute(query, params)
        result = cursor.fetchall()
    else:
        cursor = conn.cursor()
        query = query.replace('%s', '?')
        cursor.execute(query, params)
        rows = cursor.fetchall()
        if dictionary:
            result = [dict(r) for r in rows]
        else:
            result = [tuple(r) for r in rows]
    cursor.close()
    conn.close()
    return result

# DUAL ROUTING LOG INSERTER
def insert_alerts_to_both_dbs(alerts_list):
    """
    alerts_list format: [(account_id, rule_name, alert_message, status), ...]
    """
    if not alerts_list:
        return

    # 1. Primary Live MySQL Config
    if DB_TYPE == "mysql":
        try:
            conn_mysql = mysql.connector.connect(**DB_CONFIG)
            cursor_mysql = conn_mysql.cursor()
            mysql_sql = """INSERT INTO alert_details (account_id, rule_name, alert_message, status) 
                           VALUES (%s, %s, %s, %s)"""
            cursor_mysql.executemany(mysql_sql, alerts_list)
            conn_mysql.commit()
            cursor_mysql.close()
            conn_mysql.close()
            print(f"[🌐 MySQL Logged] Successfully added {len(alerts_list)} rows to MySQL alert_details.")
        except Exception as e:
            print(f"[🚨 MySQL Write Failed]: {e}")

    # 2. Local SQLite Engine
    try:
        conn_lite = sqlite3.connect(SQLITE_DB_NAME)
        cursor_lite = conn_lite.cursor()
        sqlite_sql = """INSERT INTO alert_details (account_id, rule_name, alert_message, status) 
                        VALUES (?, ?, ?, ?)"""
        cursor_lite.executemany(sqlite_sql, alerts_list)
        conn_lite.commit()
        cursor_lite.close()
        conn_lite.close()
        print(f"[💾 SQLite Logged] Successfully synced {len(alerts_list)} rows in local file.")
    except Exception as e:
        print(f"[🚨 SQLite Write Failed]: {e}")

# We never store passwords in plain text - hash them up front with sha256.
# It's not bcrypt-level security, but it's fine for a demo.
def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()

def init_db():
    """Automatically constructs robust schema structures on startup"""
    check_db_connection()
    
    # 1. Users Register Schema
    if DB_TYPE == "mysql":
        execute_write('''
            CREATE TABLE IF NOT EXISTS users (
                id INT AUTO_INCREMENT PRIMARY KEY,
                username VARCHAR(255) UNIQUE NOT NULL,
                password VARCHAR(255) NOT NULL
            )
        ''')
    else:
        execute_write('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL
            )
        ''')
        
    # 2. Transaction Records Table
    if DB_TYPE == "mysql":
        execute_write('''
            CREATE TABLE IF NOT EXISTS transaction_details (
                id INT AUTO_INCREMENT PRIMARY KEY,
                acn VARCHAR(50),
                cid VARCHAR(50),
                aod VARCHAR(50),
                dr_cr VARCHAR(10),
                txn_amt DOUBLE,
                closing_bal DOUBLE,
                channel VARCHAR(50),
                narration TEXT,
                occupation VARCHAR(100),
                turnover DOUBLE,
                is_processed VARCHAR(5) DEFAULT 'N'
            )
        ''')
    else:
        execute_write('''
            CREATE TABLE IF NOT EXISTS transaction_details (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                acn TEXT,
                cid TEXT,
                aod TEXT,
                dr_cr TEXT,
                txn_amt REAL,
                closing_bal REAL,
                channel TEXT,
                narration TEXT,
                occupation TEXT,
                turnover REAL,
                is_processed TEXT DEFAULT 'N'
            )
        ''')

    # 3. Dynamic Rules Table
    if DB_TYPE == "mysql":
        execute_write('''
            CREATE TABLE IF NOT EXISTS rules (
                id INT AUTO_INCREMENT PRIMARY KEY,
                rule_name VARCHAR(255) NOT NULL,
                rule_description TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
    else:
        execute_write('''
            CREATE TABLE IF NOT EXISTS rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                rule_name TEXT NOT NULL,
                rule_description TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        ''')

    # 4. Rules Expression Conditions Table
    if DB_TYPE == "mysql":
        execute_write('''
            CREATE TABLE IF NOT EXISTS rule_conditions (
                id INT AUTO_INCREMENT PRIMARY KEY,
                rule_id INT,
                parameter_name VARCHAR(255),
                operator VARCHAR(50),
                value_string VARCHAR(255),
                logical_operator VARCHAR(50),
                FOREIGN KEY (rule_id) REFERENCES rules(id) ON DELETE CASCADE
            )
        ''')
    else:
        execute_write('''
            CREATE TABLE IF NOT EXISTS rule_conditions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                rule_id INTEGER,
                parameter_name TEXT,
                operator TEXT,
                value_string TEXT,
                logical_operator TEXT,
                FOREIGN KEY (rule_id) REFERENCES rules(id) ON DELETE CASCADE
            )
        ''')

    # 5. Persistent System Config Table
    if DB_TYPE == "mysql":
        execute_write('''
            CREATE TABLE IF NOT EXISTS system_config (
                config_key VARCHAR(50) PRIMARY KEY,
                config_value VARCHAR(50)
            )
        ''')
        execute_write("INSERT IGNORE INTO system_config (config_key, config_value) VALUES ('data_pulling', 'FALSE')")
        execute_write("INSERT IGNORE INTO system_config (config_key, config_value) VALUES ('rule_engine', 'FALSE')")
    else:
        execute_write('''
            CREATE TABLE IF NOT EXISTS system_config (
                config_key TEXT PRIMARY KEY,
                config_value TEXT
            )
        ''')
        execute_write("INSERT OR IGNORE INTO system_config (config_key, config_value) VALUES ('data_pulling', 'FALSE')")
        execute_write("INSERT OR IGNORE INTO system_config (config_key, config_value) VALUES ('rule_engine', 'FALSE')")

    # 6. alert_details Table Construction
    if DB_TYPE == "mysql":
        execute_write('''
            CREATE TABLE IF NOT EXISTS alert_details (
                id INT AUTO_INCREMENT PRIMARY KEY,
                account_id VARCHAR(50) NOT NULL,
                rule_name VARCHAR(255) NOT NULL,
                alert_message TEXT NOT NULL,
                status VARCHAR(50) DEFAULT 'Flagged',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
    
    try:
        conn_lite = sqlite3.connect(SQLITE_DB_NAME)
        cursor_lite = conn_lite.cursor()
        cursor_lite.execute('''
            CREATE TABLE IF NOT EXISTS alert_details (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                account_id TEXT NOT NULL,
                rule_name TEXT NOT NULL,
                alert_message TEXT NOT NULL,
                status TEXT DEFAULT 'Flagged',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        conn_lite.commit()
        conn_lite.close()
    except Exception as e:
        print(f"[ERROR] SQLite schema lock verification failure: {e}")

    print("[INFO] Database initialization successfully locked.")

def seed_demo_dashboard_data():
    """Populate a small realistic dataset so the dashboard charts render from actual DB records."""
    try:
        alert_count = execute_read("SELECT COUNT(*) as count FROM alert_details", dictionary=True)
        if alert_count and alert_count[0]['count'] > 0:
            return

        sample_alerts = []
        today = datetime.now()
        rule_sets = [
            ('RULE_1', 'GST Refund Fraud Pattern', 2),
            ('RULE_2', 'High Inflow in New Account', 3),
            ('RULE_3', 'ATM Cashout Sweep', 2),
        ]

        for offset in range(7):
            day = today - timedelta(days=6 - offset)
            day_string = day.strftime('%Y-%m-%d')
            for rule_name, message, count in rule_sets:
                for idx in range(count):
                    account_id = f"ACN-{1000 + offset * 10 + idx}"
                    created_at = f"{day_string} {((offset * 3 + idx) % 24):02d}:00:00"
                    sample_alerts.append((account_id, rule_name, message, 'Flagged', created_at))

        if sample_alerts:
            execute_write(
                "INSERT INTO alert_details (account_id, rule_name, alert_message, status, created_at) VALUES (%s, %s, %s, %s, %s)",
                sample_alerts[0]
            )
            if len(sample_alerts) > 1:
                for row in sample_alerts[1:]:
                    execute_write(
                        "INSERT INTO alert_details (account_id, rule_name, alert_message, status, created_at) VALUES (%s, %s, %s, %s, %s)",
                        row
                    )

        transaction_count = execute_read("SELECT COUNT(*) as count FROM transaction_details", dictionary=True)
        if not transaction_count or transaction_count[0]['count'] == 0:
            mock_rows = []
            channels = ['ONLINE', 'ATM', 'UPI', 'IMPS']
            narrations = ['Fund Transfer', 'ATM Cash Out', 'GST Refund Received', 'Salary Credit', 'Premature Payout']
            occupations = ['Salaried', 'Self-Employed', 'Business Owner']
            for i in range(12):
                day = today - timedelta(days=(i % 7))
                acc_num = f"{1000000000 + i}"
                mock_rows.append((
                    acc_num,
                    f"CID-{50000 + i}",
                    day.strftime('%Y-%m-%d'),
                    'CR' if i % 2 == 0 else 'DR',
                    round(1200 + i * 850, 2),
                    round(10000 + i * 700, 2),
                    channels[i % len(channels)],
                    narrations[i % len(narrations)],
                    occupations[i % len(occupations)],
                    600000.0,
                    'N'
                ))
            if mock_rows:
                for row in mock_rows:
                    execute_write(
                        "INSERT INTO transaction_details (acn, cid, aod, dr_cr, txn_amt, closing_bal, channel, narration, occupation, turnover, is_processed) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                        row
                    )

        print("[INFO] Demo dashboard data initialized from database.")
    except Exception as e:
        print(f"[WARN] Demo dashboard seed failed: {e}")


init_db()
seed_demo_dashboard_data()


# Wrapper for routes that need a logged-in user. If the request is clearly a
# JSON/API call we send back a clean 401, otherwise just bounce them to login.
def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get('user'):
            # For JSON/API requests return 401 JSON, otherwise redirect to login page
            if request.is_json or request.path.startswith('/api') or request.headers.get('Accept') == 'application/json':
                return jsonify({'status': 'error', 'message': 'Authentication required'}), 401
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated


# =========================================================================
# 🧠 AUTO-MODEL GENERATOR
# =========================================================================

# Checks the three model .pkl files exist before we rely on them. If any are
# missing we retrain right here with synthetic data so a fresh clone of the
# repo doesn't blow up on startup.
def check_and_train_models():
    model_paths = {
        'm1': 'model_rule1_gst.pkl',
        'm2': 'model_rule2_high_credit.pkl',
        'm3': 'model_rule3_atm_withdrawal.pkl'
    }
    missing = [name for name, path in model_paths.items() if not os.path.exists(path)]
    if missing:
        print(f"[INFO] Missing ML models {missing}. Auto-training in progress...")
        try:
            import numpy as np
            from sklearn.ensemble import RandomForestClassifier
            
            n_samples = 1500
            
            # Model 1
            age_1 = np.random.randint(5, 365, n_samples)
            gst_1 = np.random.choice([0, 1], n_samples, p=[0.8, 0.2])
            credit_1 = np.random.choice([0, 1], n_samples, p=[0.3, 0.7])
            y_1 = ((age_1 < 90) & (gst_1 == 1) & (credit_1 == 1)).astype(int)
            rf1 = RandomForestClassifier(n_estimators=50, random_state=42)
            rf1.fit(pd.DataFrame({'account_age': age_1, 'is_gst_narration': gst_1, 'is_credit': credit_1}), y_1)
            with open(model_paths['m1'], 'wb') as f: pickle.dump(rf1, f)
                
            # Model 2
            age_2 = np.random.randint(5, 365, n_samples)
            premature_2 = np.random.choice([0, 1], n_samples, p=[0.9, 0.1])
            cum_credit_2 = np.random.exponential(scale=200000, size=n_samples).astype(int)
            y_2 = ((age_2 < 90) & (premature_2 == 0) & (cum_credit_2 > 500000)).astype(int)
            rf2 = RandomForestClassifier(n_estimators=50, random_state=42)
            rf2.fit(pd.DataFrame({'account_age': age_2, 'is_premature_narration': premature_2, 'cumulative_credit_amount': cum_credit_2}), y_2)
            with open(model_paths['m2'], 'wb') as f: pickle.dump(rf2, f)
                
            # Model 3
            age_3 = np.random.randint(5, 180, n_samples)
            cum_credit_3 = np.random.randint(5000, 150000, n_samples)
            cum_debit_3 = np.random.randint(5000, 150000, n_samples)
            atm_3 = np.random.choice([0, 1], n_samples, p=[0.7, 0.3])
            y_3 = ((age_3 < 30) & (cum_credit_3 > 50000) & (cum_debit_3 > 40000) & (atm_3 == 1)).astype(int)
            rf3 = RandomForestClassifier(n_estimators=50, random_state=42)
            rf3.fit(pd.DataFrame({'account_age': age_3, 'cumulative_credit_amount': cum_credit_3, 'cumulative_debit_amount': cum_debit_3, 'is_atm_channel': atm_3}), y_3)
            with open(model_paths['m3'], 'wb') as f: pickle.dump(rf3, f)
                
            print("[INFO] AI Weights trained successfully and cached locally!")
        except Exception as e:
            print(f"[ERROR] Auto-training failed: {e}")

check_and_train_models()


# =========================================================================
# 🔄 ASYNC DATA STREAM ENGINE
# =========================================================================

# Builds a batch of fake transaction rows and inserts them. Shared by the
# scheduled puller and the manual "pull data" button on the config page.
def execute_batch_data_ingestion():
    try:
        mock_records = []
        channels = ['ONLINE', 'ATM', 'UPI', 'IMPS']
        narrations = ['Fund Transfer', 'ATM Cash Out', 'GST Refund Received', 'Salary Credit', 'Premature Payout']
        occupations = ['Salaried', 'Self-Employed', 'Business Owner']
        
        for _ in range(10):
            acc_num = str(random.randint(1000000000, 9999999999))
            mock_records.append({
                'acn': acc_num, 'cid': f"CID-{random.randint(50000, 99999)}", 'aod': '2026-07-20',
                'dr_cr': random.choice(['CR', 'DR']),
                'txn_amt': round(random.uniform(5000.0, 600000.0), 2),
                'closing_bal': round(random.uniform(5000.0, 900000.0), 2),
                'channel': random.choice(channels), 'narration': random.choice(narrations),
                'occupation': random.choice(occupations), 'turnover': 600000.0
            })
        df_final = pd.DataFrame(mock_records)

        conn = get_db_conn()
        cursor = conn.cursor()
        sql = """INSERT INTO transaction_details 
                 (acn, cid, aod, dr_cr, txn_amt, closing_bal, channel, narration, occupation, turnover, is_processed) 
                 VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'N')"""
        
        if DB_TYPE == "sqlite":
            sql = sql.replace('%s', '?')

        for index, row in df_final.iterrows():
            cursor.execute(sql, (
                str(row['acn']), str(row['cid']), str(row['aod']), str(row['dr_cr']), 
                float(row['txn_amt']), float(row['closing_bal']), 
                str(row['channel']), str(row['narration']), str(row['occupation']), float(row['turnover'])
            ))
        conn.commit()
        cursor.close()
        conn.close()
        print(f"[⚡ SYSTEM SCHEDULER] Auto-ingested {len(df_final)} transactions.")
        return True
    except Exception as e:
        print(f"[🚨 INGESTION EXCEPTION]: {e}")
        return False

# Daemon loop that pokes the data_pulling flag every 15s and ingests another
# batch whenever someone switches it on from the config page.
def continuous_data_pull_scheduler():
    while True:
        try:
            rows = execute_read("SELECT config_value FROM system_config WHERE config_key = 'data_pulling'")
            is_active = (rows and rows[0]['config_value'] == 'TRUE')
            if is_active:
                execute_batch_data_ingestion()
        except Exception as e:
            print(f"[⚙️ SCHEDULER FAULT]: {e}")
        time.sleep(15)


# =========================================================================
# 🔄 PAGINATED RULE ENGINE DAEMON
# =========================================================================

# Second daemon thread. Pulls unprocessed transactions 20 at a time, runs all
# three ML models over the batch, and writes any hits to the alerts tables.
# Only does work while the rule_engine config flag is on.
def paginated_rule_engine_scheduler():
    print("[⚙️ RULE WORKER] Paginated Rule evaluation thread active.")
    
    while True:
        try:
            rows = execute_read("SELECT config_value FROM system_config WHERE config_key = 'rule_engine'")
            is_engine_on = (rows and rows[0]['config_value'] == 'TRUE')
            
            if is_engine_on:
                model_paths = {
                    'm1': 'model_rule1_gst.pkl',
                    'm2': 'model_rule2_high_credit.pkl',
                    'm3': 'model_rule3_atm_withdrawal.pkl'
                }
                
                models_ready = all(os.path.exists(path) for path in model_paths.values())
                
                if models_ready:
                    df_rows = execute_read("SELECT * FROM transaction_details WHERE is_processed = 'N' OR is_processed IS NULL LIMIT 20")
                    df_tx = pd.DataFrame(df_rows)
                    
                    if not df_tx.empty:
                        df_tx['txn_amt'] = pd.to_numeric(df_tx['txn_amt'], errors='coerce').fillna(0.0)
                        df_tx['account_age'] = (pd.to_datetime('today') - pd.to_datetime(df_tx['aod'], errors='coerce')).dt.days.fillna(0).astype(int)

                        credit_sums = df_tx[df_tx['dr_cr'].str.upper() == 'CR'].groupby('acn')['txn_amt'].sum().to_dict()
                        debit_sums = df_tx[df_tx['dr_cr'].str.upper() == 'DR'].groupby('acn')['txn_amt'].sum().to_dict()
                        df_tx['cumulative_credit_amount'] = df_tx['acn'].map(credit_sums).fillna(0.0)
                        df_tx['cumulative_debit_amount'] = df_tx['acn'].map(debit_sums).fillna(0.0)

                        with open(model_paths['m1'], 'rb') as f: m1_rf = pickle.load(f)
                        X1 = pd.DataFrame({
                            'account_age': df_tx['account_age'],
                            'is_gst_narration': df_tx['narration'].str.lower().str.contains('gst', na=False).astype(int),
                            'is_credit': (df_tx['dr_cr'].str.upper() == 'CR').astype(int)
                        })
                        df_tx['pred_m1'] = m1_rf.predict(X1)

                        with open(model_paths['m2'], 'rb') as f: m2_rf = pickle.load(f)
                        X2 = pd.DataFrame({
                            'account_age': df_tx['account_age'],
                            'is_premature_narration': df_tx['narration'].str.lower().str.contains('premature', na=False).astype(int),
                            'cumulative_credit_amount': df_tx['cumulative_credit_amount']
                        })
                        df_tx['pred_m2'] = m2_rf.predict(X2)

                        with open(model_paths['m3'], 'rb') as f: m3_rf = pickle.load(f)
                        X3 = pd.DataFrame({
                            'account_age': df_tx['account_age'],
                            'cumulative_credit_amount': df_tx['cumulative_credit_amount'],
                            'cumulative_debit_amount': df_tx['cumulative_debit_amount'],
                            'is_atm_channel': df_tx['channel'].str.lower().str.contains('atm', na=False).astype(int)
                        })
                        df_tx['pred_m3'] = m3_rf.predict(X3)

                        db_alerts_batch = []
                        processed_ids = []

                        for _, row in df_tx.iterrows():
                            acn_str = str(row['acn'])
                            current_row_id = int(row['id'])
                            processed_ids.append(current_row_id)
                            
                            if row['pred_m1'] == 1:
                                db_alerts_batch.append((acn_str, "RULE_1", "AI: GST Refund Fraud Pattern", "Flagged"))
                            if row['pred_m2'] == 1:
                                db_alerts_batch.append((acn_str, "RULE_2", "AI: High Inflow in New Account", "Flagged"))
                            if row['pred_m3'] == 1:
                                db_alerts_batch.append((acn_str, "RULE_3", "AI: ATM Cashout Sweep", "Flagged"))

                        if db_alerts_batch:
                            insert_alerts_to_both_dbs(db_alerts_batch)

                        if processed_ids:
                            for row_id in processed_ids:
                                execute_write("UPDATE transaction_details SET is_processed = 'Y' WHERE id = %s", (row_id,))
                else:
                    print("[⚠️ SCHEDULER WARNING] Machine learning predictive binaries missing.")
        except Exception as e:
            print(f"[🚨 PAGINATED ENGINE FAULT]: {e}")
            
        time.sleep(10)


# =========================================================================
# 🔐 AUTH & PORTAL SECURITY ROUTES
# =========================================================================

# Landing page - just renders the sign-up form.
@app.route('/')
def register():
    return render_template("register.html")

# Registration form POST. Duplicate usernames trip the unique constraint and
# we just re-render with a "taken" message instead of crashing.
@app.route('/register', methods=['POST'])
def save_user():
    username = request.form['username']
    password = request.form['password']
    encrypted_password = hash_password(password)

    try:
        execute_write("INSERT INTO users(username, password) VALUES (%s, %s)", (username, encrypted_password))
        return redirect('/login')
    except Exception as e:
        return render_template("register.html", message="Username already exists in records.")

# Just the login page.
@app.route('/login')
def login():
    return render_template("login.html")

# Login form POST. Compares the hashed password against the DB and stashes
# the username in the session if it matches, then heads to the dashboard.
@app.route('/check', methods=['POST'])
def check():
    username = request.form.get('username')
    password = request.form.get('password') 
    encrypted_password = hash_password(password)
    users = execute_read("SELECT * FROM users WHERE username = %s AND password = %s", (username, encrypted_password))
    
    if users:
        session['user'] = username
        return redirect(url_for('dashboard_view'))
    else:
        return render_template('login.html', message="Invalid Username or Password!")


# Clears the session and sends the user back to the login screen.
@app.route('/logout')
def logout():
    session.pop('user', None)
    return redirect(url_for('login'))

# Simple forgot-password page.
@app.route('/forgot')
def forgot():
    return render_template('forgot.html')

# Password reset for when someone forgets theirs. No email flow here - if the
# username exists we just overwrite the hash and tell them to log in.
@app.route('/reset-password', methods=['POST'])
def reset_password():
    username = request.form.get('username')
    new_password = request.form.get('new_password')
    
    if not username or not new_password:
        return render_template('forgot.html', message="All fields are required!")
        
    users = execute_read("SELECT * FROM users WHERE username = %s", (username,))
    
    if not users:
        return render_template('forgot.html', message="Username not found in records!")
        
    encrypted_password = hash_password(new_password)
    
    try:
        execute_write("UPDATE users SET password = %s WHERE username = %s", (encrypted_password, username))
        return render_template('forgot.html', message="Password updated successfully. Please login.")
    except Exception as e:
        return render_template('forgot.html', message=f"Error: {str(e)}")


# =========================================================================
# 📊 UI INTERFACES ROUTES
# =========================================================================

# Main dashboard. /home and /dashboard are aliases so either one works.
@app.route('/home')
@app.route('/dashboard')
@login_required
def dashboard_view():
    return render_template('dashboard.html')

# Reads the current on/off state of data pulling and the rule engine so the
# config page can draw the toggles in the right position.
@app.route('/config')
@login_required
def config_view():
    data_pulling_state = False
    rule_engine_state = False
    try:
        rows = execute_read("SELECT config_key, config_value FROM system_config")
        for row in rows:
            if row['config_key'] == 'data_pulling' and row['config_value'] == 'TRUE':
                data_pulling_state = True
            elif row['config_key'] == 'rule_engine' and row['config_value'] == 'TRUE':
                rule_engine_state = True
    except Exception as e:
        print(f"[ERROR] Configuration read failure: {e}")
    return render_template('config.html', data_pulling=data_pulling_state, rule_engine=rule_engine_state)

# Static rules page - building/saving rules actually happens through the
# /save-rule API further down.
@app.route('/rule')
@login_required
def render_rule_page():
    return render_template('rules.html')

# Renders the reports page pre-loaded with every alert, newest first.
@app.route('/reports')
@login_required
def reports_view():
    try:
        query = "SELECT id, account_id, rule_name, alert_message, status, created_at FROM alert_details ORDER BY id DESC"
        alerts = execute_read(query, dictionary=True)
    except Exception as e:
        alerts = []
    return render_template('reports.html', alerts=alerts)


# =========================================================================
# 📊 REPORTS API ENDPOINT (FIXED FOR FRONTEND FETCH)
# =========================================================================
# Date-filtered report endpoint the frontend polls. Accepts GET or POST,
# returns per-rule counts plus the matching alert rows for the table.
@app.route('/get-reports', methods=['GET', 'POST'])
@login_required
def get_reports_api():
    try:
        if request.method == 'POST':
            req_data = request.get_json() or {}
            from_date = req_data.get('from_date')
            to_date = req_data.get('to_date')
        else:
            from_date = request.args.get('from_date')
            to_date = request.args.get('to_date')
            
        if not from_date or not to_date:
            return jsonify({'status': 'error', 'message': 'Both from_date and to_date are required'}), 400
            
        start_str = from_date + " 00:00:00"
        end_str = to_date + " 23:59:59"

        # 1. Fetch Summary Counts per Rule
        count_query = """
            SELECT rule_name, COUNT(*) as count 
            FROM alert_details 
            WHERE created_at >= %s AND created_at <= %s
            GROUP BY rule_name
        """
        count_results = execute_read(count_query, (start_str, end_str), dictionary=True)
        
        rule1_count = 0
        rule2_count = 0
        rule3_count = 0
        
        for row in count_results:
            r_name = row['rule_name']
            if 'RULE_1' in r_name or 'GST' in r_name:
                rule1_count = row['count']
            elif 'RULE_2' in r_name or 'High Inflow' in r_name:
                rule2_count = row['count']
            elif 'RULE_3' in r_name or 'ATM' in r_name:
                rule3_count = row['count']

        # 2. Fetch Detailed Rows
        detail_query = """
            SELECT id, account_id, rule_name, alert_message, status, created_at as timestamp 
            FROM alert_details 
            WHERE created_at >= %s AND created_at <= %s
            ORDER BY created_at DESC
        """
        reports_results = execute_read(detail_query, (start_str, end_str), dictionary=True)
        
        return jsonify({
            'status': 'success',
            'rule1_count': rule1_count,
            'rule2_count': rule2_count,
            'rule3_count': rule3_count,
            'reports': reports_results
        })
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 500


# =========================================================================
# 📊 ALERT SUMMARY API ENDPOINT FOR REPORTS
# =========================================================================
# Lighter version of the summary - just the counts per rule, used to refresh
# the chart widgets without pulling the whole alert list.
@app.route('/api/alert-summary', methods=['GET'])
@login_required
def alert_summary_api():
    try:
        from_date = request.args.get('from_date')
        to_date = request.args.get('to_date')
        
        if not from_date or not to_date:
            return jsonify({'status': 'error', 'message': 'Both from_date and to_date are required'}), 400
            
        start_str = from_date + " 00:00:00"
        end_str = to_date + " 23:59:59"

        query = """
            SELECT rule_name, COUNT(*) as count 
            FROM alert_details 
            WHERE created_at >= %s AND created_at <= %s
            GROUP BY rule_name
        """
        results = execute_read(query, (start_str, end_str), dictionary=True)
        
        summary = {
            "RULE_1": {"name": "GST Refund Fraud Pattern", "count": 0},
            "RULE_2": {"name": "High Inflow in New Account", "count": 0},
            "RULE_3": {"name": "ATM Cashout Sweep", "count": 0}
        }
        
        for row in results:
            r_name = row['rule_name']
            if r_name in summary:
                summary[r_name]["count"] = row['count']
                
        return jsonify({
            'status': 'success',
            'summary': summary
        })
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 500


# =========================================================================
# 📋 DETAILED ALERT REPORT API ENDPOINT FOR TABLE VIEW
# =========================================================================
# Returns the detailed alert rows for the reports table, filtered by date.
@app.route('/api/alert-report', methods=['GET'])
@login_required
def alert_report_api():
    try:
        from_date = request.args.get('from_date')
        to_date = request.args.get('to_date')
        
        if not from_date or not to_date:
            return jsonify({'status': 'error', 'message': 'Both from_date and to_date are required'}), 400
            
        start_str = from_date + " 00:00:00"
        end_str = to_date + " 23:59:59"

        query = """
            SELECT id, account_id, rule_name, alert_message, status, created_at 
            FROM alert_details 
            WHERE created_at >= %s AND created_at <= %s
            ORDER BY created_at DESC
        """
        results = execute_read(query, (start_str, end_str), dictionary=True)
        
        return jsonify({
            'status': 'success',
            'alerts': results
        })
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 500


# =========================================================================
# 📈 DYNAMIC WEEKLY ALERTS API ENDPOINT (BAR CHART)
# =========================================================================
# Feeds the bar chart: alerts bucketed by rule per day across a week. If no
# date is sent we take the newest alert and back up to the start of its week.
@app.route('/api/weekly-alerts')
@login_required
def weekly_alerts():
    try:
        date_str = request.args.get('date')
        
        if date_str:
            target_date = datetime.strptime(date_str, '%Y-%m-%d')
        else:
            latest_row = execute_read("SELECT MAX(created_at) as max_date FROM alert_details", dictionary=True)
            if latest_row and latest_row[0]['max_date']:
                max_d = latest_row[0]['max_date']
                if isinstance(max_d, str):
                    target_date = datetime.strptime(max_d.split()[0], '%Y-%m-%d')
                else:
                    target_date = max_d
            else:
                target_date = datetime.now()
            
        start_of_week = target_date - timedelta(days=(target_date.weekday() + 1) % 7)
        date_objs = [start_of_week + timedelta(days=i) for i in range(7)]
        
        dates_str = [d.strftime('%Y-%m-%d') for d in date_objs]
        labels_display = [d.strftime('%d %b') for d in date_objs]
        
        start_str = dates_str[0] + " 00:00:00"
        end_str = dates_str[-1] + " 23:59:59"

        query = """
            SELECT rule_name, DATE(created_at) as alert_date, COUNT(*) as count 
            FROM alert_details 
            WHERE created_at >= %s AND created_at <= %s
            GROUP BY rule_name, DATE(created_at)
        """
        results = execute_read(query, (start_str, end_str), dictionary=True)
        
        rule_data = defaultdict(lambda: {d: 0 for d in dates_str})
        rules_set = set()
        
        for row in results:
            r_name = row['rule_name']
            r_date = str(row['alert_date'])
            count = row['count']
            rules_set.add(r_name)
            if r_date in rule_data[r_name]:
                rule_data[r_name][r_date] = count

        datasets = []
        colors = ['#1f77b4', '#ff7f0e', '#2ca02c', '#d62728', '#9467bd'] 
        
        for i, rule in enumerate(sorted(rules_set)):
            datasets.append({
                'label': rule,
                'data': [rule_data[rule][d] for d in dates_str],
                'backgroundColor': colors[i % len(colors)]
            })
            
        return jsonify({
            'status': 'success',
            'dates': labels_display,
            'datasets': datasets,
            'selected_week_start': dates_str[0]
        })
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 500


# =========================================================================
# 🥧 DOUGHNUT CHART API ENDPOINT (WITH SYNCHRONIZED DATE FILTER)
# =========================================================================
# Same week-window logic as weekly-alerts but flattens everything into
# per-rule totals so the doughnut chart has something to spin.
@app.route('/api/rule-distribution')
@login_required
def rule_distribution():
    try:
        date_str = request.args.get('date')
        
        if date_str:
            target_date = datetime.strptime(date_str, '%Y-%m-%d')
        else:
            latest_row = execute_read("SELECT MAX(created_at) as max_date FROM alert_details", dictionary=True)
            if latest_row and latest_row[0]['max_date']:
                max_d = latest_row[0]['max_date']
                if isinstance(max_d, str):
                    target_date = datetime.strptime(max_d.split()[0], '%Y-%m-%d')
                else:
                    target_date = max_d
            else:
                target_date = datetime.now()
                
        start_of_week = target_date - timedelta(days=(target_date.weekday() + 1) % 7)
        date_objs = [start_of_week + timedelta(days=i) for i in range(7)]
        
        dates_str = [d.strftime('%Y-%m-%d') for d in date_objs]
        start_str = dates_str[0] + " 00:00:00"
        end_str = dates_str[-1] + " 23:59:59"

        query = """
            SELECT rule_name, COUNT(*) as count 
            FROM alert_details 
            WHERE created_at >= %s AND created_at <= %s
            GROUP BY rule_name
        """
        results = execute_read(query, (start_str, end_str), dictionary=True)

        labels = []
        data_counts = []
        colors = ['#1f77b4', '#ff7f0e', '#2ca02c', '#d62728', '#9467bd']

        for row in results:
            labels.append(row['rule_name'])
            data_counts.append(row['count'])

        return jsonify({
            'status': 'success',
            'labels': labels,
            'data': data_counts,
            'colors': colors[:len(labels)]
        })
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 500


# =========================================================================
# ⚙️ CONTROL ENDPOINTS & CONFIG MANAGERS
# =========================================================================

# Manual "pull data now" button - flips the flag on and ingests one batch
# immediately so you don't have to sit around waiting for the scheduler.
@app.route('/pull-data', methods=['POST'])
@login_required
def pull_data_instant_api():
    try:
        execute_write("UPDATE system_config SET config_value = 'TRUE' WHERE config_key = 'data_pulling'")
        success = execute_batch_data_ingestion()
        if success:
            return jsonify({"status": "success", "message": "First batch pull compiled successfully."})
        else:
            return jsonify({"status": "error", "message": "Primary data nodes returned exception errors."}), 500
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

# Toggles the data_pulling / rule_engine flags from the config page.
@app.route('/update-config', methods=['POST'])
@login_required
def update_config_state():
    try:
        payload = request.get_json() or {}
        key = payload.get('key')
        is_active = payload.get('active', False)
        
        if key not in ['data_pulling', 'rule_engine']:
            return jsonify({"status": "error", "message": "Parameters validation failed."}), 400
            
        db_val = 'TRUE' if is_active else 'FALSE'
        execute_write("UPDATE system_config SET config_value = %s WHERE config_key = %s", (db_val, key))
        return jsonify({"status": "success", "message": f"{key} register modified successfully."})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

# Creates or updates a rule along with its conditions. The presence of a
# rule_id decides between insert and update; on update we wipe and rewrite
# the conditions to keep things consistent.
@app.route('/save-rule', methods=['POST'])
@login_required
def save_rule():
    try:
        data = request.get_json() or {}
        rule_id = data.get('rule_id')
        rule_name = data.get('rule_name')
        rule_desc = data.get('rule_description')
        conditions = data.get('conditions', [])

        if not rule_name:
            return jsonify({"status": "error", "message": "Rule name is required."}), 400

        if rule_id:
            execute_write(
                "UPDATE rules SET rule_name = %s, rule_description = %s WHERE id = %s",
                (rule_name, rule_desc, rule_id)
            )
            execute_write("DELETE FROM rule_conditions WHERE rule_id = %s", (rule_id,))
            target_rule_id = rule_id
        else:
            execute_write("INSERT INTO rules (rule_name, rule_description) VALUES (%s, %s)", (rule_name, rule_desc))
            last_inserted = execute_read("SELECT id FROM rules ORDER BY id DESC LIMIT 1")
            if not last_inserted:
                return jsonify({"status": "error", "message": "Database write integrity violation."})
            target_rule_id = last_inserted[0]['id']

        for cond in conditions:
            if not cond.get('parameter'):
                continue
            execute_write("""
                INSERT INTO rule_conditions (rule_id, parameter_name, operator, value_string, logical_operator)
                VALUES (%s, %s, %s, %s, %s)
            """, (target_rule_id, cond.get('parameter'), cond.get('operator'), cond.get('value'), cond.get('logical')))

        return jsonify({"status": "success", "message": "Dynamic expressions bound to system engine.", "rule_id": target_rule_id})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)})

# Lists every saved rule with its conditions attached, so the rules page can
# render and edit the existing ones.
@app.route('/get-rules', methods=['GET'])
@login_required
def get_rules():
    try:
        rows = execute_read("SELECT id, rule_name, rule_description FROM rules ORDER BY id DESC")
        enriched_rules = []

        for row in rows:
            rule_id = row['id']
            conditions = execute_read(
                "SELECT parameter_name as parameter, operator, value_string as value, logical_operator as logical FROM rule_conditions WHERE rule_id = %s ORDER BY id",
                (rule_id,),
                dictionary=True
            )
            rule_payload = dict(row)
            rule_payload['conditions'] = conditions or []
            enriched_rules.append(rule_payload)

        return jsonify({"status": "success", "data": enriched_rules})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)})

# Removes a rule by id - the FK cascade takes care of its conditions.
@app.route('/delete-rule/<int:rule_id>', methods=['POST'])
@login_required
def delete_rule(rule_id):
    try:
        execute_write("DELETE FROM rules WHERE id = %s", (rule_id,))
        return jsonify({"status": "success", "message": "Rule deleted successfully."})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


# Spin up the data pull and rule engine workers as daemon threads, then start
# the app. The WERKZEUG_RUN_MAIN check stops the debug reloader from spawning
# a second set of threads.
if __name__ == "__main__":
    if not os.environ.get('WERKZEUG_RUN_MAIN') or os.environ.get('WERKZEUG_RUN_MAIN') == 'true':
        t1 = threading.Thread(target=continuous_data_pull_scheduler, daemon=True)
        t1.start()
        
        t2 = threading.Thread(target=paginated_rule_engine_scheduler, daemon=True)
        t2.start()
        
    app.run(debug=True)
