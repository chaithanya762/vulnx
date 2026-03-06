import sqlite3
from config import DATABASE_NAME

def init_db():
    conn = sqlite3.connect(DATABASE_NAME)
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        target_url TEXT NOT NULL,
        scan_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        status TEXT DEFAULT 'pending',
        total_vulns INTEGER DEFAULT 0,
        risk_score TEXT DEFAULT 'Unknown'
    )''')
    c.execute('''CREATE TABLE IF NOT EXISTS vulnerabilities (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER,
        vuln_type TEXT,
        severity TEXT,
        url TEXT,
        description TEXT,
        ai_explanation TEXT,
        ai_fix TEXT,
        FOREIGN KEY (scan_id) REFERENCES scans(id)
    )''')
    conn.commit()
    conn.close()

def create_scan(target_url):
    conn = sqlite3.connect(DATABASE_NAME)
    c = conn.cursor()
    c.execute("INSERT INTO scans (target_url, status) VALUES (?, 'running')", (target_url,))
    scan_id = c.lastrowid
    conn.commit()
    conn.close()
    return scan_id

def save_vuln(scan_id, vuln_type, severity, url, description, ai_explanation="", ai_fix=""):
    conn = sqlite3.connect(DATABASE_NAME)
    c = conn.cursor()
    c.execute('''INSERT INTO vulnerabilities 
        (scan_id, vuln_type, severity, url, description, ai_explanation, ai_fix)
        VALUES (?, ?, ?, ?, ?, ?, ?)''',
        (scan_id, vuln_type, severity, url, description, ai_explanation, ai_fix))
    conn.commit()
    conn.close()

def update_scan_status(scan_id, status, total_vulns=0, risk_score="Low"):
    conn = sqlite3.connect(DATABASE_NAME)
    c = conn.cursor()
    c.execute("UPDATE scans SET status=?, total_vulns=?, risk_score=? WHERE id=?",
              (status, total_vulns, risk_score, scan_id))
    conn.commit()
    conn.close()

def get_all_scans():
    conn = sqlite3.connect(DATABASE_NAME)
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    c.execute("SELECT * FROM scans ORDER BY scan_date DESC")
    scans = [dict(row) for row in c.fetchall()]
    conn.close()
    return scans

def get_scan_by_id(scan_id):
    conn = sqlite3.connect(DATABASE_NAME)
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    c.execute("SELECT * FROM scans WHERE id=?", (scan_id,))
    scan = c.fetchone()
    conn.close()
    return dict(scan) if scan else None

def get_vulns_by_scan(scan_id):
    conn = sqlite3.connect(DATABASE_NAME)
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    c.execute("SELECT * FROM vulnerabilities WHERE scan_id=?", (scan_id,))
    vulns = [dict(row) for row in c.fetchall()]
    conn.close()
    return vulns
