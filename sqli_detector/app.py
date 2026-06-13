from flask import Flask, render_template, request, jsonify
import sqlite3
import re
import os
import sqlparse
import time
import json
from datetime import datetime


# ============================================================
# 1. PATHS — Package ichidagi yo'llar
# ============================================================

_PACKAGE_DIR = os.path.dirname(os.path.abspath(__file__))
_TEMPLATE_DIR = os.path.join(_PACKAGE_DIR, "templates")


def _get_data_dir():
    """Runtime ma'lumotlar uchun papka (CWD da yaratiladi)."""
    return os.getcwd()


def _get_db_path():
    return os.path.join(_get_data_dir(), "users.db")


def _get_log_path():
    return os.path.join(_get_data_dir(), "attack_log.json")


# ============================================================
# 2. DATABASE — Real SQLite baza yaratish
# ============================================================

def init_db():
    """Namunali foydalanuvchilar bilan real bazani yaratadi."""
    db_path = _get_db_path()
    conn = sqlite3.connect(db_path)
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            email TEXT,
            role TEXT DEFAULT 'user',
            balance REAL DEFAULT 0
        )
    """)
    # Namunali foydalanuvchilar
    sample_users = [
        ("admin",    "admin123",      "admin@company.uz",    "admin",     50000),
        ("manager",  "mngR!2024",     "manager@company.uz",  "manager",   25000),
        ("jasur",    "Jasur@2024",    "jasur@mail.uz",       "user",      12000),
        ("dilshod",  "D!lsh0d_pass",  "dilshod@mail.uz",     "user",      8500),
        ("gulnora",  "Gul_n0ra!",     "gulnora@mail.uz",     "user",      15000),
    ]
    for u in sample_users:
        try:
            c.execute("INSERT INTO users (username, password, email, role, balance) VALUES (?,?,?,?,?)", u)
        except sqlite3.IntegrityError:
            pass
    conn.commit()
    conn.close()


# ============================================================
# 3. SQL INJECTION PATTERN ENGINE — Keng qamrovli aniqlash
# ============================================================

SQLI_PATTERNS = [
    # --- Auth Bypass ---
    (r"(?i)'\s*or\s+['\"]?\w*['\"]?\s*=\s*['\"]?\w*['\"]?",   "Auth Bypass",       "high",   "Tautology orqali autentifikatsiyani chetlab o'tish"),
    (r"(?i)'\s*or\s+1\s*=\s*1",                                "Auth Bypass",       "high",   "OR 1=1 klassik hujum"),
    (r"(?i)'\s*or\s+true",                                     "Auth Bypass",       "high",   "OR TRUE orqali bypass"),
    (r"(?i)admin\s*'\s*--",                                    "Auth Bypass",       "high",   "Admin parolini chetlab o'tish"),
    (r"(?i)'\s*or\s+'[^']*'\s*=\s*'[^']*'",                   "Auth Bypass",       "high",   "String tautology hujum"),
    (r"(?i)'\s*or\s+''='",                                     "Auth Bypass",       "high",   "Bo'sh string tautology"),

    # --- UNION-based ---
    (r"(?i)union\s+(all\s+)?select",                           "UNION-based",       "critical","UNION SELECT orqali boshqa jadvaldan ma'lumot o'g'irlash"),
    (r"(?i)union\s+select\s+null",                             "UNION-based",       "critical","NULL orqali ustunlar sonini aniqlash"),
    (r"(?i)union\s+select\s+\d+",                              "UNION-based",       "critical","Raqamlar orqali ustunlarni mapping qilish"),
    (r"(?i)union\s+select\s+group_concat",                     "UNION-based",       "critical","GROUP_CONCAT bilan jadval ma'lumotlarini yig'ish"),

    # --- Error-based ---
    (r"(?i)extractvalue\s*\(",                                 "Error-based",       "high",   "EXTRACTVALUE orqali xatolik chiqarish"),
    (r"(?i)updatexml\s*\(",                                    "Error-based",       "high",   "UPDATEXML orqali xatolik chiqarish"),
    (r"(?i)cast\s*\(.+\s+as\s",                                "Error-based",       "medium", "CAST orqali tur xatoligi"),
    (r"(?i)convert\s*\(.+,\s*int",                             "Error-based",       "medium", "CONVERT orqali xatolik olish"),

    # --- Time-based Blind ---
    (r"(?i)sleep\s*\(\s*\d+\s*\)",                             "Time-based Blind",  "high",   "SLEEP() bilan vaqt kechikishi orqali ma'lumot olish"),
    (r"(?i)benchmark\s*\(",                                    "Time-based Blind",  "high",   "BENCHMARK() bilan server yuklash"),
    (r"(?i)waitfor\s+delay",                                   "Time-based Blind",  "high",   "WAITFOR DELAY (MSSQL) orqali kechikish"),
    (r"(?i)pg_sleep\s*\(",                                     "Time-based Blind",  "high",   "PG_SLEEP (PostgreSQL) orqali kechikish"),

    # --- Boolean-based Blind ---
    (r"(?i)'\s*and\s+1\s*=\s*1",                               "Boolean-based",     "medium", "AND 1=1 bilan true shart tekshirish"),
    (r"(?i)'\s*and\s+1\s*=\s*2",                               "Boolean-based",     "medium", "AND 1=2 bilan false shart tekshirish"),
    (r"(?i)'\s*and\s+substring\s*\(",                          "Boolean-based",     "high",   "SUBSTRING bilan harf-harf ma'lumot olish"),
    (r"(?i)'\s*and\s+ascii\s*\(",                              "Boolean-based",     "high",   "ASCII() bilan belgi kodi tekshirish"),
    (r"(?i)'\s*and\s+length\s*\(",                             "Boolean-based",     "medium", "LENGTH() bilan ma'lumot uzunligini aniqlash"),

    # --- Destructive ---
    (r"(?i)';\s*drop\s+(table|database)",                      "Destructive",       "critical","DROP — jadval yoki bazani o'chirish"),
    (r"(?i)';\s*delete\s+from",                                "Destructive",       "critical","DELETE — ma'lumotlarni o'chirish"),
    (r"(?i)';\s*update\s+\w+\s+set",                           "Destructive",       "critical","UPDATE — ma'lumotlarni o'zgartirish"),
    (r"(?i)';\s*insert\s+into",                                "Destructive",       "high",   "INSERT — zararli ma'lumot qo'shish"),
    (r"(?i)';\s*truncate\s+",                                  "Destructive",       "critical","TRUNCATE — jadvalni tozalash"),
    (r"(?i)';\s*alter\s+",                                     "Destructive",       "critical","ALTER — jadval strukturasini o'zgartirish"),

    # --- Comment Injection ---
    (r"--\s*$",                                                "Comment Injection", "medium", "-- bilan SQL qatorini kommentga aylantirish"),
    (r"#\s*$",                                                 "Comment Injection", "medium", "# bilan SQL qatorini kommentga aylantirish"),
    (r"/\*.*\*/",                                              "Comment Injection", "medium", "/* */ blok kommentariya"),

    # --- Statement Termination ---
    (r"';\s*\w+",                                              "Stacked Queries",   "high",   "'; bilan yangi SQL buyruq qo'shish"),

    # --- Information Schema ---
    (r"(?i)information_schema",                                "Recon / Enumeration","high",  "information_schema dan jadval ro'yxatini olish"),
    (r"(?i)table_name",                                        "Recon / Enumeration","medium","Jadval nomlarini aniqlash"),
    (r"(?i)column_name",                                       "Recon / Enumeration","medium","Ustun nomlarini aniqlash"),
    (r"(?i)schema_name",                                       "Recon / Enumeration","medium","Schema nomini aniqlash"),

    # --- System Functions ---
    (r"(?i)@@version",                                         "Fingerprinting",    "medium", "DB versiyasini aniqlash"),
    (r"(?i)version\s*\(\s*\)",                                 "Fingerprinting",    "medium", "VERSION() orqali DB turini aniqlash"),
    (r"(?i)database\s*\(\s*\)",                                "Fingerprinting",    "medium", "DATABASE() orqali joriy baza nomini olish"),
    (r"(?i)current_user",                                      "Fingerprinting",    "medium", "Joriy DB foydalanuvchisini aniqlash"),
    (r"(?i)user\s*\(\s*\)",                                    "Fingerprinting",    "medium", "USER() orqali foydalanuvchi nomini olish"),

    # --- Oddiy lekin xavfli belgilar ---
    (r"'\s*;\s*$",                                             "Statement Termination","low", "Oddiy tirnoq + nuqta-vergul"),
]


def detect_sqli(value):
    """Inputni barcha patternlar bo'yicha tekshiradi."""
    results = []
    seen_types = set()
    for pattern, sqli_type, severity, description in SQLI_PATTERNS:
        match = re.search(pattern, value)
        if match:
            key = f"{sqli_type}:{match.group(0)}"
            if key not in seen_types:
                seen_types.add(key)
                results.append({
                    "type": sqli_type,
                    "severity": severity,
                    "match": match.group(0).strip(),
                    "description": description
                })
    return results


# ============================================================
# 4. REAL QUERY SIMULATOR — Haqiqiy SQL query yaratib ko'rsatadi
# ============================================================

def simulate_vulnerable_query(username, password):
    """
    XAVFLI usulda query yaratadi (demo uchun).
    Haqiqiy SQL qanday ko'rinishda bo'lishini ko'rsatadi.
    """
    # Bu yerda biz string concatenation orqali xavfli SQL hosil qilamiz
    unsafe_query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
    formatted_sql = sqlparse.format(unsafe_query, reindent=True, keyword_case='upper')

    result = {
        "raw_query": unsafe_query,
        "formatted_query": formatted_sql,
        "query_result": None,
        "rows_returned": 0,
        "data_leaked": False,
        "error": None
    }

    # Real bazada xavfli queryni bajarib ko'ramiz (faqat SELECT — read only)
    db_path = _get_db_path()
    try:
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        # Xavfsizlik: faqat bitta statement bajariladi
        # Multi-statement (DROP, DELETE) bajarilmaydi, lekin aniqlaydi
        if not re.search(r'(?i)(drop|delete|update|insert|alter|truncate)', unsafe_query.split("'", 2)[-1] if "'" in unsafe_query else ""):
            try:
                c.execute(unsafe_query)
                rows = c.fetchall()
                result["rows_returned"] = len(rows)
                if rows:
                    result["data_leaked"] = True
                    result["query_result"] = []
                    for row in rows[:10]:  # Max 10 ta
                        result["query_result"].append({
                            "id": row["id"],
                            "username": row["username"],
                            "password": row["password"],
                            "email": row["email"],
                            "role": row["role"],
                            "balance": row["balance"]
                        })
            except sqlite3.OperationalError as e:
                result["error"] = str(e)
        else:
            result["error"] = "Destructive query bloklandi (xavfsizlik sababli bajarilmadi)"
        conn.close()
    except Exception as e:
        result["error"] = str(e)

    return result


def simulate_safe_query(username, password):
    """XAVFSIZ usulda parameterized query bajaradi."""
    safe_query = "SELECT * FROM users WHERE username = ? AND password = ?"

    result = {
        "raw_query": f'cursor.execute("{safe_query}", ("{username}", "{password}"))',
        "formatted_query": sqlparse.format(safe_query, reindent=True, keyword_case='upper'),
        "query_result": None,
        "rows_returned": 0,
        "data_leaked": False,
        "error": None
    }

    db_path = _get_db_path()
    try:
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        c.execute(safe_query, (username, password))
        rows = c.fetchall()
        result["rows_returned"] = len(rows)
        if rows:
            result["query_result"] = []
            for row in rows:
                result["query_result"].append({
                    "id": row["id"],
                    "username": row["username"],
                    "email": row["email"],
                    "role": row["role"]
                })
        conn.close()
    except Exception as e:
        result["error"] = str(e)

    return result


# ============================================================
# 5. ATTACK LOGGER — Hujumlarni log qilish
# ============================================================

def log_attack(ip, username, password, vulns):
    """Aniqlangan hujumlarni faylga yozadi."""
    log_path = _get_log_path()
    entry = {
        "timestamp": datetime.now().isoformat(),
        "ip": ip,
        "username_input": username,
        "password_input": password,
        "threats_found": len(vulns),
        "types": list(set(v["type"] for v in vulns))
    }
    try:
        logs = []
        if os.path.exists(log_path):
            with open(log_path, "r", encoding="utf-8") as f:
                logs = json.load(f)
        logs.append(entry)
        # Oxirgi 500 ta log saqlanadi
        logs = logs[-500:]
        with open(log_path, "w", encoding="utf-8") as f:
            json.dump(logs, f, indent=2, ensure_ascii=False)
    except Exception:
        pass


# ============================================================
# 6. FLASK APP FACTORY
# ============================================================

def create_app():
    """Flask ilovasini yaratadi va sozlaydi."""
    app = Flask(__name__, template_folder=_TEMPLATE_DIR)

    # Database ni yaratish
    init_db()

    from sqli_detector import __version__

    @app.route("/")
    def index():
        return render_template("index.html")

    @app.route("/check", methods=["POST"])
    def check():
        data = request.get_json()
        username = data.get("username", "")
        password = data.get("password", "")

        if not username.strip() and not password.strip():
            return jsonify({"error": "Ma'lumot kiritilmadi"}), 400

        start_time = time.time()

        # 1. Pattern detection
        user_vulns = detect_sqli(username)
        pass_vulns = detect_sqli(password)
        all_vulns = user_vulns + pass_vulns
        is_vulnerable = len(all_vulns) > 0

        # 2. Real query simulation
        unsafe_result = simulate_vulnerable_query(username, password)
        safe_result = simulate_safe_query(username, password)

        elapsed = round((time.time() - start_time) * 1000, 1)

        # 3. Log attack
        if is_vulnerable:
            log_attack(request.remote_addr, username, password, all_vulns)

        # 4. Risk score
        severity_scores = {"critical": 10, "high": 7, "medium": 4, "low": 1}
        risk_score = min(100, sum(severity_scores.get(v["severity"], 0) for v in all_vulns) * 5)

        return jsonify({
            "vulnerable": is_vulnerable,
            "risk_score": risk_score,
            "username_vulns": user_vulns,
            "password_vulns": pass_vulns,
            "unsafe_query": unsafe_result,
            "safe_query": safe_result,
            "analysis_time_ms": elapsed,
            "patterns_checked": len(SQLI_PATTERNS),
            "total_threats": len(all_vulns)
        })

    @app.route("/stats", methods=["GET"])
    def stats():
        """Hujum statistikasini qaytaradi."""
        log_path = _get_log_path()
        try:
            if os.path.exists(log_path):
                with open(log_path, "r", encoding="utf-8") as f:
                    logs = json.load(f)
                return jsonify({
                    "total_attacks": len(logs),
                    "recent": logs[-5:] if logs else []
                })
            return jsonify({"total_attacks": 0, "recent": []})
        except Exception:
            return jsonify({"total_attacks": 0, "recent": []})

    @app.route("/db-info", methods=["GET"])
    def db_info():
        """Bazadagi foydalanuvchilar haqida ma'lumot (demo uchun)."""
        db_path = _get_db_path()
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        c.execute("SELECT id, username, role, balance FROM users")
        users = [dict(r) for r in c.fetchall()]
        conn.close()
        return jsonify({"users": users, "total": len(users)})

    return app


# ============================================================
# 7. STANDALONE STARTUP (orqaga moslik)
# ============================================================

if __name__ == "__main__":
    app = create_app()
    print(f"\n[+] Database tayyor: {_get_db_path()}")
    print(f"[+] {len(SQLI_PATTERNS)} ta SQL injection pattern yuklandi")
    print("[+] Server: http://127.0.0.1:5000\n")
    app.run(debug=True, port=5000)
