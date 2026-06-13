"""
SQL Injection Detector — Kod tekshiruvchisi.

Python kodda SQL injection zaifligini tekshiradi.

Foydalanish:
    from sqli_detector.detector import check_sql_injection
    check_sql_injection(code_string)
"""

import re
from colorama import init, Fore, Style

init(autoreset=True)


def check_sql_injection(code):
    """Python kodda SQL injection zaifligini tekshiradi."""
    vulnerabilities = []

    # 1. f-string bilan cursor.execute
    if re.search(r'cursor\.execute\s*\(\s*f["\']', code):
        vulnerabilities.append("f-string orqali SQL query — to'g'ridan-to'g'ri injection")

    # 2. .format() bilan cursor.execute
    if re.search(r'cursor\.execute\s*\(.+\.format\s*\(', code):
        vulnerabilities.append(".format() orqali SQL query — to'g'ridan-to'g'ri injection")

    # 3. % formatting bilan cursor.execute
    if re.search(r'cursor\.execute\s*\(.+%\s*[\(\w]', code):
        vulnerabilities.append("% formatting orqali SQL query — to'g'ridan-to'g'ri injection")

    # 4. String concatenation (+) bilan SQL query
    if re.search(r'cursor\.execute\s*\(.+\+\s*\w+', code):
        vulnerabilities.append("String concatenation (+) orqali SQL query")

    # 5. request.form / request.args to'g'ridan-to'g'ri queryda
    if re.search(r'request\.(form|args|values)\s*\[', code) and re.search(r'cursor\.execute', code):
        if not re.search(r'cursor\.execute\s*\(\s*["\'].*\?\s*["\'].*,\s*\(', code):
            vulnerabilities.append("request.form/args to'g'ridan-to'g'ri SQL queryga qo'shilgan")

    # 6. input() to'g'ridan-to'g'ri queryda
    if re.search(r'input\s*\(', code) and re.search(r'cursor\.execute', code):
        if not re.search(r'cursor\.execute\s*\(\s*["\'].*\?\s*["\'].*,\s*\(', code):
            vulnerabilities.append("input() to'g'ridan-to'g'ri SQL queryga qo'shilgan")

    # --- SQL Injection turini aniqlash ---
    types = []
    if re.search(r'(?i)union\s+select', code):
        types.append("UNION-based")
    if re.search(r'(?i)(extractvalue|updatexml|convert\(|cast\()', code):
        types.append("Error-based")
    if re.search(r'(?i)(or\s+1\s*=\s*1|and\s+1\s*=\s*1|or\s+\'1\')', code):
        types.append("Boolean-based")
    if re.search(r'(?i)(sleep\s*\(|benchmark\s*\(|waitfor\s+delay)', code):
        types.append("Time-based")

    # --- Natija ---
    if vulnerabilities:
        print(Fore.RED + Style.BRIGHT + "\n+----------------------------------------------+")
        print(Fore.RED + Style.BRIGHT + "|    !!  SQL INJECTION YUZAGA KELDI!  !!       |")
        print(Fore.RED + Style.BRIGHT + "+----------------------------------------------+")
        for v in vulnerabilities:
            print(Fore.RED + f"  [!] {v}")
        if types:
            print(Fore.YELLOW + "\n  Aniqlangan tur(lar): " + ", ".join(types))
        else:
            print(Fore.YELLOW + "\n  Tur: Umumiy (Generic SQL Injection)")
    else:
        print(Fore.GREEN + Style.BRIGHT + "\n+----------------------------------------------+")
        print(Fore.GREEN + Style.BRIGHT + "|    OK  KOD XAVFSIZ - SQL injection yo'q      |")
        print(Fore.GREEN + Style.BRIGHT + "+----------------------------------------------+")

    return vulnerabilities


# --- MAIN ---
if __name__ == "__main__":
    print(Fore.CYAN + Style.BRIGHT + "\n=== SQL Injection Tekshiruvchi ===")
    print(Fore.CYAN + "Python kodingizni kiriting (tugatish uchun bo'sh qator + Enter):\n")

    lines = []
    while True:
        try:
            line = input()
        except EOFError:
            break
        if line == "":
            break
        lines.append(line)

    code = "\n".join(lines)
    if code.strip():
        check_sql_injection(code)
    else:
        print(Fore.YELLOW + "Kod kiritilmadi!")
