"""
SQL Injection Detector
~~~~~~~~~~~~~~~~~~~~~

Login inputlarini real SQL bazaga qarshi tekshiradi,
SQL injection hujumlarini aniqlaydi va xavfsiz querylarni ko'rsatadi.

Foydalanish:
    $ sqli-detector              # Web serverni ishga tushirish
    $ sqli-detector --port 8080  # Boshqa portda ishga tushirish
    $ sqli-detector --check "' OR 1=1 --"  # Tezkor tekshirish
"""

__version__ = "2.0.0"
__author__ = "SQLI Team"
