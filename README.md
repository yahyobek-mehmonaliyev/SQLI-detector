# 🛡️ SQL Injection Detector

Login inputlarini **real SQLite bazaga** qarshi tekshiradi, SQL injection hujumlarini aniqlaydi va xavfsiz query bilan solishtirib ko'rsatadi.

## ✨ Imkoniyatlari

- 🔍 **43+ SQL injection pattern** — Auth Bypass, UNION, Time-based, Boolean-based, Destructive va boshqalar
- 🗄️ **Real database** — haqiqiy SQLite baza bilan ishlaydi
- 🌐 **Web interfeys** — zamonaviy dark-theme UI
- 💻 **Terminal tekshirish** — web serversiz tezkor tekshirish
- 📊 **Risk scoring** — har bir hujumga xavf darajasi beradi
- 📝 **Hujum loglari** — barcha urinishlar logga yoziladi

## 🚀 O'rnatish

### GitHub'dan:

```bash
git clone https://github.com/username/sqli-detector.git
cd sqli-detector
pip install .
```

### Development rejimida:

```bash
git clone https://github.com/username/sqli-detector.git
cd sqli-detector
pip install -e .
```

## 📖 Foydalanish

### Web server ishga tushirish:

```bash
# Standart (port 5000)
sqli-detector

# Boshqa portda
sqli-detector --port 8080

# Tarmoqdan kirish imkoniyati
sqli-detector --host 0.0.0.0 --port 8080
```

Keyin brauzerda oching: http://127.0.0.1:5000

### Terminal tekshirish (web serversiz):

```bash
# Tezkor tekshirish
sqli-detector --check "' OR 1=1 --"

# Admin bypass tekshirish
sqli-detector --check "admin' --"

# UNION hujum
sqli-detector --check "' UNION SELECT null,null,null --"
```

### Python modul sifatida:

```bash
python -m sqli_detector
```

### Versiyani ko'rish:

```bash
sqli-detector --version
```

## 🧪 Test payloadlar

| Payload | Turi | Xavf |
|---------|------|------|
| `' OR 1=1 --` | Auth Bypass | 🔴 Yuqori |
| `admin' --` | Auth Bypass | 🔴 Yuqori |
| `' UNION SELECT null,null,null,null,null,null --` | UNION-based | 🔴 Kritik |
| `' OR sleep(5) --` | Time-based Blind | 🔴 Yuqori |
| `'; DROP TABLE users --` | Destructive | 🔴 Kritik |
| `' OR ''='` | Tautology | 🔴 Yuqori |

## 📁 Loyiha strukturasi

```
sqli-detector/
├── pyproject.toml         # Package konfiguratsiyasi
├── README.md              # Shu fayl
├── requirements.txt       # Bog'liqliklar
├── LICENSE                # MIT litsenziya
└── sqli_detector/         # Asosiy package
    ├── __init__.py        # Versiya va metadata
    ├── __main__.py        # python -m qo'llab-quvvatlash
    ├── cli.py             # CLI interfeysi
    ├── app.py             # Flask web server
    ├── detector.py        # Kod tekshiruvchisi
    └── templates/
        └── index.html     # Web interfeys
```

## ⚙️ Texnologiyalar

- **Python 3.8+**
- **Flask** — web server
- **SQLite** — real database
- **sqlparse** — SQL formatting
- **colorama** — terminal ranglari

## ⚠️ Ogohlantirish

Bu vosita **faqat ta'lim maqsadida** yaratilgan. Uni ruxsatsiz tizimlarga qarshi ishlatish **noqonuniy**. Faqat o'z loyihalaringiz va test muhitlarida foydalaning.

## 📄 Litsenziya

MIT License — batafsil [LICENSE](LICENSE) faylida.
