"""
CLI interfeysi — sqli-detector buyrug'i uchun entry point.

Foydalanish:
    sqli-detector                      # Web serverni ishga tushirish (port 5000)
    sqli-detector --port 8080          # Boshqa portda
    sqli-detector --host 0.0.0.0      # Tarmoqdan kirish
    sqli-detector --check "payload"    # Terminalda tezkor tekshirish
    sqli-detector --version            # Versiyani ko'rsatish
"""

import argparse
import sys

from sqli_detector import __version__


def run_quick_check(payload):
    """Terminolda payload ni tekshirish (web serversiz)."""
    from colorama import init, Fore, Style
    init(autoreset=True)

    from sqli_detector.app import detect_sqli

    results = detect_sqli(payload)

    print()
    print(Fore.CYAN + Style.BRIGHT + "=" * 50)
    print(Fore.CYAN + Style.BRIGHT + "  SQL Injection Detector v" + __version__)
    print(Fore.CYAN + Style.BRIGHT + "=" * 50)
    print()
    print(Fore.WHITE + f"  Payload: {Fore.YELLOW}{payload}")
    print()

    if results:
        severity_scores = {"critical": 10, "high": 7, "medium": 4, "low": 1}
        risk_score = min(100, sum(severity_scores.get(v["severity"], 0) for v in results) * 5)

        risk_color = Fore.RED if risk_score >= 70 else Fore.YELLOW if risk_score >= 40 else Fore.GREEN
        print(risk_color + Style.BRIGHT + f"  [!] XAVF ANIQLANDI! Risk score: {risk_score}/100")
        print(risk_color + Style.BRIGHT + f"  Jami tahdidlar: {len(results)}")
        print()

        for i, v in enumerate(results, 1):
            sev = v["severity"].upper()
            sev_color = {
                "CRITICAL": Fore.RED,
                "HIGH": Fore.YELLOW,
                "MEDIUM": Fore.CYAN,
                "LOW": Fore.BLUE
            }.get(sev, Fore.WHITE)

            print(f"  {sev_color}[{sev}]{Fore.WHITE} {v['type']}")
            print(f"         {Fore.WHITE + Style.DIM}{v['description']}")
            print(f"         Match: {Fore.RED}{v['match']}")
            print()
    else:
        print(Fore.GREEN + Style.BRIGHT + "  [OK] XAVFSIZ -- SQL Injection topilmadi")
        print()

    print(Fore.CYAN + Style.DIM + "=" * 50)


def run_server(host, port, debug):
    """Flask web serverni ishga tushirish."""
    from sqli_detector.app import create_app

    app = create_app()
    print()
    print(f"[+] SQL Injection Detector v{__version__}")
    print(f"[+] Server: http://{host}:{port}")
    print(f"[+] To'xtatish uchun: Ctrl+C")
    print()
    app.run(host=host, port=port, debug=debug)


def main():
    """CLI entry point."""
    parser = argparse.ArgumentParser(
        prog="sqli-detector",
        description="SQL Injection Detector — login inputlarini real SQL bazaga qarshi tekshiradi",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Misollar:
  sqli-detector                          Web serverni ishga tushirish
  sqli-detector --port 8080              8080 portda ishga tushirish
  sqli-detector --host 0.0.0.0           Tarmoqdan kirish imkoniyati
  sqli-detector --check "' OR 1=1 --"    Tezkor tekshirish
  sqli-detector --check "admin' --"      Admin bypass tekshirish
        """
    )

    parser.add_argument(
        "--version", "-V",
        action="version",
        version=f"sqli-detector {__version__}"
    )
    parser.add_argument(
        "--check", "-c",
        metavar="PAYLOAD",
        help="Terminolda payload ni tekshirish (web serversiz)"
    )
    parser.add_argument(
        "--port", "-p",
        type=int,
        default=5000,
        help="Web server porti (default: 5000)"
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Web server hosti (default: 127.0.0.1)"
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        default=True,
        help="Debug rejimda ishga tushirish (default: True)"
    )
    parser.add_argument(
        "--no-debug",
        action="store_true",
        help="Debug rejimni o'chirish"
    )

    args = parser.parse_args()

    if args.check:
        run_quick_check(args.check)
    else:
        debug = not args.no_debug
        run_server(args.host, args.port, debug)


if __name__ == "__main__":
    main()
