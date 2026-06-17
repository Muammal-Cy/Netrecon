#!/usr/bin/env python3
# NetRecon - Intelligent Network Scanner v4.0
# Author: [Mu'ammal-Cy]
# Description: أداة مسح شبكي متقدمة مع اصطياد البانر وتخمين نظام التشغيل وتصدير التقارير

import socket
import sys
import threading
import time
import json
from datetime import datetime

# ====================== الألوان والإعدادات ======================
GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
BLUE = "\033[94m"
CYAN = "\033[96m"
RESET = "\033[0m"

TOP_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 111: "RPCbind", 135: "MSRPC", 139: "NetBIOS",
    143: "IMAP", 443: "HTTPS", 445: "SMB", 993: "IMAPS", 995: "POP3S",
    1723: "PPTP", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5900: "VNC", 8080: "HTTP-Alt", 8443: "HTTPS-Alt", 161: "SNMP",
    162: "SNMP-Trap", 389: "LDAP", 636: "LDAPS", 2049: "NFS",
    5060: "SIP", 5061: "SIP-TLS", 1433: "MSSQL", 1521: "Oracle-DB",
    2181: "ZooKeeper", 2375: "Docker", 2376: "Docker-SSL", 5672: "AMQP",
    6379: "Redis", 9200: "Elasticsearch", 9300: "Elasticsearch",
    11211: "Memcached", 27017: "MongoDB"
}
PORTS_TO_SCAN = sorted(set(TOP_PORTS.keys()))

results = []
lock = threading.Lock()
target_ip = ""
target_host = ""


# ====================== دوال المسح الأساسية ======================
def resolve_target(target):
    try:
        ip = socket.gethostbyname(target)
        return ip
    except socket.gaierror:
        print(f"{RED}[!] خطأ: لا يمكن حل النطاق {target}{RESET}")
        return None


def guess_os_from_ttl(ttl):
    if ttl == 64:
        return "Linux / Unix"
    elif ttl == 128:
        return "Windows"
    elif ttl == 255:
        return "Solaris / Cisco"
    elif ttl > 128:
        return "Unix / BSD (محتمل)"
    else:
        return "غير معروف"


def grab_banner(sock, port):
    try:
        sock.settimeout(2.0)
        if port in [80, 443, 8080, 8443]:
            sock.send(b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n")
        elif port in [21, 25, 110, 143, 993, 995]:
            pass
        else:
            sock.send(b"\n")
        
        banner = sock.recv(1024).decode(errors='ignore').strip()
        lines = banner.split('\n')
        for line in lines:
            if line.strip():
                return line.strip()[:200]
        return "بانر فارغ أو غير قابل للقراءة"
    except Exception:
        return "لم يتمكن من قراءة البانر"


def scan_port(ip, port):
    global target_host
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(2.0)
        result = sock.connect_ex((ip, port))
        if result == 0:
            try:
                ttl = sock.getsockopt(socket.IPPROTO_IP, socket.IP_TTL)
            except:
                ttl = "غير متاح"
            
            banner = grab_banner(sock, port)
            os_guess = guess_os_from_ttl(ttl) if isinstance(ttl, int) else "غير معروف"
            service = TOP_PORTS.get(port, "خدمة غير معروفة")
            
            with lock:
                results.append({
                    "port": port,
                    "service": service,
                    "banner": banner,
                    "os_guess": os_guess,
                    "ttl": str(ttl)
                })
            
            print(f"{GREEN}[+] المنفذ {port} مفتوح ({service}){RESET}")
            print(f"    {CYAN}├─ البانر: {banner[:80]}...{RESET}")
            print(f"    └─ نظام التشغيل: {os_guess} (TTL={ttl}){RESET}")
        sock.close()
    except Exception:
        pass


def worker(ip, port, semaphore):
    with semaphore:
        scan_port(ip, port)



# ====================== دوال كتابة التقارير (الجديد) ======================
def save_json_report():
    """حفظ النتائج في ملف JSON"""
    data = {
        "target": target_host,
        "ip": target_ip,
        "scan_date": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        "total_open_ports": len(results),
        "ports": results
    }
    filename = f"report_{target_host.replace('.', '_')}.json"
    with open(filename, 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=4, ensure_ascii=False)
    print(f"{GREEN}[✓] تم حفظ تقرير JSON بنجاح: {filename}{RESET}")


def save_html_report():
    """حفظ النتائج في ملف HTML بتنسيق جدول احترافي"""
    filename = f"report_{target_host.replace('.', '_')}.html"
    
    # بناء صفوف الجدول
    table_rows = ""
    for r in results:
        table_rows += f"""
        <tr>
            <td><strong>{r['port']}</strong></td>
            <td>{r['service']}</td>
            <td><code>{r['banner']}</code></td>
            <td><span class="badge">{r['os_guess']}</span></td>
        </tr>
        """
    
    if not results:
        table_rows = "<tr><td colspan='4' style='text-align:center;color:red;'>لم يتم اكتشاف أي منافذ مفتوحة</td></tr>"

    html_content = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>تقرير NetRecon - {target_host}</title>
        <style>
            body {{
                font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
                background-color: #121212;
                color: #e0e0e0;
                margin: 40px;
                direction: ltr;
            }}
            .container {{
                max-width: 1200px;
                margin: 0 auto;
                background: #1e1e1e;
                padding: 30px;
                border-radius: 15px;
                box-shadow: 0 0 20px rgba(0,255,0,0.1);
                border: 1px solid #2a2a2a;
            }}
            h1 {{
                color: #00ff88;
                border-bottom: 2px solid #00ff88;
                padding-bottom: 10px;
                text-shadow: 0 0 10px rgba(0,255,136,0.3);
            }}
            .info-box {{
                background: #2a2a2a;
                padding: 15px;
                border-radius: 8px;
                margin-bottom: 25px;
                display: flex;
                gap: 30px;
                flex-wrap: wrap;
            }}
            .info-item {{
                color: #aaa;
            }}
            .info-item span {{
                color: #fff;
                font-weight: bold;
            }}
            table {{
                width: 100%;
                border-collapse: collapse;
                margin-top: 20px;
            }}
            th {{
                background-color: #00ff88;
                color: #121212;
                padding: 12px;
                text-align: center;
                font-weight: bold;
            }}
            td {{
                padding: 12px;
                border-bottom: 1px solid #333;
                text-align: center;
            }}
            tr:hover {{
                background-color: #2a2a2a;
            }}
            .badge {{
                background-color: #00ff88;
                color: #121212;
                padding: 4px 12px;
                border-radius: 20px;
                font-weight: bold;
                font-size: 0.85em;
            }}
            code {{
                background: #2a2a2a;
                padding: 2px 8px;
                border-radius: 4px;
                color: #ffaa00;
                font-size: 0.9em;
            }}
            .footer {{
                margin-top: 30px;
                text-align: center;
                color: #555;
                font-size: 0.9em;
                border-top: 1px solid #333;
                padding-top: 20px;
            }}
        </style>
    </head>
    <body>
        <div class="container">
            <h1>🛡️ NetRecon - تقرير المسح المتقدم</h1>
            
            <div class="info-box">
                <div class="info-item">🎯 الهدف: <span>{target_host}</span></div>
                <div class="info-item">📡 IP: <span>{target_ip}</span></div>
                <div class="info-item">📅 التاريخ: <span>{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</span></div>
                <div class="info-item">📊 المنافذ المفتوحة: <span>{len(results)}</span></div>
            </div>

            <table>
                <thead>
                    <tr>
                        <th>المنفذ</th>
                        <th>الخدمة</th>
                        <th>البانر (Banner)</th>
                        <th>نظام التشغيل المُخمّن</th>
                    </tr>
                </thead>
                <tbody>
                    {table_rows}
                </tbody>
            </table>

            <div class="footer">
                            Project submitted by Mu'ammal-Cy © 2026
            </div>
        </div>
    </body>
    </html>
    """

    with open(filename, 'w', encoding='utf-8') as f:
        f.write(html_content)
    print(f"{GREEN}[✓] تم حفظ تقرير HTML بنجاح: {filename}{RESET}")




# ====================== الدالة الرئيسية ======================
def main():
    global target_ip, target_host
    
    target = input(f"{BLUE}[?] أدخل الهدف (مثال: scanme.nmap.org): {RESET}")
    target_host = target
    target_ip = resolve_target(target)
    if not target_ip:
        sys.exit(1)

    print(f"{YELLOW}[*] بدء المسح المتقدم على {target_host} ({target_ip}){RESET}")
    print(f"{YELLOW}[*] عدد المنافذ: {len(PORTS_TO_SCAN)}{RESET}")
    print(f"{YELLOW}[*] وقت البدء: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}{RESET}")
    print("-" * 60)

    start_time = time.time()
    semaphore = threading.Semaphore(25)
    threads = []

    for port in PORTS_TO_SCAN:
        t = threading.Thread(target=worker, args=(target_ip, port, semaphore))
        threads.append(t)
        t.start()

    for t in threads:
        t.join()

    elapsed = time.time() - start_time
    print("-" * 60)
    print(f"{BLUE}[*] المدة المستغرقة: {elapsed:.2f} ثانية{RESET}")

    if results:
        results.sort(key=lambda x: x['port'])
        print(f"\n{GREEN}[✓] المنافذ المفتوحة المكتشفة ({len(results)}):{RESET}")
        for r in results:
            print(f"    {GREEN}{r['port']}{RESET} ({r['service']}) -> {r['os_guess']}")




        # حفظ التقارير
        print("\n" + "-" * 60)
        print(f"{YELLOW}[*] جاري إنشاء التقارير...{RESET}")
        save_json_report()
        save_html_report()
        print(f"{GREEN}[✓] تم إنشاء جميع التقارير بنجاح!{RESET}")
    else:
        print(f"\n{RED}[✗] لم يتم العثور على أي منفذ مفتوح.{RESET}")

if __name__ == "__main__":
    main()
