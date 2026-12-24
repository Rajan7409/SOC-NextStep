import os
import random
from datetime import datetime, timedelta

OUTPUT_FILE = os.path.join("samples", "enterprise_soc_logs_400.txt")

USERS = [
    ("a.patel", "WS-IT-01", "10.10.20.14"),
    ("n.kaur", "WS-HR-09", "10.10.20.19"),
    ("p.verma", "WS-DEV-02", "10.10.20.22"),
    ("r.sharma", "WS-FIN-04", "10.10.20.45"),
    ("s.mehta", "WS-OPS-07", "10.10.20.51"),
    ("k.singh", "WS-SALES-12", "10.10.20.63"),
    ("m.gupta", "WS-MKT-03", "10.10.20.72"),
]

NORMAL_DESTS = [
    ("github.com", "140.82.121.4"),
    ("microsoft.com", "20.112.250.133"),
    ("google.com", "142.250.193.46"),
    ("cloudflare.com", "1.1.1.1"),
    ("office365.com", "40.97.128.10"),
    ("teams.microsoft.com", "52.113.194.132"),
]

NORMAL_APPS = ["OUTLOOK.EXE", "chrome.exe", "Teams.exe", "EXCEL.EXE", "code.exe", "brave.exe"]


def make_noise_line(ts):
    user, host, ip = random.choice(USERS)
    choice = random.randint(1, 6)
    t_str = ts.strftime("%Y-%m-%d %H:%M:%S")
    if choice == 1:
        return f"{t_str} INFO [DC-01] EventID=4624 User={user} SourceIP={ip} LogonType=2 Status=Success"
    if choice == 2:
        dom, dip = random.choice(NORMAL_DESTS)
        return f"{t_str} INFO [DNS-01] Query={dom} Client={ip} Response={dip}"
    if choice == 3:
        _, dip = random.choice(NORMAL_DESTS)
        return f"{t_str} INFO [FW-EDGE-01] Action=Allow SrcIP={ip} DstIP={dip} DstPort=443 Proto=TCP"
    if choice == 4:
        app = random.choice(NORMAL_APPS)
        return f"{t_str} INFO [{host}] Process={app} User={user} Action=Heartbeat Status=OK"
    if choice == 5:
        cpu = random.randint(12, 48)
        ram = random.randint(30, 68)
        srv = random.choice(["SRV-APP-01", "SRV-LIN-03", "DC-01", "FW-EDGE-01"])
        return f"{t_str} INFO [{srv}] System=HealthCheck Status=OK CPU={cpu}% RAM={ram}%"
    return f"{t_str} INFO [DC-01] EventID=4634 User={user} SourceIP={ip} Action=Logoff"


def build_logs():
    random.seed(42)
    logs = []
    current = datetime(2026, 12, 21, 8, 0, 0)

    # Correlated Multi-Stage Attack Events injected at realistic timestamps
    incidents = [
        # Incident 1: External RDP Brute Force -> Success -> Discovery (Dec 21)
        (datetime(2026, 12, 21, 14, 11, 2), "WARN [DC-01] EventID=4625 User=r.sharma SourceIP=198.51.100.42 Reason=BadPassword"),
        (datetime(2026, 12, 21, 14, 11, 9), "WARN [DC-01] EventID=4625 User=r.sharma SourceIP=198.51.100.42 Reason=BadPassword"),
        (datetime(2026, 12, 21, 14, 11, 17), "WARN [DC-01] EventID=4625 User=admin SourceIP=198.51.100.42 Reason=BadPassword"),
        (datetime(2026, 12, 21, 14, 12, 1), "ALERT [DC-01] EventID=4624 User=r.sharma SourceIP=198.51.100.42 LogonType=10 RDP=True Status=Success"),
        (datetime(2026, 12, 21, 14, 14, 33), "INFO [WS-FIN-04] EventID=4688 User=r.sharma SourceIP=198.51.100.42 Process=whoami.exe Parent=cmd.exe"),
        # Incident 2: Linux SSH Brute Force from external scanner (Dec 22)
        (datetime(2026, 12, 22, 10, 5, 19), "WARN [SRV-LIN-03] sshd[4821]: Failed password for root from 203.0.113.77 port 49812 ssh2"),
        (datetime(2026, 12, 22, 10, 5, 24), "WARN [SRV-LIN-03] sshd[4825]: Failed password for root from 203.0.113.77 port 49819 ssh2"),
        (datetime(2026, 12, 22, 10, 5, 31), "WARN [SRV-LIN-03] sshd[4830]: Failed password for admin from 203.0.113.77 port 49830 ssh2"),
        (datetime(2026, 12, 22, 10, 6, 2), "INFO [FW-EDGE-01] Action=Drop SrcIP=203.0.113.77 DstIP=10.10.30.10 DstPort=22 Proto=TCP"),
        # Incident 3: Phishing Macro -> Encoded PowerShell -> Run Key -> Scheduled Task -> LSASS Dump -> Lateral Movement (Dec 23)
        (datetime(2026, 12, 23, 8, 19, 3), "ALERT [WS-FIN-04] Process=WINWORD.EXE User=r.sharma SourceIP=10.10.20.45 File=Vendor_Invoice_Dec.docm"),
        (datetime(2026, 12, 23, 8, 19, 45), "ALERT [WS-FIN-04] User=r.sharma SourceIP=10.10.20.45 Process=powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQ=="),
        (datetime(2026, 12, 23, 8, 20, 11), "INFO [FW-EDGE-01] Action=Allow SrcIP=10.10.20.45 DstIP=198.51.100.42 DstPort=443 Proto=TCP"),
        (datetime(2026, 12, 23, 8, 21, 8), "INFO [WS-FIN-04] SysmonID=11 User=r.sharma SourceIP=10.10.20.45 FileCreated=C:\\Users\\Public\\updater.exe"),
        (datetime(2026, 12, 23, 8, 22, 30), "ALERT [WS-FIN-04] EventID=13 User=r.sharma SourceIP=10.10.20.45 RegKey=HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run Value=WinUpdater"),
        (datetime(2026, 12, 23, 8, 24, 15), "ALERT [WS-FIN-04] EventID=4698 User=r.sharma SourceIP=10.10.20.45 ScheduledTask=WinSyncUpdater Action=C:\\Users\\Public\\updater.exe"),
        (datetime(2026, 12, 23, 8, 31, 2), "ALERT [WS-FIN-04] SysmonID=10 User=r.sharma SourceIP=10.10.20.45 SourceImage=C:\\Users\\Public\\updater.exe TargetImage=C:\\Windows\\System32\\lsass.exe GrantedAccess=0x1010"),
        (datetime(2026, 12, 23, 8, 34, 40), "ALERT [SRV-APP-01] EventID=7045 User=svc_backup SourceIP=10.10.20.45 ServiceInstalled=PSEXESVC Path=\\\\10.10.20.45\\ADMIN$\\PSEXESVC.exe"),
        (datetime(2026, 12, 23, 8, 35, 12), "ALERT [SRV-APP-01] EventID=5140 User=svc_backup SourceIP=10.10.20.45 ShareName=\\\\*\\ADMIN$"),
        (datetime(2026, 12, 23, 8, 40, 10), "ALERT [DC-01] EventID=4624 User=svc_backup SourceIP=10.10.20.45 LogonType=10 RDP=True Status=Success"),
        (datetime(2026, 12, 23, 8, 42, 4), "ALERT [DC-01] EventID=4720 SubjectUser=svc_backup SourceIP=10.10.20.45 TargetUser=support_temp Action=AccountCreated"),
        (datetime(2026, 12, 23, 9, 20, 18), "ERROR [WS-HR-09] CodeIntegrity=3033 SourceIP=10.10.20.19 DriverBlocked=C:\\Users\\Public\\unsigned_drv.sys Signed=False"),
    ]

    # Generate 405 realistic background enterprise logs across Dec 21 - Dec 23
    for _ in range(405):
        current += timedelta(minutes=random.randint(4, 11), seconds=random.randint(1, 59))
        logs.append((current, make_noise_line(current)))

    # Merge incidents and sort chronologically
    for ts, body in incidents:
        logs.append((ts, f"{ts.strftime('%Y-%m-%d %H:%M:%S')} {body}"))

    logs.sort(key=lambda x: x[0])

    os.makedirs("samples", exist_ok=True)
    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        for _, line in logs:
            f.write(line + "\n")

    print(f"Generated {len(logs)} realistic enterprise log lines -> {OUTPUT_FILE}")


if __name__ == "__main__":
    build_logs()