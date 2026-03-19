"""
backend/scanner.py - Port Scanner + Vulnerability Checker
"""
import socket, time
from datetime import datetime

try:
    import nmap
    NMAP_OK = True
except ImportError:
    NMAP_OK = False

VULN_DB = {
    21:    ("FTP",      "CRITICAL", "Plaintext file transfer — credentials exposed in clear text",
            "Disable FTP. Use SFTP over SSH instead."),
    22:    ("SSH",      "LOW",      "Encrypted remote shell — verify key-based auth is enforced",
            "Disable root login. Use SSH keys only. Update to latest OpenSSH."),
    23:    ("Telnet",   "CRITICAL", "Completely unencrypted remote access — all data visible",
            "Immediately disable Telnet. Replace with SSH."),
    25:    ("SMTP",     "MEDIUM",   "Mail server — check for open relay vulnerability",
            "Disable open relay. Require SMTP authentication."),
    53:    ("DNS",      "MEDIUM",   "DNS zone transfer may expose full network map",
            "Restrict zone transfers to authorized servers only."),
    80:    ("HTTP",     "MEDIUM",   "Unencrypted web traffic — MITM interception possible",
            "Redirect all HTTP to HTTPS. Enable HSTS header."),
    110:   ("POP3",     "HIGH",     "Plaintext email retrieval — passwords exposed",
            "Use POP3S (port 995) or switch to IMAP with TLS."),
    135:   ("MS-RPC",   "HIGH",     "Windows RPC — frequent target for remote exploits",
            "Block at firewall. Apply all Windows security patches."),
    139:   ("NetBIOS",  "HIGH",     "Legacy Windows file sharing — multiple known exploits",
            "Disable NetBIOS. Use SMBv3 with signing enforced."),
    143:   ("IMAP",     "HIGH",     "Plaintext email access — credentials at risk",
            "Use IMAPS (port 993) with TLS 1.2+."),
    443:   ("HTTPS",    "LOW",      "Encrypted web — verify TLS version and certificate",
            "Use TLS 1.3. Disable SSLv3/TLS1.0/1.1. Run SSL Labs test."),
    445:   ("SMB",      "CRITICAL", "EternalBlue (WannaCry/NotPetya) attack vector",
            "Disable SMBv1. Apply MS17-010 patch. Block at perimeter firewall."),
    1433:  ("MSSQL",    "CRITICAL", "SQL Server exposed publicly — database at risk",
            "Bind to localhost. Use Windows auth. Never expose publicly."),
    1723:  ("PPTP VPN", "HIGH",     "Outdated VPN with broken MPPE encryption",
            "Replace PPTP with WireGuard, OpenVPN, or IKEv2."),
    3306:  ("MySQL",    "CRITICAL", "Database server exposed to internet",
            "Bind MySQL to 127.0.0.1. Use SSH tunnel for remote access."),
    3389:  ("RDP",      "HIGH",     "BlueKeep (CVE-2019-0708) and brute-force target",
            "Restrict to VPN only. Enable NLA. Apply all Windows patches."),
    5432:  ("PostgreSQL","HIGH",    "Database exposed — unauthorized data access risk",
            "Bind to localhost. Restrict with pg_hba.conf rules."),
    5900:  ("VNC",      "HIGH",     "Remote desktop often with weak or no authentication",
            "Require strong password. Tunnel over SSH. Use VNC over VPN."),
    6379:  ("Redis",    "CRITICAL", "Redis has NO auth by default — full RCE possible",
            "Enable requirepass. Bind to 127.0.0.1. Never expose publicly."),
    8080:  ("HTTP-Alt", "MEDIUM",   "Dev/proxy server — may expose admin interfaces",
            "Restrict access. Check for default credentials on admin panels."),
    8443:  ("HTTPS-Alt","MEDIUM",   "Alternate HTTPS — may have weaker TLS configuration",
            "Audit TLS config. Check for self-signed certificates."),
    9200:  ("Elasticsearch","CRITICAL","No authentication by default — full data exposure",
            "Enable X-Pack security. Bind to localhost. Add API key auth."),
    27017: ("MongoDB",  "CRITICAL", "MongoDB has NO auth by default — full DB access",
            "Enable auth. Bind to 127.0.0.1. Never expose port 27017 publicly."),
}

SEV_WEIGHT = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 8, "LOW": 3, "INFO": 1}


class ScanService:

    def run_scan(self, user_id, target, port_range, scan_type, db) -> dict:
        start = time.time()

        # Resolve hostname
        try:
            ip = socket.gethostbyname(target)
        except socket.gaierror:
            return {"success": False, "error": f"Cannot resolve host: {target}"}

        # Run scan
        if NMAP_OK:
            results = self._nmap_scan(ip, port_range, scan_type)
        else:
            results = self._socket_scan(ip, port_range)

        # Vulnerability assessment
        vulns      = self._assess(results)
        risk_score = self._score(vulns)
        risk_level = self._level(risk_score)
        open_ports = [r for r in results if r["state"] == "open"]
        duration   = round(time.time() - start, 2)

        # Save to DB
        scan_id = db.save_scan(
            user_id=user_id,
            target=target, ip=ip,
            port_range=port_range,
            scan_type=scan_type,
            open_ports=len(open_ports),
            risk_score=risk_score,
            risk_level=risk_level,
            vuln_count=len(vulns),
            duration=duration,
            results=results,
            vulns=vulns,
        )

        return {
            "success":    True,
            "scan_id":    scan_id,
            "target":     target,
            "ip":         ip,
            "open_ports": open_ports,
            "all_results":results,
            "vulns":      vulns,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "duration":   duration,
            "timestamp":  datetime.now().isoformat(),
        }

    def _nmap_scan(self, ip, port_range, scan_type):
        nm   = nmap.PortScanner()
        args = {
            "basic":   "-sT -T4",
            "service": "-sT -T4 -sV",
            "full":    "-sT -T4 -sV -O",
        }.get(scan_type, "-sT -T4")
        try:
            nm.scan(hosts=ip, ports=port_range, arguments=args)
        except Exception as e:
            return []
        results = []
        if ip not in nm.all_hosts():
            return results
        for proto in nm[ip].all_protocols():
            for port in sorted(nm[ip][proto].keys()):
                pd   = nm[ip][proto][port]
                info = VULN_DB.get(port, (pd.get("name","unknown"), "INFO", "", ""))
                results.append({
                    "port":     port,
                    "protocol": proto,
                    "state":    pd["state"],
                    "service":  pd.get("name", info[0]),
                    "version":  f"{pd.get('product','')} {pd.get('version','')}".strip(),
                    "severity": info[1],
                    "note":     info[2],
                })
        return results

    def _socket_scan(self, ip, port_range):
        parts = port_range.split("-")
        start = int(parts[0])
        end   = min(int(parts[1]) if len(parts) > 1 else start, start + 500)
        results = []
        for port in range(start, end + 1):
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.4)
            state = "open" if sock.connect_ex((ip, port)) == 0 else "closed"
            sock.close()
            if state == "open":
                info = VULN_DB.get(port, ("unknown", "INFO", "", ""))
                results.append({
                    "port":     port,
                    "protocol": "tcp",
                    "state":    state,
                    "service":  info[0],
                    "version":  "",
                    "severity": info[1],
                    "note":     info[2],
                })
        return results

    def _assess(self, results):
        vulns = []
        seen  = set()
        for r in results:
            if r["state"] != "open" or r["port"] in seen:
                continue
            seen.add(r["port"])
            if r["port"] in VULN_DB:
                info = VULN_DB[r["port"]]
                vulns.append({
                    "port":        r["port"],
                    "service":     info[0],
                    "severity":    info[1],
                    "description": info[2],
                    "remediation": info[3],
                })
        vulns.sort(key=lambda v: list(SEV_WEIGHT.keys()).index(v["severity"]))
        return vulns

    def _score(self, vulns):
        s = sum(SEV_WEIGHT.get(v["severity"], 0) for v in vulns)
        return min(s, 100)

    def _level(self, score):
        if score >= 75: return "CRITICAL"
        if score >= 50: return "HIGH"
        if score >= 25: return "MEDIUM"
        if score >  0:  return "LOW"
        return "CLEAN"
