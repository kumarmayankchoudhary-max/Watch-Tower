"""Synthetic log generator: normal background traffic plus a scripted attack story.

The story: 203.0.113.45 brute-forces SSH, gets in, then uses the cloud console.
Other actors run a password spray, a port scan and web attacks. All IPs come from
documentation/benchmark ranges, so nothing here points at real systems.
"""
from __future__ import annotations

import json
import random
from datetime import datetime, timedelta
from pathlib import Path

START = datetime(2026, 11, 27, 8, 0, 0)
USERS = ["alice", "bob", "carol", "dave", "erin"]
INTERNAL = [f"10.0.0.{i}" for i in range(10, 40)]
VISITORS = [f"198.18.{i}.{j}" for i in range(1, 4) for j in range(10, 20)]
PAGES = ["/", "/about", "/products", "/products/42", "/api/items?id=3", "/contact", "/login", "/search?q=laptop"]
AGENTS = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0", "Mozilla/5.0 (Macintosh) Safari/17.1",
          "Mozilla/5.0 (X11; Linux x86_64) Firefox/121.0", "curl/8.4.0"]

BRUTE_IP, SPRAY_IP, SCAN_IP = "203.0.113.45", "198.51.100.23", "192.0.2.77"
SQLI_IP, XSS_IP, RECON_IP = "203.0.113.99", "198.51.100.88", "192.0.2.150"

SQLI_PATHS = [
    "/products?id=1%27%20OR%20%271%27%3D%271",
    "/products?id=1+UNION+SELECT+username,password+FROM+users--",
    "/api/items?id=1;SELECT+SLEEP(5)--",
    "/products?id=1+AND+(SELECT+1+FROM+information_schema.tables)",
]
SPRAY_NAMES = ["alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi", "ivan", "judy", "mallory", "oscar"]


def _t(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S")


def generate_lines(seed: int = 42, hours: int = 6, attacks: bool = True, start: datetime = START):
    """Return {filename: [lines]} for the four log files, each sorted by time."""
    rng = random.Random(seed)
    span = hours * 3600
    auth, web, fw, cloud = [], [], [], []

    def at(sec):
        return start + timedelta(seconds=sec)

    def auth_line(t, ok, user, ip, valid=True):
        pid, port = rng.randint(1000, 9999), rng.randint(30000, 60000)
        if ok:
            return t, f"{_t(t)} sshd[{pid}]: Accepted password for {user} from {ip} port {port} ssh2"
        who = user if valid else f"invalid user {user}"
        return t, f"{_t(t)} sshd[{pid}]: Failed password for {who} from {ip} port {port} ssh2"

    def web_line(t, ip, path, status=200, ua=None, method="GET"):
        ua = ua or rng.choice(AGENTS)
        return t, f'{ip} - - [{_t(t)}] "{method} {path} HTTP/1.1" {status} {rng.randint(200, 9000)} "-" "{ua}"'

    def fw_line(t, action, src, dst, dport):
        return t, f"{_t(t)} {action} SRC={src} DST={dst} PROTO=TCP DPT={dport}"

    def cloud_line(t, name, ip, user="alice", utype="IAMUser", params=None, extra=None):
        return t, json.dumps({
            "eventTime": _t(t) + "Z", "eventName": name, "sourceIPAddress": ip,
            "userIdentity": {"type": utype, "userName": user},
            "requestParameters": params or {}, "additionalEventData": extra or {},
        })

    # ---- normal background traffic ----
    for _ in range(hours * 40):
        t, user, ip = at(rng.uniform(0, span)), rng.choice(USERS), rng.choice(INTERNAL)
        if rng.random() < 0.06:  # a typo, then success
            auth.append(auth_line(t, False, user, ip))
            auth.append(auth_line(t + timedelta(seconds=rng.randint(5, 20)), True, user, ip))
        else:
            auth.append(auth_line(t, True, user, ip))
    for _ in range(hours * 150):
        web.append(web_line(at(rng.uniform(0, span)), rng.choice(VISITORS), rng.choice(PAGES),
                            rng.choice([200] * 9 + [304, 404])))
    for _ in range(hours * 120):
        t = at(rng.uniform(0, span))
        fw.append(fw_line(t, "ALLOW", rng.choice(INTERNAL), "93.184.216.34", rng.choice([80, 443, 443, 53])))
    for _ in range(hours * 8):  # lone blocked probes - noisy but harmless
        t = at(rng.uniform(0, span))
        fw.append(fw_line(t, "DROP", rng.choice(VISITORS), "10.0.0.5", rng.choice([23, 445, 3389])))
    for _ in range(hours * 20):
        t, user = at(rng.uniform(0, span)), rng.choice(USERS)
        name = rng.choice(["ConsoleLogin", "ListBuckets", "DescribeInstances", "GetObject", "PutObject"])
        extra = {"MFAUsed": "Yes"} if name == "ConsoleLogin" else None
        cloud.append(cloud_line(t, name, rng.choice(INTERNAL), user, extra=extra))

    # ---- scripted attacks ----
    if attacks:
        base = 2 * 3600 + 600  # 1. SSH brute force, then a successful login
        for i in range(40):
            user = rng.choice(["root", "admin", "ubuntu", "oracle", "test"])
            auth.append(auth_line(at(base + i * 4.5), False, user, BRUTE_IP, valid=user in ("root", "admin")))
        auth.append(auth_line(at(base + 190), True, "admin", BRUTE_IP))
        cb = base + 780  # 2. same IP moves on to the cloud console
        cloud.append(cloud_line(at(cb), "ConsoleLogin", BRUTE_IP, "root", "Root", extra={"MFAUsed": "No"}))
        cloud.append(cloud_line(at(cb + 120), "StopLogging", BRUTE_IP, "root", "Root", {"name": "main-trail"}))
        cloud.append(cloud_line(at(cb + 300), "PutBucketAcl", BRUTE_IP, "root", "Root",
                                {"bucketName": "company-backups", "grantee": "AllUsers"}))
        cloud.append(cloud_line(at(cb + 420), "AuthorizeSecurityGroupIngress", BRUTE_IP, "root", "Root",
                                {"groupId": "sg-0abc123", "cidrIp": "0.0.0.0/0", "fromPort": 22}))
        base = 3 * 3600  # 3. password spray: many usernames, slow
        for i, user in enumerate(SPRAY_NAMES):
            auth.append(auth_line(at(base + i * 50), False, user, SPRAY_IP, valid=user in USERS))
        base = 4 * 3600  # 4. port scan
        for i, port in enumerate(rng.sample(range(1, 1024), 60)):
            fw.append(fw_line(at(base + i * 0.7), "DROP", SCAN_IP, "10.0.0.5", port))
        base = 4 * 3600 + 1800  # 5. web attacks
        ua = "sqlmap/1.7.11#stable (https://sqlmap.org)"
        for i in range(12):
            web.append(web_line(at(base + i * 3), SQLI_IP, SQLI_PATHS[i % 4], rng.choice([200, 500]), ua))
        for i, path in enumerate(["/search?q=%3Cscript%3Ealert(1)%3C/script%3E",
                                  "/search?q=%22%3E%3Cimg+src=x+onerror=alert(1)%3E",
                                  "/download?file=../../../../etc/passwd"]):
            web.append(web_line(at(base + 200 + i * 5), XSS_IP, path, rng.choice([200, 403])))
        for i, path in enumerate(["/.env", "/wp-admin/", "/phpmyadmin/", "/.git/config"]):
            web.append(web_line(at(base + 400 + i * 2), RECON_IP, path, 404, "Mozilla/5.0 (compatible; recon)"))

    return {name: [line for _, line in sorted(rows, key=lambda r: r[0])]
            for name, rows in {"auth.log": auth, "web_access.log": web,
                               "firewall.log": fw, "cloud_audit.jsonl": cloud}.items()}


def generate_files(out_dir, seed: int = 42, hours: int = 6, attacks: bool = True):
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = {}
    for name, lines in generate_lines(seed, hours, attacks).items():
        path = out_dir / name
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        paths[name] = path
    return paths
