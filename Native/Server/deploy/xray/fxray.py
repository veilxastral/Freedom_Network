#!/usr/bin/env python3
"""Freedom Network Xray helper (runs as root on the VPS).

Commands:
  probe [domain ...]      REALITY hedef site testi (hiçbir şeyi değiştirmez)
  nginx-patch BACKUP_DIR  nginx'i SNI ayrımına geçirir (yedekler BACKUP_DIR'e)
  nginx-restore BACKUP_DIR  yedeği geri yükler
  sync                    Xray ayarını üretir ve kullanıcıları uygular
  profile                 /etc/freedom/xray-profile.json dosyasını yazar
  links                   test kullanıcısının bağlantılarını yazdırır
  shield-keys             Kalkan (VLESS Encryption) anahtarlarını yoksa üretir
  nginx-refresh BACKUP_DIR  kurulu nginx ayarını (443 ayrımı, yollar) yeniden yazar
"""
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.parse

STATE = "/etc/xray/fx-state.json"
CONFIG = "/etc/xray/config.json"
APPLIED = "/etc/xray/fx-applied.json"
TEST_USERS = "/etc/xray/fx-test-users.json"
USERS = "/var/lib/freedom/xray-users.json"
PROFILE = "/etc/freedom/xray-profile.json"
XRAY = "/usr/local/bin/xray"
NGINX_MAIN = "/etc/nginx/nginx.conf"
STREAM_CONF = "/etc/nginx/freedom-stream.conf"
REALIP_CONF = "/etc/nginx/conf.d/freedom-realip.conf"
SNIPPET = "/etc/nginx/snippets/freedom-xray.conf"
MARK = "# freedom-xray"

CANDIDATES = [
    "www.microsoft.com", "learn.microsoft.com", "www.xbox.com", "www.bing.com",
    "www.apple.com", "swdist.apple.com", "www.icloud.com",
    "www.samsung.com", "www.nvidia.com", "www.amd.com", "www.intel.com",
    "www.dell.com", "www.hp.com", "www.lenovo.com", "www.asus.com",
    "www.oracle.com", "www.cisco.com", "www.ibm.com", "www.sap.com",
    "www.siemens.com", "www.bosch.com", "www.bmw.de", "www.telekom.de",
    "www.vodafone.de", "www.ionos.de", "www.hetzner.com", "www.dw.com",
    "www.tagesschau.de", "www.spiegel.de", "www.lufthansa.com",
    "www.ikea.com", "www.zara.com", "www.amazon.de", "aws.amazon.com",
    "dl.google.com", "www.mozilla.org", "addons.mozilla.org", "www.yahoo.com",
    "www.linkedin.com", "www.speedtest.net",
]

# Names that schools and companies usually leave uninspected (pinned apps, updates). Extra REALITY
# targets are picked from these, so a network that opens HTTPS can still let REALITY through.
EXEMPT_CANDIDATES = [
    "github.com", "www.microsoft.com", "www.apple.com", "dl.google.com", "www.icloud.com",
    "learn.microsoft.com", "www.bing.com", "swdist.apple.com",
]
EXTRA_BASE_PORT = 4440
MAX_EXTRA = 5

# Cloudflare ranges: REALITY should not imitate a site behind Cloudflare.
CLOUDFLARE = [ipaddress.ip_network(n) for n in (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22")]


def die(msg, code=1):
    print("HATA: " + msg, file=sys.stderr)
    sys.exit(code)


def load_json(path, default=None):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return default
    except Exception as e:  # noqa: BLE001
        print(f"uyarı: {path} okunamadı: {e}", file=sys.stderr)
        return default


def write_file(path, data, mode=0o644, owner=None):
    d = os.path.dirname(path)
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".fx-")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(data)
    os.chmod(tmp, mode)
    if owner:
        shutil.chown(tmp, owner[0], owner[1])
    os.replace(tmp, path)


# ---------------------------------------------------------------- probe ---

def probe_one(domain, tries=3):
    r = {"domain": domain, "ok": False, "why": "", "ms": None, "ip": ""}
    try:
        infos = socket.getaddrinfo(domain, 443, socket.AF_INET, socket.SOCK_STREAM)
    except OSError:
        r["why"] = "çözülemedi"
        return r
    ip = infos[0][4][0]
    r["ip"] = ip
    if any(ipaddress.ip_address(ip) in n for n in CLOUDFLARE):
        r["why"] = "Cloudflare arkasında"
        return r
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    best = None
    for _ in range(tries):
        t0 = time.monotonic()
        try:
            with socket.create_connection((ip, 443), timeout=5) as s:
                with ctx.wrap_socket(s, server_hostname=domain) as tls:
                    ms = (time.monotonic() - t0) * 1000
                    if tls.version() != "TLSv1.3":
                        r["why"] = "TLS 1.3 yok"
                        return r
                    if tls.selected_alpn_protocol() != "h2":
                        r["why"] = "HTTP/2 yok"
                        return r
        except ssl.SSLCertVerificationError:
            r["why"] = "sertifika adla uyuşmuyor"
            return r
        except (OSError, ssl.SSLError) as e:
            r["why"] = "bağlanılamadı (" + e.__class__.__name__ + ")"
            return r
        best = ms if best is None else min(best, ms)
    r["ok"] = True
    r["ms"] = round(best, 1)
    return r


def cmd_probe(args):
    quiet = "--en-iyi" in args
    doms = [a for a in args if not a.startswith("--")] or CANDIDATES
    res = [probe_one(d) for d in doms]
    good = sorted([r for r in res if r["ok"]], key=lambda r: r["ms"])
    if quiet:
        if not good:
            sys.exit(2)
        print(good[0]["domain"])
        return
    print("REALITY hedef site testi (düşük gecikme = sunucuya yakın, daha iyi)\n")
    for i, r in enumerate(good, 1):
        print(f"  {i:2}. {r['domain']:<24} {r['ms']:>7} ms   {r['ip']}")
    bad = [r for r in res if not r["ok"]]
    if bad:
        print("\nUygun değil:")
        for r in bad:
            print(f"      {r['domain']:<24} {r['why']}")
    if good:
        print(f"\nÖnerilen: {good[0]['domain']}")
        print("Kurmak için:  sh freedom-xray-install.sh kur " + good[0]["domain"])
    else:
        print("\nUygun site bulunamadı. Kendi adaylarını dene: sh freedom-xray-install.sh test site1.com site2.com")


def cmd_reality_extra(args):
    """Ek REALITY hedeflerini seçer: --koru varsa mevcut listeyi korur, yoksa verilen ya da varsayılan adayları dener."""
    st = load_json(STATE) or die("durum dosyası yok")
    keep = "--koru" in args
    doms = [a.strip().lower() for a in args if not a.startswith("--") and a.strip()]
    if keep and "reality_extra" in st and not doms:
        print("Ek REALITY hedefleri: " + (", ".join(st["reality_extra"]) or "yok"))
        return
    doms = doms or EXEMPT_CANDIDATES
    own = (st.get("domain") or "").lower()
    good = []
    for d in doms:
        if d == st.get("reality_sni") or (own and own in d) or "blahaj.tr" in d or d in good:
            continue
        r = probe_one(d, tries=1)
        print(f"  {d:<24} " + ("uygun" if r["ok"] else "uygun değil: " + r["why"]))
        if r["ok"]:
            good.append(d)
        if len(good) >= MAX_EXTRA:
            break
    st["reality_extra"] = good
    write_file(STATE, json.dumps(st, indent=1), 0o600)
    print("Ek REALITY hedefleri: " + (", ".join(good) or "yok"))


# ---------------------------------------------------------------- nginx ---

LISTEN_RE = re.compile(r"^(\s*)listen\s+([^;#]+);(.*)$")


def nginx_files():
    files = [NGINX_MAIN]
    for d in ("/etc/nginx/sites-enabled", "/etc/nginx/conf.d"):
        if os.path.isdir(d):
            for n in sorted(os.listdir(d)):
                p = os.path.join(d, n)
                if d.endswith("conf.d") and not n.endswith(".conf"):
                    continue
                if os.path.isfile(p):
                    rp = os.path.realpath(p)
                    if rp not in files:
                        files.append(rp)
    return files


def split_listen(spec):
    toks = spec.split()
    return toks[0], toks[1:]


def addr_kind(addr):
    """'v4' / 'v6' if this listen is TCP port 443, else None."""
    if addr in ("443", "*:443", "0.0.0.0:443"):
        return "v4"
    if addr.startswith("[") and addr.endswith("]:443"):
        return "v6"
    m = re.fullmatch(r"(\d+\.\d+\.\d+\.\d+):443", addr)
    if m:
        return "v4"
    return None


def server_blocks(lines):
    """Yield (start, end) line ranges of `server {` blocks (one directive per line)."""
    depth = 0
    start = None
    sdepth = None
    for i, raw in enumerate(lines):
        line = raw.split("#", 1)[0]
        if start is None and re.match(r"^\s*server\s*\{", line):
            start, sdepth = i, depth
        depth += line.count("{") - line.count("}")
        if start is not None and depth == sdepth:
            yield start, i
            start = None


def patch_listens(lines, web_port, saw_v6):
    changed = False
    for s, e in list(server_blocks(lines)):
        idx = []
        for i in range(s, e + 1):
            m = LISTEN_RE.match(lines[i].rstrip("\n"))
            if not m or MARK in lines[i]:
                continue
            addr, params = split_listen(m.group(2))
            if "quic" in params:
                continue
            k = addr_kind(addr)
            if k:
                idx.append((i, k, m.group(1), params, m.group(2)))
        if not idx:
            continue
        has_v4 = any(k == "v4" for _, k, *_ in idx)
        keep_done = False
        for i, k, ind, params, orig in idx:
            if k == "v6":
                saw_v6.append(True)
            if k == "v6" and has_v4:
                lines[i] = f"{ind}# listen {orig};  {MARK}: 443 artık nginx stream'de\n"
            elif keep_done:
                lines[i] = f"{ind}# listen {orig};  {MARK}: tekrar\n"
            else:
                p = [x for x in params if not x.startswith("ipv6only")]
                if "proxy_protocol" not in p:
                    p.append("proxy_protocol")
                lines[i] = f"{ind}listen 127.0.0.1:{web_port} {' '.join(p)};  {MARK} (önce: listen {orig};)\n"
                keep_done = True
            changed = True
    return changed


def insert_include(lines, host):
    inc = f"include {SNIPPET};"
    if any(inc in l for l in lines):
        return True
    done = False
    for s, e in list(server_blocks(lines)):
        block = lines[s:e + 1]
        names = [l for l in block if re.match(r"^\s*server_name\b", l)]
        if not any(re.search(r"(\s|^)" + re.escape(host) + r"(\s|;)", l.split("server_name", 1)[1]) for l in names):
            continue
        if not any("ssl" in l and LISTEN_RE.match(l.rstrip("\n")) for l in block):
            continue
        for j in range(s, e + 1):
            if re.match(r"^\s*server_name\b", lines[j]):
                ind = re.match(r"^(\s*)", lines[j]).group(1)
                lines.insert(j + 1, f"{ind}{inc}  {MARK}\n")
                done = True
                break
        if done:
            break
    return done


def cmd_nginx_patch(args):
    if not args:
        die("yedek klasörü gerekli")
    bk = args[0]
    st = load_json(STATE) or die("durum dosyası yok, önce kurulum")
    host, web_port, sni = st["domain"], int(st["web_port"]), st["reality_sni"]
    os.makedirs(bk, exist_ok=True)
    manifest = {"backed_up": [], "created": []}
    saw_v6 = []
    touched = []
    for f in nginx_files():
        with open(f, encoding="utf-8") as fh:
            lines = fh.readlines()
        orig = list(lines)
        ch = patch_listens(lines, web_port, saw_v6)
        if insert_include(lines, host):
            pass
        if f == NGINX_MAIN and not any(f"include {STREAM_CONF};" in l for l in lines):
            if lines and not lines[-1].endswith("\n"):
                lines[-1] += "\n"
            lines.append(f"include {STREAM_CONF};  {MARK}\n")
        if lines != orig:
            dst = os.path.join(bk, f.strip("/").replace("/", "__"))
            shutil.copy2(f, dst)
            manifest["backed_up"].append([f, dst])
            with open(f, "w", encoding="utf-8") as fh:
                fh.writelines(lines)
            touched.append(f)
    if not any(f"include {SNIPPET};" in open(f, encoding="utf-8").read() for f in nginx_files()):
        restore(manifest)
        die(f"{host} için 443 sunucu bloğu bulunamadı, nginx değiştirilmedi")
    v6 = bool(saw_v6)
    for path, body in (
        (STREAM_CONF, stream_conf(sni, web_port, v6, st.get("alt_ports", []), st.get("reality_extra", []))),
        (REALIP_CONF, "# freedom-xray: istemcinin gerçek IP'si (nginx stream proxy_protocol)\n"
                      "set_real_ip_from 127.0.0.1;\nset_real_ip_from ::1;\nreal_ip_header proxy_protocol;\n"),
        (SNIPPET, snippet_conf(st)),
    ):
        if os.path.exists(path):
            dst = os.path.join(bk, path.strip("/").replace("/", "__"))
            shutil.copy2(path, dst)
            manifest["backed_up"].append([path, dst])
        else:
            manifest["created"].append(path)
        write_file(path, body)
    write_file(os.path.join(bk, "manifest.json"), json.dumps(manifest, indent=1), 0o600)
    print("Değişen nginx dosyaları:")
    for f in touched:
        print("   " + f)


def stream_conf(sni, web_port, v6, alt_ports=(), extra=()):
    six = "        listen [::]:443;\n" if v6 else ""
    more = "".join(f"        {d} 127.0.0.1:{EXTRA_BASE_PORT + i};\n" for i, d in enumerate(extra))
    for p in alt_ports:
        six += f"        listen {int(p)};\n" + (f"        listen [::]:{int(p)};\n" if v6 else "")
    return f"""# freedom-xray: 443'e gelen bağlantıları site adına göre ayırır. Elle değiştirmeyin.
stream {{
    map $ssl_preread_server_name $freedom_xray_up {{
        {sni} 127.0.0.1:4431;
{more}        default 127.0.0.1:{web_port};
    }}
    server {{
        listen 443;
{six}        ssl_preread on;
        proxy_protocol on;
        proxy_pass $freedom_xray_up;
        proxy_connect_timeout 5s;
        proxy_timeout 2h;
    }}
}}
"""


def snippet_conf(st):
    return f"""# freedom-xray: Xray yedek yolları (XHTTP ve Trojan). Elle değiştirmeyin.
location ^~ {st['xhttp_path']} {{
    access_log off;
    client_max_body_size 0;
    grpc_buffer_size 16k;
    grpc_socket_keepalive on;
    grpc_read_timeout 1h;
    grpc_send_timeout 1h;
    grpc_set_header Connection "";
    grpc_set_header X-Real-IP $remote_addr;
    grpc_pass grpc://127.0.0.1:4432;
}}
location = {st['trojan_path']} {{
    access_log off;
    if ($http_upgrade != "websocket") {{ return 404; }}
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_read_timeout 1h;
    proxy_send_timeout 1h;
    proxy_pass http://127.0.0.1:4433;
}}
""" + shield_snippet(st)


def shield_snippet(st):
    """Kalkan yolları: içinde kendi şifrelemesi olan VLESS (okul ağları gibi HTTPS'i açıp okuyan
    ağlarda bile güvenli). HTTP/1.1 ile iletilir, çünkü araya giren proxy'ler çoğu zaman h2 konuşmaz."""
    if not st.get("enc_decryption"):
        return ""
    return f"""location ^~ {st['encx_path']} {{
    access_log off;
    client_max_body_size 0;
    proxy_http_version 1.1;
    proxy_buffering off;
    proxy_request_buffering off;
    proxy_set_header Connection "";
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_read_timeout 1h;
    proxy_send_timeout 1h;
    proxy_pass http://127.0.0.1:4434;
}}
location = {st['encw_path']} {{
    access_log off;
    if ($http_upgrade != "websocket") {{ return 404; }}
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_read_timeout 1h;
    proxy_send_timeout 1h;
    proxy_pass http://127.0.0.1:4435;
}}
"""


def cmd_nginx_refresh(args):
    """Kurulu sistemde freedom-stream.conf ve freedom-xray.conf parçasını yeniden yazar (yedekli)."""
    if not args:
        die("yedek klasörü gerekli")
    bk = args[0]
    st = load_json(STATE) or die("durum dosyası yok")
    os.makedirs(bk, exist_ok=True)
    manifest = {"backed_up": [], "created": []}
    v6 = False
    try:
        v6 = "listen [::]:443;" in open(STREAM_CONF, encoding="utf-8").read()
    except FileNotFoundError:
        die("nginx henüz ayarlanmamış")
    for path, body in ((STREAM_CONF, stream_conf(st["reality_sni"], int(st["web_port"]), v6, st.get("alt_ports", []), st.get("reality_extra", []))),
                       (SNIPPET, snippet_conf(st))):
        if os.path.exists(path):
            dst = os.path.join(bk, path.strip("/").replace("/", "__"))
            shutil.copy2(path, dst)
            manifest["backed_up"].append([path, dst])
        else:
            manifest["created"].append(path)
        write_file(path, body)
    write_file(os.path.join(bk, "manifest.json"), json.dumps(manifest, indent=1), 0o600)
    print("nginx: 443 ayrımı ve Kalkan yolları güncellendi")


def restore(manifest):
    for f, dst in manifest.get("backed_up", []):
        shutil.copy2(dst, f)
    for f in manifest.get("created", []):
        try:
            os.remove(f)
        except FileNotFoundError:
            pass


def cmd_nginx_restore(args):
    if not args:
        die("yedek klasörü gerekli")
    m = load_json(os.path.join(args[0], "manifest.json"))
    if m is None:
        die("bu klasörde manifest.json yok: " + args[0])
    restore(m)
    print("nginx dosyaları yedekten geri yüklendi.")


# ----------------------------------------------------------------- sync ---

def users_list():
    out = {}
    for src in (load_json(TEST_USERS, {}) or {}, load_json(USERS, {}) or {}):
        for u in src.get("users", []):
            uid, email = str(u.get("id", "")), str(u.get("email", ""))
            if re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", uid) and email:
                out[email] = uid
    return out


def build_config(st, users, with_hy2):
    sniff = {"enabled": True, "destOverride": ["http", "tls", "quic"], "routeOnly": True}
    cl = lambda extra: [dict({"id": u, "email": e}, **extra) for e, u in sorted(users.items())]  # noqa: E731
    inb = [
        {"tag": "reality", "listen": "127.0.0.1", "port": 4431, "protocol": "vless",
         "settings": {"clients": cl({"flow": "xtls-rprx-vision"}), "decryption": "none"},
         "streamSettings": {"network": "raw", "rawSettings": {"acceptProxyProtocol": True},
                            "security": "reality",
                            "realitySettings": {"show": False, "target": st["reality_sni"] + ":443", "xver": 0,
                                                "serverNames": [st["reality_sni"]],
                                                "privateKey": st["private_key"],
                                                "shortIds": ["", st["short_id"]]}},
         "sniffing": sniff},
        {"tag": "xhttp", "listen": "127.0.0.1", "port": 4432, "protocol": "vless",
         "settings": {"clients": cl({}), "decryption": "none"},
         "streamSettings": {"network": "xhttp", "xhttpSettings": {"path": st["xhttp_path"], "mode": "auto"}},
         "sniffing": sniff},
        {"tag": "trojan", "listen": "127.0.0.1", "port": 4433, "protocol": "trojan",
         "settings": {"clients": [{"password": u, "email": e} for e, u in sorted(users.items())]},
         "streamSettings": {"network": "ws", "wsSettings": {"path": st["trojan_path"]}},
         "sniffing": sniff},
    ]
    for i, d in enumerate(st.get("reality_extra", [])[:MAX_EXTRA]):
        # Ek REALITY: okulların açmadan geçirdiği adlar (GitHub, Microsoft...). Aynı anahtarlar,
        # hedef o sitenin kendisi; yabancı biri bakarsa gerçek siteyi görür.
        inb.append(
            {"tag": f"reality{i + 1}", "listen": "127.0.0.1", "port": EXTRA_BASE_PORT + i, "protocol": "vless",
             "settings": {"clients": cl({"flow": "xtls-rprx-vision"}), "decryption": "none"},
             "streamSettings": {"network": "raw", "rawSettings": {"acceptProxyProtocol": True},
                                "security": "reality",
                                "realitySettings": {"show": False, "target": d + ":443", "xver": 0,
                                                    "serverNames": [d],
                                                    "privateKey": st["private_key"],
                                                    "shortIds": ["", st["short_id"]]}},
             "sniffing": sniff})
    if st.get("enc_decryption"):
        # Kalkan: VLESS Encryption (X25519 + ML-KEM-768, "random" görünüm). TLS'i açan bir ağ
        # içeriği göremez ve sunucuyu taklit edemez.
        inb += [
            {"tag": "encx", "listen": "127.0.0.1", "port": 4434, "protocol": "vless",
             "settings": {"clients": cl({}), "decryption": st["enc_decryption"]},
             "streamSettings": {"network": "xhttp", "xhttpSettings": {"path": st["encx_path"], "mode": "auto"}},
             "sniffing": sniff},
            {"tag": "encw", "listen": "127.0.0.1", "port": 4435, "protocol": "vless",
             "settings": {"clients": cl({}), "decryption": st["enc_decryption"]},
             "streamSettings": {"network": "ws", "wsSettings": {"path": st["encw_path"]}},
             "sniffing": sniff},
        ]
    if with_hy2:
        inb.append(
            {"tag": "hy2", "listen": "::", "port": int(st["hy2_port"]), "protocol": "hysteria",
             "settings": {"version": 2, "clients": [{"auth": u, "email": e} for e, u in sorted(users.items())]},
             "streamSettings": {"network": "hysteria", "security": "tls",
                                "tlsSettings": {"alpn": ["h3"], "certificates": [
                                    {"certificateFile": "/etc/xray/certs/fullchain.pem",
                                     "keyFile": "/etc/xray/certs/privkey.pem"}]},
                                "hysteriaSettings": {"version": 2, "udpIdleTimeout": 60}},
             "sniffing": sniff})
    own = [ip for ip in (st.get("public_ip"), st.get("public_ip6")) if ip]
    return {
        "log": {"loglevel": "warning", "access": "none", "dnsLog": False},
        "api": {"tag": "api", "listen": "127.0.0.1:10085", "services": ["HandlerService", "StatsService"]},
        "stats": {},
        "inbounds": inb,
        "outbounds": [
            {"tag": "direct", "protocol": "freedom", "settings": {"domainStrategy": "UseIP"}},
            {"tag": "block", "protocol": "blackhole"},
        ],
        "routing": {"domainStrategy": "IPIfNonMatch", "rules": [
            # Sunucunun kendi servislerine (veritabanı, panel, API) tünelden erişim yok.
            {"ip": ["geoip:private"] + own, "outboundTag": "block"},
            {"protocol": ["bittorrent"], "outboundTag": "block"},
        ]},
    }


def xray_test(cfg_text):
    fd, tmp = tempfile.mkstemp(dir="/etc/xray", prefix=".fx-test-", suffix=".json")
    with os.fdopen(fd, "w") as f:
        f.write(cfg_text)
    try:
        r = subprocess.run([XRAY, "run", "-test", "-config", tmp], capture_output=True, text=True,
                           env=dict(os.environ, XRAY_LOCATION_ASSET="/usr/local/share/xray"))
        return r.returncode == 0, (r.stdout + r.stderr)[-1500:]
    finally:
        os.remove(tmp)


def api_supports(cmd):
    r = subprocess.run([XRAY, "help", "api"], capture_output=True, text=True)
    return re.search(r"\b" + cmd + r"\b", r.stdout + r.stderr) is not None


def xray_active():
    return subprocess.run(["systemctl", "is-active", "--quiet", "xray"]).returncode == 0


def live_apply(st, old, new, with_hy2):
    """Add/remove users through the Xray API without dropping connections."""
    if not (api_supports("adu") and api_supports("rmu")):
        return False
    tags = ["reality", "xhttp", "trojan"] + (["encx", "encw"] if st.get("enc_decryption") else []) \
        + (["hy2"] if with_hy2 else [])
    removed = [e for e in old if e not in new or old[e] != new[e]]
    added = {e: u for e, u in new.items() if e not in old or old[e] != u}
    srv = "127.0.0.1:10085"
    for tag in tags:
        if removed:
            r = subprocess.run([XRAY, "api", "rmu", "-s", srv, "-tag=" + tag] + removed, capture_output=True, text=True)
            if r.returncode != 0:
                return False
    if added:
        full = build_config(st, added, with_hy2)
        part = {"inbounds": [{k: i[k] for k in ("tag", "protocol", "settings")} for i in full["inbounds"]]}
        fd, tmp = tempfile.mkstemp(dir="/etc/xray", prefix=".fx-adu-", suffix=".json")
        with os.fdopen(fd, "w") as f:
            json.dump(part, f)
        try:
            r = subprocess.run([XRAY, "api", "adu", "-s", srv, tmp], capture_output=True, text=True)
            if r.returncode != 0:
                return False
        finally:
            os.remove(tmp)
    return True


def cmd_sync(args):
    st = load_json(STATE)
    if not st:
        die("durum dosyası yok")
    users = users_list()
    want_hy2 = bool(st.get("hy2_enabled", True)) and os.path.exists("/etc/xray/certs/privkey.pem")
    cfg = build_config(st, users, want_hy2)
    text = json.dumps(cfg, indent=1)
    ok, log = xray_test(text)
    if not ok and want_hy2:
        print("Hysteria2 ayarı bu Xray sürümünde kabul edilmedi, Hysteria2 kapatılıyor:\n" + log, file=sys.stderr)
        st["hy2_enabled"] = False
        st["hy2_error"] = log[-400:]
        write_file(STATE, json.dumps(st, indent=1), 0o600)
        want_hy2 = False
        cfg = build_config(st, users, False)
        text = json.dumps(cfg, indent=1)
        ok, log = xray_test(text)
    if not ok:
        die("Xray ayarı geçersiz, eski ayar korunuyor:\n" + log)
    prev = load_json(APPLIED, {}) or {}
    old_users = prev.get("users", {})
    same_shape = prev.get("hy2") == want_hy2 and prev.get("shape") == shape_key(st)
    write_file(CONFIG, text, 0o640, ("root", "xray"))
    how = "değişiklik yok"
    if old_users != users or not same_shape or not xray_active():
        if same_shape and xray_active() and live_apply(st, old_users, users, want_hy2):
            how = f"canlı güncellendi ({len(users)} kullanıcı)"
        else:
            subprocess.run(["systemctl", "restart", "xray"], check=False)
            how = f"Xray yeniden başlatıldı ({len(users)} kullanıcı)"
    write_file(APPLIED, json.dumps({"users": users, "hy2": want_hy2, "shape": shape_key(st)}), 0o600)
    print("Xray: " + how + ("" if want_hy2 else ", Hysteria2 kapalı"))
    if "--profil" in args or os.path.exists(PROFILE):
        cmd_profile([])


def shape_key(st):
    keys = ("reality_sni", "private_key", "short_id", "xhttp_path", "trojan_path", "hy2_port",
            "enc_decryption", "encx_path", "encw_path", "reality_extra")
    return "|".join(str(st.get(k, "")) for k in keys)


# -------------------------------------------------------------- profile ---

def profile_dict(st):
    hy2 = (load_json(APPLIED, {}) or {}).get("hy2", False)
    p = {
        "version": 1,
        "reality": {"host": st["public_ip"], "port": 443, "sni": st["reality_sni"], "pbk": st["public_key"],
                    "sid": st["short_id"], "fp": "chrome", "spx": "/",
                    "sni_alt": list(st.get("reality_extra", []))[:MAX_EXTRA],
                    "ports": [443] + [int(x) for x in st.get("alt_ports", [])][:1]},
        "xhttp": {"host": st["domain"], "port": 443, "sni": st["domain"], "path": st["xhttp_path"],
                  "mode": "packet-up", "fp": "chrome"},
        "trojan": {"host": st["domain"], "port": 443, "sni": st["domain"], "path": st["trojan_path"], "fp": "chrome"},
    }
    if hy2:
        p["hysteria2"] = {"host": st["domain"], "port": int(st["hy2_port"]), "sni": st["domain"]}
    if st.get("enc_encryption"):
        p["shield"] = {"host": st["domain"], "sni": st["domain"], "encryption": st["enc_encryption"],
                       "xhttp_path": st["encx_path"], "ws_path": st["encw_path"],
                       "ports": [443] + [int(x) for x in st.get("alt_ports", [])], "fp": "chrome"}
    return p


def cmd_profile(args):
    st = load_json(STATE) or die("durum dosyası yok")
    write_file(PROFILE, json.dumps(profile_dict(st), indent=1), 0o644)


def q(s):
    return urllib.parse.quote(s, safe="")


def cmd_links(args):
    st = load_json(STATE) or die("durum dosyası yok")
    t = (load_json(TEST_USERS, {}) or {}).get("users", [])
    if not t:
        die("test kullanıcısı yok")
    u = t[0]["id"]
    p = profile_dict(st)
    r, x, tr = p["reality"], p["xhttp"], p["trojan"]
    print("Test bağlantıları (sadece senin denemen için, kimseyle paylaşma):\n")
    print(f"vless://{u}@{r['host']}:443?encryption=none&flow=xtls-rprx-vision&security=reality&type=tcp"
          f"&sni={q(r['sni'])}&fp=chrome&pbk={q(r['pbk'])}&sid={r['sid']}&spx=%2F#{q('Freedom REALITY test')}\n")
    print(f"vless://{u}@{x['host']}:443?encryption=none&security=tls&type=xhttp&sni={q(x['sni'])}&fp=chrome"
          f"&alpn=h2&host={q(x['sni'])}&path={q(x['path'])}&mode=packet-up#{q('Freedom XHTTP test')}\n")
    print(f"trojan://{u}@{tr['host']}:443?security=tls&type=ws&sni={q(tr['sni'])}&fp=chrome&alpn=http%2F1.1"
          f"&host={q(tr['sni'])}&path={q(tr['path'])}#{q('Freedom Trojan test')}\n")
    if "shield" in p:
        k = p["shield"]
        e = q(k["encryption"])
        print(f"vless://{u}@{k['host']}:443?encryption={e}&security=tls&type=xhttp&sni={q(k['sni'])}&fp=chrome"
              f"&alpn=h2%2Chttp%2F1.1&host={q(k['sni'])}&path={q(k['xhttp_path'])}&mode=packet-up#{q('Freedom Kalkan XHTTP test')}\n")
        for port in k["ports"]:
            print(f"vless://{u}@{k['host']}:{port}?encryption={e}&security=tls&type=ws&sni={q(k['sni'])}&fp=chrome"
                  f"&alpn=http%2F1.1&host={q(k['sni'])}&path={q(k['ws_path'])}#{q('Freedom Kalkan WS ' + str(port) + ' test')}\n")
    if "hysteria2" in p:
        h = p["hysteria2"]
        print(f"hysteria2://{u}@{h['host']}:{h['port']}?sni={q(h['sni'])}#{q('Freedom Hysteria2 test')}\n")


# ---------------------------------------------------------------- check ---

def cmd_check(args):
    """REALITY yolu gerçekten hedef sitenin sertifikasını mı gösteriyor? (yetkisiz istemci gibi)"""
    st = load_json(STATE) or die("durum dosyası yok")
    sni = st["reality_sni"]
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection(("127.0.0.1", 443), timeout=8) as s:
            with ctx.wrap_socket(s, server_hostname=sni) as tls:
                print(f"REALITY: yabancı biri {sni} adını isteyince gerçek {sni} sertifikasını görüyor ({tls.version()}).")
    except Exception as e:  # noqa: BLE001
        die(f"REALITY kontrolü başarısız: {e}")
    for d in st.get("reality_extra", []):
        try:
            with socket.create_connection(("127.0.0.1", 443), timeout=8) as s:
                with ctx.wrap_socket(s, server_hostname=d):
                    print(f"Ek REALITY {d}: tamam.")
        except Exception as e:  # noqa: BLE001
            print(f"uyarı: ek REALITY {d} cevap vermedi ({e.__class__.__name__}); uygulamalar o yolu atlar.")


def cmd_shield_keys(args):
    """Kalkan anahtarları ve yolları yoksa üretir (varsa dokunmaz; uygulamalar ayarı korur)."""
    st = load_json(STATE) or die("durum dosyası yok")
    if st.get("enc_decryption") and st.get("enc_encryption"):
        print("Kalkan anahtarları zaten var.")
        return
    r = subprocess.run([XRAY, "vlessenc"], capture_output=True, text=True)
    out = r.stdout + r.stderr
    dec = re.findall(r'"decryption"\s*:\s*"([^"]+)"', out)
    enc = re.findall(r'"encryption"\s*:\s*"([^"]+)"', out)
    if r.returncode != 0 or not dec or not enc:
        die("xray vlessenc çıktısı okunamadı (Xray sürümü VLESS Encryption desteklemiyor olabilir):\n" + out[-800:])
    # İlk çift X25519 doğrulamalı (kısa bağlantı); el sıkışma her iki durumda da kuantum dayanıklı.
    d, e = dec[0], enc[0]
    if not d.startswith("mlkem768x25519plus.") or not e.startswith("mlkem768x25519plus."):
        die("beklenmeyen vlessenc biçimi: " + d[:40])
    # "random": paketler tamamen rastgele bayt gibi görünür.
    d = d.replace(".native.", ".random.", 1)
    e = e.replace(".native.", ".random.", 1)
    st.update({"enc_decryption": d, "enc_encryption": e,
               "encx_path": st.get("encx_path") or "/" + os.urandom(6).hex(),
               "encw_path": st.get("encw_path") or "/" + os.urandom(6).hex() + "/w"})
    write_file(STATE, json.dumps(st, indent=1), 0o600)
    print("Kalkan anahtarları üretildi.")


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    cmd, args = sys.argv[1], sys.argv[2:]
    fn = {"probe": cmd_probe, "nginx-patch": cmd_nginx_patch, "nginx-restore": cmd_nginx_restore,
          "sync": cmd_sync, "profile": cmd_profile, "links": cmd_links, "check": cmd_check,
          "nginx-refresh": cmd_nginx_refresh, "shield-keys": cmd_shield_keys,
          "reality-extra": cmd_reality_extra}.get(cmd)
    if not fn:
        die("bilinmeyen komut: " + cmd)
    fn(args)


if __name__ == "__main__":
    main()
