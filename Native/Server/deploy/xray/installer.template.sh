#!/bin/bash
# Freedom Network: Xray kurulumu (VLESS+REALITY+Vision, VLESS+XHTTP, Trojan-WS, Hysteria2,
# Kalkan: VLESS Encryption ile XHTTP ve WebSocket, 443 + 8443 + 2053)
#
# Kullanım (sunucuda, root):
#   bash freedom-xray-install.sh test [site ...]   REALITY için taklit edilecek siteyi seçer, hiçbir şeyi değiştirmez
#   bash freedom-xray-install.sh kur [site]        kurar ya da günceller (site verilmezse eskisi / testin en iyisi)
#   bash freedom-xray-install.sh durum             servislerin durumu
#   bash freedom-xray-install.sh linkler           kendi denemen için test bağlantıları
#   bash freedom-xray-install.sh hedefler [site ...]  okulun açmadığı adlarla ek REALITY yolları, sonra kurar
#   bash freedom-xray-install.sh geri-al           her şeyi kurulum öncesine döndürür
#
# The Mod, freedom-server ve diğer siteler çalışmaya devam eder. 443'teki web siteleri sadece
# 127.0.0.1 üzerindeki iç porta taşınır; dışarıdan bakan için hiçbir şey değişmez.
set -euo pipefail

XRAY_VERSION="${XRAY_VERSION:-v26.11.9}"
LIB=/usr/local/lib/freedom-xray
PY="$LIB/fxray.py"
STATE=/etc/xray/fx-state.json
BKROOT=/root/freedom-xray-yedek
WEB_PORT=10443

say()  { printf '\n==> %s\n' "$*"; }
fail() { printf '\nHATA: %s\n' "$*" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || fail "root olarak çalıştırın"

install_helper() {
  command -v python3 >/dev/null || { apt-get update -qq; apt-get install -y -qq python3; }
  mkdir -p "$LIB"
  echo '@FXRAY@' | base64 -d > "$PY"
  chmod 755 "$PY"
}

cmd="${1:-yardim}"; shift || true

case "$cmd" in
  test)
    install_helper
    python3 -I "$PY" probe "$@"
    exit 0 ;;
  linkler)
    python3 -I "$PY" links; exit 0 ;;
  durum)
    systemctl --no-pager --lines=0 status xray freedom-xray-sync.path nginx 2>/dev/null | grep -E "●|Active:" || true
    ss -ltnup 2>/dev/null | grep -E ":(443|8443|2053|4431|4432|4433|4434|4435|4440|4441|4442|4443|4444|$WEB_PORT|10085) " || true
    [ -f /var/lib/freedom/xray-users.json ] && echo "Uygulama cihazları: $(grep -c '"id"' /var/lib/freedom/xray-users.json)" \
      || echo "Uygulama cihazları: panel henüz liste yazmadı (yeni freedom-server gerekli)"
    exit 0 ;;
  geri-al)
    last=$(ls -1d "$BKROOT"/*/ 2>/dev/null | sort | tail -1 || true)
    [ -n "$last" ] || fail "yedek bulunamadı ($BKROOT)"
    say "Yedek: $last"
    systemctl disable --now freedom-xray-sync.path xray >/dev/null 2>&1 || true
    python3 -I "$PY" nginx-restore "$last"
    nginx -t || fail "nginx yedekle bile hata veriyor, $last klasörüne bakın"
    systemctl restart nginx
    rm -f /etc/freedom/xray-profile.json /etc/letsencrypt/renewal-hooks/deploy/freedom-xray.sh
    if command -v ufw >/dev/null && ufw status | grep -qi "Status: active"; then
      ufw delete allow 443/udp >/dev/null 2>&1 || true
      ufw delete allow 8443/tcp >/dev/null 2>&1 || true
      ufw delete allow 2053/tcp >/dev/null 2>&1 || true
    fi
    echo "Geri alındı. Xray kapalı, nginx eski haline döndü. (Anahtarlar /etc/xray'de duruyor, tekrar kurulursa aynıları kullanılır.)"
    exit 0 ;;
  hedefler)
    install_helper
    [ -f "$STATE" ] || fail "önce kur komutunu çalıştırın"
    python3 -I "$PY" reality-extra "$@"
    exec bash "$0" kur ;;
  kur) ;;
  *) sed -n '2,12p' "$0"; exit 0 ;;
esac

# ------------------------------------------------------------------ kur ---
say "Ön kontroller"
. /etc/os-release
[ "${ID:-}" = "debian" ] || [ "${ID_LIKE:-}" = "debian" ] || echo "uyarı: Debian değil ($ID), devam ediliyor"
command -v nginx >/dev/null || fail "nginx yok"
command -v systemctl >/dev/null || fail "systemd yok"
apt-get update -qq
apt-get install -y -qq curl openssl python3 ca-certificates >/dev/null
install_helper

if ! grep -qs "freedom-xray" /etc/nginx/freedom-stream.conf; then
  other=$(ss -ltnpH 'sport = :443' 2>/dev/null | grep -v '"nginx"' || true)
  [ -z "$other" ] || fail "443'ü nginx dışında bir program dinliyor:\n$other"
fi
for p in 4431 4432 4433 4434 4435 10085 $WEB_PORT; do
  busy=$(ss -ltnpH "sport = :$p" 2>/dev/null | grep -v '"xray"' | grep -v '"nginx"' || true)
  [ -z "$busy" ] || fail "$p portu başka bir programda: $busy"
done

DOMAIN=$(sed -n 's/^[[:space:]]*public_domain[[:space:]]*=[[:space:]]*"\{0,1\}\([^"#]*\)"\{0,1\}.*/\1/p' /etc/freedom/server.toml 2>/dev/null | head -1 | tr -d ' ')
DOMAIN=${DOMAIN:-freedom.eaquel.blahaj.tr}
IP4=$(curl -s4 --max-time 8 https://ifconfig.me || true)
IP6=$(curl -s6 --max-time 8 https://ifconfig.me || true)
[ -n "$IP4" ] || IP4=$(ip -4 route get 1.1.1.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p')
echo "Alan adı: $DOMAIN   IPv4: $IP4   IPv6: ${IP6:-yok}"

# nginx stream modülü (443'ü site adına göre ayırmak için)
if ! nginx -V 2>&1 | grep -q -- '--with-stream\( \|$\)' && ! ls /etc/nginx/modules-enabled/ 2>/dev/null | grep -q stream; then
  say "nginx stream modülü kuruluyor (libnginx-mod-stream)"
  apt-get install -y -qq libnginx-mod-stream >/dev/null
fi

STAMP=$(date +%Y%m%d-%H%M%S)
BK="$BKROOT/$STAMP"
mkdir -p "$BK"; chmod 700 "$BKROOT" "$BK"
tar -C / -czf "$BK/nginx-tam-yedek.tar.gz" etc/nginx
[ -d /etc/xray ] && tar -C / -czf "$BK/xray-yedek.tar.gz" etc/xray
echo "Yedek: $BK"

say "Xray $XRAY_VERSION indiriliyor"
case "$(uname -m)" in
  x86_64) ZIP=Xray-linux-64.zip ;;
  aarch64) ZIP=Xray-linux-arm64-v8a.zip ;;
  *) fail "desteklenmeyen işlemci: $(uname -m)" ;;
esac
TMPD=$(mktemp -d); trap 'rm -rf "$TMPD"' EXIT
URL="https://github.com/XTLS/Xray-core/releases/download/$XRAY_VERSION/$ZIP"
curl -fsSL --retry 3 -o "$TMPD/x.zip" "$URL"
curl -fsSL --retry 3 -o "$TMPD/x.dgst" "$URL.dgst"
WANT=$(grep -i 'SHA2-256' "$TMPD/x.dgst" | head -1 | awk -F'= *' '{print $2}' | tr -d ' \r')
GOT=$(sha256sum "$TMPD/x.zip" | awk '{print $1}')
[ -n "$WANT" ] && [ "$WANT" = "$GOT" ] || fail "Xray dosyasının özeti tutmuyor (beklenen $WANT, gelen $GOT)"
python3 -I -c 'import sys,zipfile; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])' "$TMPD/x.zip" "$TMPD/x"
install -m 0755 "$TMPD/x/xray" /usr/local/bin/xray
mkdir -p /usr/local/share/xray
install -m 0644 "$TMPD/x/geoip.dat" "$TMPD/x/geosite.dat" /usr/local/share/xray/
/usr/local/bin/xray version | head -1

id xray >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin xray
mkdir -p /etc/xray/certs
chown root:xray /etc/xray /etc/xray/certs; chmod 750 /etc/xray /etc/xray/certs

say "Anahtarlar ve REALITY hedefi"
SNI="${1:-}"
OLD_SNI=""
[ -f "$STATE" ] && OLD_SNI=$(python3 -I -c 'import json,sys;print(json.load(open(sys.argv[1])).get("reality_sni",""))' "$STATE")
if [ -z "$SNI" ]; then
  if [ -n "$OLD_SNI" ]; then SNI="$OLD_SNI"
  else
    SNI=$(python3 -I "$PY" probe --en-iyi) || fail "uygun REALITY hedefi bulunamadı, 'test' komutuyla bakın"
  fi
fi
python3 -I "$PY" probe "$SNI" | grep -q "Önerilen: $SNI" || fail "$SNI REALITY için uygun değil (TLS 1.3 + HTTP/2 gerekli, Cloudflare olmamalı)"
case "$SNI" in *"$DOMAIN"*|*eaquel.blahaj.tr*) fail "kendi alan adın REALITY hedefi olamaz" ;; esac
echo "REALITY hedefi: $SNI"

if [ -f "$STATE" ]; then
  echo "Mevcut anahtarlar korunuyor (uygulamalar yeniden ayar almadan çalışır)."
else
  KEYS=$(/usr/local/bin/xray x25519)
  PRIV=$(printf '%s\n' "$KEYS" | sed -n 's/^Private[ _]*[Kk]ey:[[:space:]]*//p' | head -1)
  PUB=$(printf '%s\n' "$KEYS" | sed -n -e 's/^Password:[[:space:]]*//p' -e 's/^Public[ _]*[Kk]ey:[[:space:]]*//p' | head -1)
  [ -n "$PRIV" ] && [ -n "$PUB" ] || fail "xray x25519 çıktısı okunamadı:\n$KEYS"
  python3 -I - "$STATE" <<PYEOF
import json, secrets, sys
st = {"private_key": "$PRIV", "public_key": "$PUB", "short_id": secrets.token_hex(8),
      "xhttp_path": "/" + secrets.token_hex(6), "trojan_path": "/" + secrets.token_hex(6) + "/ws"}
open(sys.argv[1], "w").write(json.dumps(st, indent=1))
PYEOF
  chmod 600 "$STATE"
fi

# Hysteria2: UDP 443 (nginx QUIC kullanmıyorsa), değilse 8443
HY2_PORT=443
if nginx -T 2>/dev/null | grep -Eq '^[[:space:]]*listen[^;]*443[^;]*quic'; then HY2_PORT=8443; fi
if ss -lunpH "sport = :$HY2_PORT" 2>/dev/null | grep -v '"xray"' | grep -q .; then
  HY2_PORT=8443
fi

python3 -I - "$STATE" "$SNI" "$DOMAIN" "$IP4" "${IP6:-}" "$HY2_PORT" "$WEB_PORT" <<'PYEOF'
import json, sys
p, sni, dom, ip4, ip6, hy, web = sys.argv[1:8]
st = json.load(open(p))
st.update({"reality_sni": sni, "domain": dom, "public_ip": ip4, "public_ip6": ip6,
           "hy2_port": int(hy), "web_port": int(web)})
st.setdefault("hy2_enabled", True)
open(p, "w").write(json.dumps(st, indent=1))
PYEOF

# Kalkan için ek TLS portları (443 kapalı ağlar için). Başka bir program kullanıyorsa o port atlanır.
ALT=""
for p in 8443 2053; do
  busy=$(ss -ltnpH "sport = :$p" 2>/dev/null | grep -v '"nginx"' || true)
  if [ -z "$busy" ]; then ALT="$ALT $p"; else echo "uyarı: $p portu başka bir programda, Kalkan o portu kullanmayacak"; fi
done
python3 -I - "$STATE" $ALT <<'PYEOF'
import json, sys
p = sys.argv[1]
st = json.load(open(p))
st["alt_ports"] = [int(x) for x in sys.argv[2:]]
open(p, "w").write(json.dumps(st, indent=1))
PYEOF

say "Ek REALITY hedefleri (okul ağlarının açmadan geçirdiği adlar)"
python3 -I "$PY" reality-extra --koru || echo "uyarı: ek REALITY hedefleri seçilemedi, ana REALITY yolu kuruluyor"

say "Hız: BBR ve fq"
if [ "$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null)" != bbr ] && modprobe tcp_bbr 2>/dev/null; then
  printf 'net.core.default_qdisc=fq\nnet.ipv4.tcp_congestion_control=bbr\n' > /etc/sysctl.d/90-freedom-bbr.conf
  sysctl -q -p /etc/sysctl.d/90-freedom-bbr.conf && echo "BBR açıldı." || echo "uyarı: BBR açılamadı"
else
  echo "BBR: $(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null)"
fi

say "Kalkan anahtarları (VLESS Encryption)"
python3 -I "$PY" shield-keys || echo "uyarı: Kalkan açılamadı, diğer yollar kuruluyor"

# Hysteria2 için sertifika kopyası (Xray kullanıcısı Let's Encrypt klasörünü okuyamaz)
CERT=$(nginx -T 2>/dev/null | awk -v d="$DOMAIN" '
  /server_name/ {inblk = index($0, d) > 0}
  inblk && /ssl_certificate[[:space:]]/ {gsub(/;/,"",$2); print $2; exit}')
CERT=${CERT:-/etc/letsencrypt/live/eaquel.blahaj.tr/fullchain.pem}
KEY="$(dirname "$CERT")/privkey.pem"
if [ -f "$CERT" ] && [ -f "$KEY" ]; then
  install -o root -g xray -m 0640 "$CERT" /etc/xray/certs/fullchain.pem
  install -o root -g xray -m 0640 "$KEY" /etc/xray/certs/privkey.pem
  mkdir -p /etc/letsencrypt/renewal-hooks/deploy
  cat > /etc/letsencrypt/renewal-hooks/deploy/freedom-xray.sh <<HOOK
#!/bin/sh
# freedom-xray: yenilenen sertifikayı Hysteria2 için kopyalar
install -o root -g xray -m 0640 "$CERT" /etc/xray/certs/fullchain.pem
install -o root -g xray -m 0640 "$KEY" /etc/xray/certs/privkey.pem
systemctl try-restart xray
HOOK
  chmod 755 /etc/letsencrypt/renewal-hooks/deploy/freedom-xray.sh
else
  echo "uyarı: sertifika bulunamadı ($CERT), Hysteria2 kapalı kalacak"
fi

# Senin denemen için tek bir test kullanıcısı (uygulama cihazlarından ayrı)
if [ ! -f /etc/xray/fx-test-users.json ]; then
  printf '{"users":[{"id":"%s","email":"test.owner"}]}\n' "$(cat /proc/sys/kernel/random/uuid)" > /etc/xray/fx-test-users.json
  chmod 600 /etc/xray/fx-test-users.json
fi

say "systemd servisleri"
cat > /etc/systemd/system/xray.service <<'UNIT'
[Unit]
Description=Xray (Freedom Network: REALITY, XHTTP, Trojan, Hysteria2)
After=network-online.target
Wants=network-online.target

[Service]
User=xray
Group=xray
Environment=XRAY_LOCATION_ASSET=/usr/local/share/xray
ExecStart=/usr/local/bin/xray run -config /etc/xray/config.json
Restart=on-failure
RestartSec=2
LimitNOFILE=1048576
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadOnlyPaths=/etc/xray

[Install]
WantedBy=multi-user.target
UNIT
cat > /etc/systemd/system/freedom-xray-sync.service <<UNIT
[Unit]
Description=Freedom Network: panel cihaz listesini Xray'e uygula

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I $PY sync
UNIT
cat > /etc/systemd/system/freedom-xray-sync.path <<'UNIT'
[Unit]
Description=Freedom Network: panel cihaz listesini izle

[Path]
PathChanged=/var/lib/freedom/xray-users.json
Unit=freedom-xray-sync.service

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload

say "Xray ayarı üretiliyor ve başlatılıyor"
python3 -I "$PY" sync
systemctl enable xray >/dev/null 2>&1
systemctl restart xray
sleep 1
systemctl is-active --quiet xray || { journalctl -u xray -n 30 --no-pager; fail "Xray başlamadı (nginx'e dokunulmadı)"; }

say "nginx: 443'ü site adına göre ayırma"
if grep -qs "freedom-xray" /etc/nginx/freedom-stream.conf; then
  echo "nginx zaten ayarlı, 443 ayrımı ve yollar güncelleniyor."
  python3 -I "$PY" nginx-refresh "$BK"
else
  python3 -I "$PY" nginx-patch "$BK"
fi
rollback() {
  echo "Geri alınıyor..."
  python3 -I "$PY" nginx-restore "$BK" || true
  nginx -t && systemctl restart nginx
  systemctl stop xray || true
  fail "$1 Her şey eski haline döndü."
}
nginx -t || rollback "nginx ayarı hatalı."
systemctl restart nginx || rollback "nginx yeniden başlamadı."
sleep 1

say "Kontroller"
ok=1
for h in "$DOMAIN"; do
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 --resolve "$h:443:127.0.0.1" "https://$h/" || echo 000)
  echo "  https://$h/  ->  $code"
  case "$code" in 000|5??) ok=0 ;; esac
done
code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 --resolve "$DOMAIN:443:127.0.0.1" "https://$DOMAIN/health" || echo 000)
echo "  freedom-server /health  ->  $code"
[ "$code" = 200 ] || ok=0
for p in $ALT; do
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 --resolve "$DOMAIN:$p:127.0.0.1" "https://$DOMAIN:$p/health" || echo 000)
  echo "  Kalkan portu $p  ->  $code"
  [ "$code" = 200 ] || ok=0
done
[ "$ok" = 1 ] || rollback "Siteler cevap vermedi."
python3 -I "$PY" check || rollback "REALITY yolu çalışmıyor."

if command -v ufw >/dev/null && ufw status | grep -qi "Status: active"; then
  ufw allow 443/tcp >/dev/null
  for p in $ALT; do ufw allow "$p/tcp" >/dev/null; done
  ufw allow "$(python3 -I -c 'import json;print(json.load(open("/etc/xray/fx-state.json"))["hy2_port"])')/udp" >/dev/null
fi
python3 -I "$PY" profile
systemctl enable --now freedom-xray-sync.path >/dev/null 2>&1
[ -f /var/lib/freedom/xray-users.json ] && python3 -I "$PY" sync || true

say "Tamam"
echo "Xray çalışıyor. freedom-server ve site eskisi gibi açılıyor."
grep -q '"enc_decryption"' "$STATE" && echo "Kalkan açık: okul ağları gibi HTTPS'i açıp okuyan ağlar için 443${ALT:+ ve$ALT} portlarında."
echo "Uygulamalar yeni yolları bir sonraki bağlanışta alır (freedom-server güncel olmalı)."

echo "Yedek: $BK   Geri almak için: bash $0 geri-al"
echo
python3 -I "$PY" links
grep -q '"hy2_enabled": false' "$STATE" && echo "Not: Hysteria2 bu Xray sürümünde açılamadı, diğer üç yol çalışıyor."
exit 0
