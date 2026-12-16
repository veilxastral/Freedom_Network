#!/bin/bash
# Freedom Network sunucu güncellemesi, tek komut.
# Sunucuda root olarak:
#   curl -fsSLo /root/freedom-update.sh https://github.com/veilxastral/Freedom_Network/releases/download/server-latest/freedom-update.sh && bash /root/freedom-update.sh
# Geri almak için: bash /root/freedom-update.sh geri-al
# Windows uygulamasının Google girişini açmak için: bash /root/freedom-update.sh windows <masaüstü-istemci-kimliği>
#
# Yaptığı işler:
#  1. Son sunucu derlemesini indirir, SHA-256 ile doğrular.
#  2. Şimdiki programı, ayar dosyasını ve dokunursa nginx dosyasını yedekler (/root/freedom-yedek/).
#  3. Ayara geçiş anahtarı (passkey) satırını yeni yayın anahtarıyla yazar; artık kullanılmayan 9928 ve 9930 dinleyicilerini kapatır.
#  4. Yeni programı kurar, servisi yeniden başlatır, eski Max planının listeden kalktığını denetler.
#  5. assetlinks.json dosyasının dışarıdan göründüğünü denetler; gerekirse nginx'e tek bir include ekler.
#  6. "Video izle" reklamlarını /promo/ altına, yönetim panelinin yeni sürümünü /yonetim/ altına koyar.
# Herhangi bir adım bozulursa her şeyi yedekten geri koyar ve HATA yazar.
set -u

HOST=freedom.eaquel.blahaj.tr
REL=https://github.com/veilxastral/Freedom_Network/releases/download/server-latest
BIN=/usr/local/bin/freedom-server
CONF=/etc/freedom/server.toml
UNIT=freedom-server
API=http://127.0.0.1:18080
# Uygulamanın imza sertifikaları (herkese açık parmak izleri): yayın anahtarı ve test APK'sı.
CERTS='"25:8F:59:8B:82:67:F1:2B:FF:BC:7F:A2:12:3D:E1:2E:9C:A7:A1:9F:5B:18:1F:5D:98:97:84:2F:93:8E:1D:35", "D3:31:01:1F:04:9A:DD:93:0B:E0:E9:6C:6B:BC:DD:89:9D:90:26:1B:D9:03:DB:83:EC:80:FD:80:1A:70:CC:07"'
SNIP=/etc/nginx/snippets/freedom-assetlinks.conf
INC="include $SNIP;"
PSNIP=/etc/nginx/snippets/freedom-promo.conf
PINC="include $PSNIP;"
PROMO_DIR=/var/www/freedom-promo
ADMIN_DIR=/var/www/freedom-admin
BKROOT=/root/freedom-yedek
BK=$BKROOT/$(date +%Y%m%d-%H%M%S)
TMP=$(mktemp -d)
CHANGED=0
NGX_CONF=""

say()  { printf '%s\n' "$*"; }
step() { printf '\n[%s/6] %s\n' "$1" "$2"; }

wait_active() {
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    sleep 2
    if systemctl is-active --quiet "$UNIT" && curl -fs -o /dev/null "$API/v1/plans"; then return 0; fi
  done
  return 1
}

restore_from() {
  local d=$1
  [ -f "$d/freedom-server" ] && cp -p "$d/freedom-server" "$BIN.geri" && mv -f "$BIN.geri" "$BIN"
  [ -f "$d/server.toml" ] && cp -p "$d/server.toml" "$CONF"
  if [ -f "$d/nginx-path" ] && [ -f "$d/nginx-site" ]; then
    cp -p "$d/nginx-site" "$(cat "$d/nginx-path")"
    rm -f "$SNIP" "$PSNIP"
    if [ -d "$d/snippets" ]; then cp -p "$d"/snippets/*.conf /etc/nginx/snippets/ 2>/dev/null; fi
    nginx -t >/dev/null 2>&1 && systemctl reload nginx
  fi
  if [ -f "$d/admin-www.tar" ] && [ -d "$ADMIN_DIR" ]; then
    rm -rf "${ADMIN_DIR:?}"/* && tar -xf "$d/admin-www.tar" -C "$ADMIN_DIR"
  fi
  systemctl restart "$UNIT"
}

fail() {
  say ""
  say "Sorun: $*"
  if [ "$CHANGED" = 1 ]; then
    say "Eski hâle döndürülüyor..."
    restore_from "$BK"
    if wait_active; then
      say ""
      say "HATA: güncelleme yapılmadı. Sunucu eski hâliyle çalışıyor. Yedek: $BK"
    else
      say ""
      say "HATA: güncelleme yapılmadı ve servis eski hâliyle de açılmadı. Bu çıktıyı gönder:"
      journalctl -u "$UNIT" -n 25 --no-pager
    fi
  else
    say ""
    say "HATA: hiçbir şey değişmedi."
  fi
  rm -rf "$TMP"
  exit 1
}

[ "$(id -u)" -eq 0 ] || { say "HATA: root olarak çalıştır."; exit 1; }

if [ "${1:-}" = "geri-al" ]; then
  last=$(ls -1d "$BKROOT"/*/ 2>/dev/null | sort | tail -n 1)
  [ -n "$last" ] || { say "HATA: yedek bulunamadı."; exit 1; }
  say "Son yedek geri yükleniyor: $last"
  restore_from "${last%/}"
  if wait_active; then say ""; say "TAMAM: son yedek geri yüklendi."; exit 0; fi
  say ""; say "HATA: servis açılmadı. Bu çıktıyı gönder:"; journalctl -u "$UNIT" -n 25 --no-pager; exit 1
fi

DESKTOP_ID=""
if [ "${1:-}" = "windows" ]; then
  DESKTOP_ID="${2:-}"
  printf '%s' "$DESKTOP_ID" | grep -Eq '^[0-9]+-[a-z0-9]+\.apps\.googleusercontent\.com$' \
    || { say "HATA: masaüstü istemci kimliği şöyle görünmeli: 1234-abcd.apps.googleusercontent.com"; exit 1; }
fi

step 1 "Kontroller ve indirme"
for c in curl sha256sum systemctl sed; do command -v "$c" >/dev/null || fail "$c programı yok"; done
systemctl cat "$UNIT" >/dev/null 2>&1 || fail "$UNIT servisi bulunamadı"
[ -f "$BIN" ] || fail "$BIN yok"
[ -f "$CONF" ] || fail "$CONF yok"
curl -fsSL --retry 3 -o "$TMP/freedom-server" "$REL/freedom-server-linux-x86_64-musl" || fail "sunucu programı indirilemedi"
curl -fsSL --retry 3 -o "$TMP/SHA256SUMS" "$REL/SHA256SUMS" || fail "SHA256SUMS indirilemedi"
want=$(awk '{print $1; exit}' "$TMP/SHA256SUMS")
have=$(sha256sum "$TMP/freedom-server" | cut -d' ' -f1)
[ -n "$want" ] && [ "$want" = "$have" ] || fail "indirilen dosyanın SHA-256 değeri tutmuyor"
chmod 755 "$TMP/freedom-server"
"$TMP/freedom-server" --version >/dev/null 2>&1 || fail "indirilen program bu sunucuda çalışmıyor"
check_sum() {
  local f=$1 want
  want=$(awk -v n="$f" '$2==n {print $1; exit}' "$TMP/SHA256SUMS")
  [ -n "$want" ] && [ "$want" = "$(sha256sum "$TMP/$f" | cut -d' ' -f1)" ]
}
for i in 1 2 3 4 5; do
  curl -fsSL --retry 3 -o "$TMP/reklam-$i.mp4" "$REL/reklam-$i.mp4" || fail "reklam-$i.mp4 indirilemedi"
  check_sum "reklam-$i.mp4" || fail "reklam-$i.mp4 doğrulanamadı"
done
curl -fsSL --retry 3 -o "$TMP/admin-www.tar.gz" "$REL/admin-www.tar.gz" || fail "yönetim paneli indirilemedi"
check_sum admin-www.tar.gz || fail "yönetim paneli doğrulanamadı"
say "İndirildi ve doğrulandı ($have)."

step 2 "Yedek"
mkdir -p "$BK" && chmod 700 "$BKROOT" "$BK" || fail "yedek klasörü açılamadı"
cp -p "$BIN" "$BK/freedom-server" && cp -p "$CONF" "$BK/server.toml" || fail "yedek alınamadı"
if ls /etc/nginx/snippets/freedom-*.conf >/dev/null 2>&1; then
  mkdir -p "$BK/snippets" && cp -p /etc/nginx/snippets/freedom-*.conf "$BK/snippets/" || fail "nginx parçaları yedeklenemedi"
fi
if [ -d "$ADMIN_DIR" ]; then tar -cf "$BK/admin-www.tar" -C "$ADMIN_DIR" . || fail "yönetim paneli yedeklenemedi"; fi
CHANGED=1
say "Yedek: $BK"

step 3 "Ayar dosyası"
sed -i -e '/^[[:space:]]*passkey_android_cert_sha256[[:space:]]*=/d' -e '/^# Geçiş anahtarı (passkey):/d' "$CONF" || fail "ayar dosyası düzenlenemedi"
printf '# Geçiş anahtarı (passkey): uygulamanın imza sertifikaları\npasskey_android_cert_sha256 = [%s]\n' "$CERTS" >> "$CONF" || fail "ayar satırı eklenemedi"
sed -i -E 's/^([[:space:]]*(extra_binds|trojan_binds)[[:space:]]*=.*)$/# eski, kullanılmıyor: \1/' "$CONF" || fail "eski dinleyiciler kapatılamadı"
say "Geçiş anahtarı satırı eklendi, eski 9928 ve 9930 dinleyicileri kapatıldı."
if [ -n "$DESKTOP_ID" ]; then
  sed -i -e '/^[[:space:]]*google_desktop_client_ids[[:space:]]*=/d' -e '/^# Windows uygulaması:/d' "$CONF" || fail "ayar dosyası düzenlenemedi"
  printf '# Windows uygulaması: Google girişinin masaüstü istemcisi\ngoogle_desktop_client_ids = ["%s"]\n' "$DESKTOP_ID" >> "$CONF" || fail "Windows satırı eklenemedi"
  say "Windows uygulamasının Google girişi açıldı."
fi

step 4 "Yeni sunucu programı"
cp "$TMP/freedom-server" "$BIN.yeni" && chmod 755 "$BIN.yeni" && mv -f "$BIN.yeni" "$BIN" || fail "program kurulamadı"
systemctl restart "$UNIT" || fail "servis yeniden başlatılamadı"
if ! wait_active; then
  journalctl -u "$UNIT" -n 25 --no-pager
  fail "yeni sunucu açılmadı"
fi
plans=$(curl -fs "$API/v1/plans") || fail "planlar okunamadı"
case "$plans" in *freedom_pro_monthly*) ;; *) fail "Pro planı listede yok" ;; esac
case "$plans" in *freedom_max_monthly*) fail "eski Max planı hâlâ listede, yeni program çalışmıyor" ;; esac
say "Yeni sunucu çalışıyor. Planlarda yalnız Pro var."

step 5 "Geçiş anahtarı dosyası (assetlinks.json)"
local_links=$(curl -fs "$API/.well-known/assetlinks.json") || fail "sunucu assetlinks.json vermiyor (ayar satırı okunmadı)"
case "$local_links" in *com.freedom.network*) ;; *) fail "assetlinks.json içeriği yanlış" ;; esac

public_ok() {
  for _ in 1 2 3 4 5; do
    sleep 2
    out=$(curl -s --resolve "$HOST:443:127.0.0.1" "https://$HOST/.well-known/assetlinks.json" || true)
    case "$out" in *com.freedom.network*) return 0 ;; esac
  done
  return 1
}

find_ngx_conf() {
  [ -n "$NGX_CONF" ] && return 0
  command -v nginx >/dev/null || return 1
  for f in /etc/nginx/sites-enabled/* /etc/nginx/conf.d/*.conf; do
    [ -e "$f" ] || continue
    if grep -q "freedom-admin-public.conf" "$f"; then NGX_CONF=$(readlink -f "$f"); break; fi
  done
  if [ -z "$NGX_CONF" ]; then
    for f in /etc/nginx/sites-enabled/* /etc/nginx/conf.d/*.conf; do
      [ -e "$f" ] || continue
      if grep -Eq "^[[:space:]]*server_name[^;]*[[:space:]]$HOST([[:space:];]|$)" "$f"; then NGX_CONF=$(readlink -f "$f"); break; fi
    done
  fi
  [ -n "$NGX_CONF" ] || return 1
  if [ ! -f "$BK/nginx-site" ]; then
    cp -p "$NGX_CONF" "$BK/nginx-site" && printf '%s\n' "$NGX_CONF" > "$BK/nginx-path" || return 1
  fi
  return 0
}

WARN=""
if public_ok; then
  say "assetlinks.json dışarıdan görünüyor."
else
  find_ngx_conf || fail "nginx'te $HOST bloğu bulunamadı"
  mkdir -p /etc/nginx/snippets
  cat > "$SNIP" <<'NGX'
# Freedom Network: Android geçiş anahtarları için uygulama bağlantısı.
location = /.well-known/assetlinks.json {
    proxy_pass http://127.0.0.1:18080;
    proxy_set_header Host $host;
}
NGX
  if ! grep -q "^[[:space:]]*$INC\$" "$NGX_CONF"; then
    sed -i -E "/^[[:space:]]*server_name[^;]*[[:space:]]$HOST([[:space:];]|\$)/a\\    $INC" "$NGX_CONF"
  fi
  if nginx -t >/dev/null 2>&1 && systemctl reload nginx && public_ok; then
    say "nginx'e assetlinks.json yolu eklendi, dışarıdan görünüyor."
  else
    cp -p "$BK/nginx-site" "$NGX_CONF"; rm -f "$SNIP"
    nginx -t >/dev/null 2>&1 && systemctl reload nginx
    WARN="assetlinks.json dışarıdan görünmüyor; nginx değişikliğini geri aldım. Sunucu güncellendi, ama geçiş anahtarı bu düzelene kadar çalışmaz."
  fi
fi

step 6 "Reklam videoları ve yönetim paneli"
mkdir -p "$PROMO_DIR" || fail "$PROMO_DIR açılamadı"
for i in 1 2 3 4 5; do
  install -m 644 "$TMP/reklam-$i.mp4" "$PROMO_DIR/reklam-$i.mp4" || fail "reklam-$i.mp4 kurulamadı"
done
chmod 755 "$PROMO_DIR"

promo_ok() {
  for _ in 1 2 3 4 5; do
    sleep 1
    code=$(curl -s -o /dev/null -w '%{http_code}' -r 0-1023 --resolve "$HOST:443:127.0.0.1" "https://$HOST/promo/reklam-1.mp4" || true)
    case "$code" in 200|206) return 0 ;; esac
  done
  return 1
}
if promo_ok; then
  say "Reklam videoları dışarıdan görünüyor."
else
  find_ngx_conf || fail "nginx'te $HOST bloğu bulunamadı"
  mkdir -p /etc/nginx/snippets
  cat > "$PSNIP" <<NGX
# Freedom Network: "Video izle" reklamları.
location ^~ /promo/ {
    alias $PROMO_DIR/;
    types { video/mp4 mp4; }
    default_type application/octet-stream;
    add_header Cache-Control "public, max-age=86400" always;
    add_header X-Content-Type-Options nosniff always;
}
NGX
  if ! grep -q "^[[:space:]]*$PINC\$" "$NGX_CONF"; then
    sed -i -E "/^[[:space:]]*server_name[^;]*[[:space:]]$HOST([[:space:];]|\$)/a\\    $PINC" "$NGX_CONF"
  fi
  if nginx -t >/dev/null 2>&1 && systemctl reload nginx && promo_ok; then
    say "nginx'e /promo/ yolu eklendi, reklamlar dışarıdan görünüyor."
  else
    sed -i "\\|$PINC|d" "$NGX_CONF"; rm -f "$PSNIP"
    nginx -t >/dev/null 2>&1 && systemctl reload nginx
    WARN="${WARN:+$WARN }Reklam videoları dışarıdan açılmadı; nginx değişikliğini geri aldım."
  fi
fi

if [ -d "$ADMIN_DIR" ]; then
  mkdir -p "$TMP/admin" && tar -xzf "$TMP/admin-www.tar.gz" -C "$TMP/admin" || fail "yönetim paneli açılamadı"
  [ -f "$TMP/admin/index.html" ] || fail "yönetim paneli eksik"
  rm -rf "${ADMIN_DIR:?}"/* && cp -r "$TMP/admin"/. "$ADMIN_DIR"/ && chmod -R a+rX "$ADMIN_DIR" || fail "yönetim paneli kurulamadı"
  say "Yönetim paneli yenilendi: https://$HOST/yonetim/"
else
  say "Yönetim paneli kurulu değil, atlandı."
fi

# Xray yardımcısı (cihaz listesini Xray'e uygulayan fxray.py) kuruluysa son sürümüne getirilir.
XPY=/usr/local/lib/freedom-xray/fxray.py
if [ -f "$XPY" ]; then
  if curl -fsSL --retry 3 -o "$TMP/freedom-xray-install.sh" "$REL/freedom-xray-install.sh" \
      && check_sum freedom-xray-install.sh \
      && grep -oE "^  echo '[A-Za-z0-9+/=]+' \| base64 -d" "$TMP/freedom-xray-install.sh" | head -n 1 \
         | cut -d"'" -f2 | base64 -d > "$TMP/fxray.py" 2>/dev/null \
      && python3 -I -c 'import ast,sys; ast.parse(open(sys.argv[1]).read())' "$TMP/fxray.py"; then
    if cmp -s "$TMP/fxray.py" "$XPY"; then
      say "Xray yardımcısı zaten güncel."
    else
      cp -p "$XPY" "$BK/fxray.py" && install -m 755 "$TMP/fxray.py" "$XPY" \
        && systemctl start freedom-xray-sync.service \
        && say "Xray yardımcısı güncellendi: $(journalctl -u freedom-xray-sync -n 1 -o cat --no-pager)" \
        || say "UYARI: Xray yardımcısı güncellenemedi (eskisi yerinde: $BK/fxray.py)"
    fi
  else
    say "UYARI: Xray yardımcısı indirilemedi ya da doğrulanamadı, eskisi kullanılmaya devam ediyor."
  fi
fi

rm -rf "$TMP"
say ""
if [ -z "$WARN" ]; then
  say "TAMAM: sunucu güncellendi, reklam videoları ve yeni yönetim paneli kuruldu."
else
  say "TAMAM, bir uyarıyla: $WARN"
  say "Bu çıktıyı gönder: grep -rn server_name /etc/nginx/sites-enabled/"
fi
say "Yedek: $BK  (geri almak için: bash /root/freedom-update.sh geri-al)"
