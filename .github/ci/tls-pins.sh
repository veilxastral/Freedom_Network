#!/usr/bin/env bash
# Prints the SHA-256 SPKI pin of every certificate the Freedom Cloud server sends and of
# Let's Encrypt's roots, then checks that the app's pinned keys still match the live chain.
set -u
host="${PIN_HOST:-freedom.eaquel.blahaj.tr}"
nsc="Android/Source/Main/Resources/xml/network_security_config.xml"
work="$(mktemp -d)"
spki() { openssl x509 -in "$1" -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64; }

echo | openssl s_client -connect "$host:443" -servername "$host" -showcerts 2>/dev/null \
  | awk -v d="$work" '/BEGIN CERTIFICATE/{n++; f=d"/chain"n".pem"} f{print > f} /END CERTIFICATE/{f=""}'
live=""
for c in "$work"/chain*.pem; do
  [ -f "$c" ] || continue
  p="$(spki "$c")"; live="$live $p"
  echo "::notice title=Live chain $(basename "$c" .pem)::$(openssl x509 -in "$c" -noout -subject -issuer -enddate | tr '\n' ' ') pin=$p"
done

for name in root-ye root-yr root-ye-by-x2 root-yr-by-x1 isrgrootx1 isrg-root-x2; do
  for dir in certs/gen-y certs; do
    if curl -fsS -m 20 -o "$work/$name.pem" "https://letsencrypt.org/$dir/$name.pem" 2>/dev/null; then
      echo "::notice title=LE $name::$(openssl x509 -in "$work/$name.pem" -noout -subject -enddate | tr '\n' ' ') pin=$(spki "$work/$name.pem")"
      break
    fi
  done
done

# The roots the runner itself trusts, for reference.
for c in /etc/ssl/certs/ISRG*.pem; do
  [ -f "$c" ] && echo "::notice title=Runner store $(basename "$c")::pin=$(spki "$c")"
done

# Fail when the app pins keys and none of them is in the chain the server sends now
# (a trusted root that the server does not send is checked by the runner's own path building).
pins="$(grep -o '<pin digest="SHA-256">[^<]*' "$nsc" 2>/dev/null | sed 's/.*>//')"
[ -z "$pins" ] && { echo "No pins in the app yet."; exit 0; }
built="$(echo | openssl s_client -connect "$host:443" -servername "$host" -verify_return_error 2>/dev/null | sed -n '/Certificate chain/,/---/p')"
echo "$built"
for p in $pins; do
  case " $live " in *" $p "*) echo "Pinned key $p is in the live chain."; exit 0 ;; esac
done
for c in /etc/ssl/certs/ISRG*.pem; do
  p="$(spki "$c")"
  if echo "$pins" | grep -qx "$p"; then echo "Pinned root $(basename "$c") is the anchor the runner trusts."; exit 0; fi
done
echo "::error title=TLS pins::None of the app's pinned keys matches the server's chain. The app would not connect."
exit 1
