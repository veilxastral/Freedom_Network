#!/bin/sh
# fxray.py'yi gömerek tek dosyalık freedom-xray-install.sh üretir.
set -eu
cd "$(dirname "$0")"
F=$(base64 -w0 < fxray.py)
sed -e "s|@FXRAY@|$F|" installer.template.sh > freedom-xray-install.sh
chmod 755 freedom-xray-install.sh
