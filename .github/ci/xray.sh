#!/usr/bin/env bash
set -eo pipefail
cd Native/XrayMobile
go install golang.org/x/mobile/cmd/gomobile@latest
go install golang.org/x/mobile/cmd/gobind@latest
export PATH="$PATH:$(go env GOPATH)/bin"
# Pinned to the commit of Xray v26.11.9, the version the server and the Windows app run.
# (Xray's own v26.x tags aren't Go module versions, so the module is fetched by commit.)
XRAY_REF="${XRAY_REF:-676eaf66f8f05d4d558ee7a74b4736623d3feeb9}"
export GOTOOLCHAIN=auto
go get "github.com/xtls/xray-core@${XRAY_REF}"
echo "::notice title=Xray-core::$(go list -m github.com/xtls/xray-core)"
XRAY_DIR="$(go list -m -f '{{.Dir}}' github.com/xtls/xray-core)"
OUT="$GITHUB_WORKSPACE/Android/libs"
mkdir -p "$OUT"
# -checklinkname=0: anet (Android interface list) reaches into net internals, which
# newer Go linkers refuse by default; its own README asks for this flag.
LDF="-s -w -buildid= -checklinkname=0"
so_size() { unzip -lv "$1" | awk '/libgojni\.so/ {print $1; exit}'; }

go get golang.org/x/mobile/bind
gomobile init

# XRAY_COMPARE=1 also builds the full Xray once, only to report the size difference.
if [ "${XRAY_COMPARE:-}" = "1" ]; then
  printf 'package fxcore\n\nimport _ "github.com/xtls/xray-core/main/distro/all"\n' > xray_features.go
  go mod tidy && go get golang.org/x/mobile/bind
  gomobile bind -target=android/arm64 -androidapi 30 -trimpath -ldflags="$LDF" -o /tmp/fxcore-full.aar .
  FULL=$(so_size /tmp/fxcore-full.aar)
fi

# Only the parts of Xray the app uses (see xray-slim.sh), then a check that every kind of
# route the app builds still loads.
bash "$GITHUB_WORKSPACE/.github/ci/xray-slim.sh" "$XRAY_DIR" xray_features.go fxcore
go mod tidy
go get golang.org/x/mobile/bind
go test -count=1 -ldflags=-checklinkname=0 ./...
gomobile bind -target=android/arm64 -androidapi 30 -trimpath -ldflags="$LDF" -o "$OUT/fxcore.aar" .
SLIM=$(so_size "$OUT/fxcore.aar")
ls -la "$OUT"
if [ -n "${FULL:-}" ]; then
  echo "::notice title=Xray size (Android libgojni.so)::full $((FULL/1024)) KB -> trimmed $((SLIM/1024)) KB ($(( (FULL-SLIM)*100/FULL ))% smaller)"
else
  echo "::notice title=Xray size (Android libgojni.so)::$((SLIM/1024)) KB"
fi
