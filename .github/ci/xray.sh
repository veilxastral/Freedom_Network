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
go mod tidy
go get golang.org/x/mobile/bind
gomobile init
mkdir -p "$GITHUB_WORKSPACE/Android/libs"
# -checklinkname=0: anet (Android interface list) reaches into net internals, which
# newer Go linkers refuse by default; its own README asks for this flag.
gomobile bind -target=android/arm64 -androidapi 30 -trimpath \
  -ldflags="-s -w -buildid= -checklinkname=0" -o "$GITHUB_WORKSPACE/Android/libs/fxcore.aar" .
ls -la "$GITHUB_WORKSPACE/Android/libs"
