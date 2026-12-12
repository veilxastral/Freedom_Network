#!/usr/bin/env bash
set -eo pipefail
cd Native/XrayMobile
go install golang.org/x/mobile/cmd/gomobile@latest
go install golang.org/x/mobile/cmd/gobind@latest
export PATH="$PATH:$(go env GOPATH)/bin"
go mod tidy
go get golang.org/x/mobile/bind
gomobile init
mkdir -p "$GITHUB_WORKSPACE/Android/libs"
gomobile bind -target=android/arm64 -androidapi 24 -trimpath \
  -ldflags="-s -w -buildid=" -o "$GITHUB_WORKSPACE/Android/libs/fxcore.aar" .
ls -la "$GITHUB_WORKSPACE/Android/libs"
