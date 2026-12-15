// Package fxcore is the small gomobile bridge that runs Xray-core inside the
// Freedom Network Android app. The Rust TUN engine stays in charge of the TUN
// device; it forwards flows to the local SOCKS5 inbound that this core opens
// on 127.0.0.1. Xray-core is MPL-2.0, which allows linking it into a closed
// source app as long as changes to Xray's own files stay public (we make none).
//
// Build (done by CI, see Docs/Xray_Transport.md):
//
//	gomobile bind -target=android/arm64,android/arm,android/amd64 \
//	    -androidapi 24 -ldflags="-s -w -buildid=" -trimpath \
//	    -o fxcore.aar freedom.network/xraymobile
package fxcore

import (
	"errors"
	"os"
	"strings"
	"sync"
	"syscall"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet"
	// The protocols, transports and JSON loader the app uses are registered in
	// xray_features.go, which .github/ci/xray-slim.sh writes before each build.
)

// Protector is implemented on the Kotlin side with VpnService.protect(fd).
// It is only needed when the app could not exclude itself from its own VPN
// (Always-On lockdown); otherwise Kotlin passes nil.
type Protector interface {
	Protect(fd int) bool
}

var (
	mu        sync.Mutex
	instance  *core.Instance
	protector Protector
	hookOnce  sync.Once
)

func installHooks() {
	hookOnce.Do(func() {
		ctl := func(network, address string, c syscall.RawConn) error {
			mu.Lock()
			p := protector
			mu.Unlock()
			if p == nil {
				return nil
			}
			var perr error
			err := c.Control(func(fd uintptr) {
				if !p.Protect(int(fd)) {
					perr = errors.New("protect failed")
				}
			})
			if err != nil {
				return err
			}
			return perr
		}
		_ = internet.RegisterDialerController(ctl)
	})
}

// Start launches Xray with the given JSON config. assetDir holds geoip.dat and
// geosite.dat when the config needs them (ours does not, but Xray looks there).
func Start(configJSON string, assetDir string, p Protector) error {
	mu.Lock()
	defer mu.Unlock()
	if instance != nil {
		_ = instance.Close()
		instance = nil
	}
	protector = p
	installHooks()
	if assetDir != "" {
		_ = os.Setenv("xray.location.asset", assetDir)
	}
	cfg, err := core.LoadConfig("json", strings.NewReader(configJSON))
	if err != nil {
		return err
	}
	inst, err := core.New(cfg)
	if err != nil {
		return err
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		return err
	}
	instance = inst
	return nil
}

// Stop closes the running core. It is safe to call when nothing runs.
func Stop() {
	mu.Lock()
	defer mu.Unlock()
	if instance != nil {
		_ = instance.Close()
		instance = nil
	}
	protector = nil
}

// IsRunning reports whether a core instance is active.
func IsRunning() bool {
	mu.Lock()
	defer mu.Unlock()
	return instance != nil
}

// Version returns the linked Xray-core version.
func Version() string {
	return core.Version()
}
