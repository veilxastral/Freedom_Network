#!/usr/bin/env bash
set -eo pipefail
SDKM="$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager"
yes | "$SDKM" --licenses > /dev/null || true
LIST=$("$SDKM" --list 2>/dev/null)
PLATS=$(echo "$LIST" | grep -oE 'platforms;android-[0-9]+(\.[0-9]+)?' | sort -uV | tail -4 | tr '\n' ' ')
NDKS=$(echo "$LIST" | grep -oE 'ndk;[0-9.]+' | sort -uV | tail -4 | tr '\n' ' ')
BTS=$(echo "$LIST" | grep -oE 'build-tools;[0-9.]+(-rc[0-9]+)?' | sort -uV | tail -4 | tr '\n' ' ')
echo "::notice title=SDK available::platforms: $PLATS | ndk: $NDKS | build-tools: $BTS"
BT=$(echo "$LIST" | grep -oE 'build-tools;37\.[0-9.]+' | sort -V | tail -1)
"$SDKM" --install "platforms;${ANDROID_PLATFORM}" "${BT:-build-tools;37.0.0}" "ndk;${ANDROID_NDK_VERSION}"
echo "ANDROID_NDK_HOME=$ANDROID_HOME/ndk/$ANDROID_NDK_VERSION" >> "$GITHUB_ENV"
ls "$ANDROID_HOME/ndk" "$ANDROID_HOME/platforms"
