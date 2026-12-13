#!/usr/bin/env bash
# Takes screenshots of the Android app on the emulator. Called by .github/workflows/android-screenshots.yml.
# The debug APK opens straight on a tab with the fn_shot_tab / fn_shot_theme extras (see MainActivity).
set -u
APK="$1"
OUT="$2"
PKG=com.freedom.network
mkdir -p "$OUT"

wait_boot() {
  adb wait-for-device
  for _ in $(seq 1 90); do
    [ "$(adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = "1" ] && return 0
    sleep 2
  done
}

# Turkish system language; the app follows it when no in-app language is picked.
adb root >/dev/null 2>&1 && sleep 3
adb shell "setprop persist.sys.locale tr-TR; setprop ctl.restart zygote" || true
sleep 5; wait_boot; sleep 8
# A 360 dp wide phone at 2x, like most phones people hold.
adb shell wm size 720x1560
adb shell wm density 320
adb shell settings put global window_animation_scale 1
adb shell settings put global transition_animation_scale 1
adb shell settings put global animator_duration_scale 1

adb install -r -g "$APK" || { echo "install failed"; exit 1; }

shot() { # name tab theme wait
  adb shell am start -n $PKG/.MainActivity --es fn_shot_tab "$2" --es fn_shot_theme "$3" >/dev/null
  sleep "$4"
  adb exec-out screencap -p > "$OUT/$1.png"
  echo "shot $1 $(stat -c %s "$OUT/$1.png") bytes"
}

shot 1-baglanti-koyu connection dark 14
shot 2-kalkan-koyu shield dark 5
shot 3-hesap-koyu account dark 5
shot 4-baglanti-acik connection light 6
shot 5-kalkan-acik shield light 5
shot 6-hesap-acik account light 5

adb logcat -d -t 400 | grep -iE "AndroidRuntime|FATAL|freedom" | tail -40 || true

for f in "$OUT"/*.png; do
  n=$(basename "$f")
  echo "===PNG $n"
  base64 -w 4000 "$f" | sed 's/^/B64 /'
  echo "===END $n"
done
