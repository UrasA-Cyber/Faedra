#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP="$ROOT/apps/faedra_app"
TARGET="${1:-android}"

if ! command -v flutter >/dev/null 2>&1; then
  echo "ERROR: Flutter SDK is required. Install Flutter and add it to PATH." >&2
  exit 2
fi

cd "$APP"
flutter doctor -v

# Generate missing native runner projects without replacing Dart source.
flutter create --project-name faedra_app \
  --platforms=android,ios,linux,windows,macos .
flutter pub get

case "$TARGET" in
  android)
    flutter build apk --release
    echo "APK: $APP/build/app/outputs/flutter-apk/app-release.apk"
    ;;
  ios)
    if [[ "$(uname -s)" != "Darwin" ]]; then
      echo "ERROR: iOS IPA builds require macOS + Xcode." >&2
      exit 3
    fi
    flutter build ipa --release
    echo "IPA output: $APP/build/ios/ipa/"
    ;;
  linux)
    [[ "$(uname -s)" == "Linux" ]] || { echo "Linux build requires Linux." >&2; exit 3; }
    flutter build linux --release
    echo "Linux bundle: $APP/build/linux/x64/release/bundle/"
    ;;
  windows)
    [[ "$(uname -s)" == MINGW* || "$(uname -s)" == MSYS* || "$(uname -s)" == CYGWIN* ]] || { echo "Windows build requires Windows." >&2; exit 3; }
    flutter build windows --release
    echo "Windows bundle: $APP/build/windows/x64/runner/Release/"
    ;;
  macos)
    [[ "$(uname -s)" == "Darwin" ]] || { echo "macOS build requires macOS." >&2; exit 3; }
    flutter build macos --release
    echo "macOS bundle: $APP/build/macos/Build/Products/Release/"
    ;;
  all)
    echo "Build each target on its native runner: android, ios, linux, windows, macos."
    exit 4
    ;;
  *)
    echo "Usage: $0 {android|ios|linux|windows|macos}" >&2
    exit 1
    ;;
esac
