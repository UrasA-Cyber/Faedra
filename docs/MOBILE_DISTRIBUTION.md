# Mobile distribution notes

Faedra's Flutter client is intended for direct distribution rather than mandatory App Store / Play Store publication.

## Android APK

A signed APK can be distributed directly. Build a release APK with Flutter on a machine with Android SDK installed:

```bash
cd apps/faedra_app
flutter pub get
flutter analyze
flutter test
flutter build apk --release
```

Output: `build/app/outputs/flutter-apk/app-release.apk`.

Create and protect a release keystore; do not distribute a debug APK as a production release. Users must explicitly allow installation from the source used to deliver the APK.

## iOS IPA

An IPA can be built only on macOS with Xcode and the required signing/provisioning configuration:

```bash
cd apps/faedra_app
flutter pub get
flutter analyze
flutter test
flutter build ipa --release
```

Direct installation is subject to Apple's signing, provisioning and device-trust rules. A free Personal Team may be used for limited personal testing, but it is not an unrestricted public distribution channel and provisioning expires. A paid App Store membership is not required merely to compile Flutter source, but is required for App Store distribution and some managed distribution paths.

## Network connection

The mobile app must not connect to a public, unauthenticated API. For LAN testing, bind the API only on a trusted private network and configure a token; for remote access use a VPN or TLS reverse proxy. Do not embed a shared production API token in a public APK/IPA.

## Current release status

The repository includes Flutter source and build instructions. This source release does not include a signed APK or IPA. Build and real-device installation remain release gates.
