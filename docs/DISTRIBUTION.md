# Faedra Pro distribution guide

**Product:** Faedra Pro 5.0.0
**Maintainer:** Uras AKAS | urasakas.com

## Android — direct APK

No Google Play account is required to share an APK directly. Build on a machine with Flutter and Android SDK:

```bash
./scripts/build_flutter.sh android
```

Output: `apps/faedra_app/build/app/outputs/flutter-apk/app-release.apk`.

For a public release, configure a dedicated Android release keystore and keep its passwords and `key.properties` out of Git. Do not publish a debug-signed APK as the final public release. Users install the APK after enabling installation from the source they use. Publish the SHA-256 checksum beside the APK.

## iPhone — IPA without App Store

An IPA is a package, not a bypass for Apple's signing requirements. Build on macOS with Xcode and Flutter:

```bash
./scripts/build_flutter.sh ios
```

For free personal-device testing, sign in to Xcode with a free Apple Account and select the Personal Team. Apple's current documentation says Personal Team app IDs, registered devices and provisioning profiles expire after 7 days; a maximum of 3 apps can be installed per device and up to 3 devices can be registered. Re-provision and reinstall periodically. This is not an unlimited public distribution mechanism.

For Ad Hoc distribution to registered devices, Apple requires the applicable paid Developer Program membership and registered device provisioning. Do not use enterprise certificates or third-party signing services to evade Apple's program rules.

## Desktop

### Local desktop console

```bash
python faedra.py desktop
```

This opens the responsive Faedra desktop console in the default browser. The service binds to loopback by default. It is not a signed native `.exe`, `.dmg`, or AppImage installer.

### Native Flutter desktop builds

```bash
./scripts/build_flutter.sh linux    # on Linux
./scripts/build_flutter.sh windows  # on Windows
./scripts/build_flutter.sh macos    # on macOS
```

Build each operating system on its native runner. macOS distribution outside the Mac App Store may still trigger Gatekeeper; signing and notarization improve trust and require Apple tooling/credentials.

## Mobile-to-desktop connection

The mobile app is a client; the Python engine runs on a desktop/server. Do not expose the Faedra API directly to the public internet. For LAN/VPN use, configure a strong `FAEDRA_API_TOKEN`, bind only to a trusted interface, and place a TLS reverse proxy in front of it. Prefer HTTPS from mobile clients. `127.0.0.1` on a phone means the phone itself, not the computer.

## Release validation

Before publishing a binary:

- Build on the native operating system with the current supported Flutter SDK.
- Run `flutter analyze` and `flutter test`.
- Test API connection, authorization gate, scope rejection, scan history and detail views on real devices.
- Verify the Android release signature and publish its SHA-256 checksum.
- Verify iOS signing/provisioning and install on each intended device.
- Run an authorized lab scan and manually validate findings; no scanner can guarantee zero false positives.
