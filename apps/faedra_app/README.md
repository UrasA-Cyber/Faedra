# Faedra Pro Mobile & Desktop Client

Flutter client for the Faedra Python API. The Python engine remains the source of truth for scan execution, scope enforcement, evidence classification and reporting.

## Run locally

```bash
flutter pub get
flutter run
```

## Build Android APK

```bash
flutter build apk --release
```

The release APK is written to `build/app/outputs/flutter-apk/app-release.apk`. For external distribution, configure a dedicated release signing key; never publish a debug build as the public release.

## Build iOS IPA

Requires macOS, Xcode and Flutter:

```bash
flutter build ipa --release
```

Select a valid Team and signing configuration in Xcode. A free Personal Team is suitable for limited personal-device testing only; provisioning must be renewed periodically. It is not a public, permanent distribution channel.

## Connect to the Python engine

- Desktop on the same computer: `http://127.0.0.1:8765`.
- A phone cannot use the computer's `127.0.0.1`. Enter the computer's reachable LAN/VPN address.
- For a phone connection, configure `FAEDRA_API_TOKEN`, use a trusted TLS reverse proxy, and connect using HTTPS. Do not expose the development API directly to the internet.
- The API rejects scan submissions without explicit authorization confirmation and an allowlist.

## UI capabilities

- API health and connection state
- Module inventory
- Authorized scan submission
- Safe-mode profile selection
- Scope allowlist entry
- Scan history and scan details
- Evidence-backed findings display

Flutter SDK and native platform toolchains are required to compile or device-test this source. See `../../docs/DISTRIBUTION.md`.
