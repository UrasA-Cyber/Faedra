param([ValidateSet('android','windows')][string]$Target = 'android')
$ErrorActionPreference = 'Stop'
if (-not (Get-Command flutter -ErrorAction SilentlyContinue)) { throw 'Flutter SDK is required.' }
$App = Join-Path (Split-Path $PSScriptRoot -Parent) 'apps/faedra_app'
Set-Location $App
flutter doctor -v
flutter create --project-name faedra_app --platforms=android,ios,linux,windows,macos .
flutter pub get
if ($Target -eq 'android') {
  flutter build apk --release
  Write-Host "APK: $App/build/app/outputs/flutter-apk/app-release.apk"
} else {
  flutter build windows --release
  Write-Host "Windows bundle: $App/build/windows/x64/runner/Release/"
}
