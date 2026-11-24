# Builds the NetWarden Android app (APK) with the toolchain in ..\tools (see setup-toolchain.ps1).
#   powershell -ExecutionPolicy Bypass -File mobile\build-android.ps1
# Output: ..\dist\NetWarden-android.apk  (install it on a phone: copy it over and open it,
#         or with USB debugging: tools\android-sdk\platform-tools\adb install -r dist\NetWarden-android.apk)
param([switch]$Debug)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$t = Join-Path $root "tools"
if (-not (Test-Path "$t\flutter\bin\flutter.bat")) {
    Write-Host "Toolchain missing - running setup-toolchain.ps1 first" -ForegroundColor Yellow
    & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot "setup-toolchain.ps1")
}
$env:JAVA_HOME = (Get-ChildItem $t -Directory -Filter "jdk-17*" | Select-Object -First 1).FullName
$env:ANDROID_HOME = "$t\android-sdk"
$env:ANDROID_SDK_ROOT = "$t\android-sdk"
$env:GRADLE_USER_HOME = "$t\gradle-home"
$env:PUB_CACHE = "$t\pub-cache"
$env:FLUTTER_SUPPRESS_ANALYTICS = "true"
$flutter = "$t\flutter\bin\flutter.bat"

Push-Location $PSScriptRoot
try {
    & $flutter pub get
    if ($LASTEXITCODE -ne 0) { throw "flutter pub get failed" }
    $mode = if ($Debug) { "--debug" } else { "--release" }
    & $flutter build apk $mode
    if ($LASTEXITCODE -ne 0) { throw "flutter build failed" }
    $name = if ($Debug) { "app-debug.apk" } else { "app-release.apk" }
    $apk = Join-Path $PSScriptRoot "build\app\outputs\flutter-apk\$name"
    $dist = Join-Path $root "dist"
    New-Item -ItemType Directory -Force -Path $dist | Out-Null
    Copy-Item $apk (Join-Path $dist "NetWarden-android.apk") -Force
    Write-Host ""
    Write-Host "Built: $dist\NetWarden-android.apk" -ForegroundColor Green
} finally {
    Pop-Location
}
