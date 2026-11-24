# Downloads everything needed to build the NetWarden Android app into ..\tools (kept out of git):
#   Flutter (stable), Eclipse Temurin JDK 17, Android command-line tools + SDK packages.
# Safe to re-run: finished parts are skipped.
#   powershell -ExecutionPolicy Bypass -File mobile\setup-toolchain.ps1
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$Tools = Join-Path (Split-Path -Parent $PSScriptRoot) "tools"
New-Item -ItemType Directory -Force -Path $Tools | Out-Null
$dl = Join-Path $Tools "_downloads"
New-Item -ItemType Directory -Force -Path $dl | Out-Null

function Get-File($url, $dest) {
    if (Test-Path $dest) { return }
    Write-Host "Downloading $url"
    $tmp = "$dest.part"
    & curl.exe -L --fail --retry 3 -o $tmp $url
    if ($LASTEXITCODE -ne 0) { throw "download failed: $url" }
    Move-Item $tmp $dest -Force
}
function Expand-To($zip, $dest) {
    Write-Host "Unpacking $(Split-Path -Leaf $zip)"
    & tar.exe -xf $zip -C $dest
    if ($LASTEXITCODE -ne 0) { throw "unpack failed: $zip" }
}

# ---------------------------------------------------------------- Flutter
$flutter = Join-Path $Tools "flutter\bin\flutter.bat"
if (-not (Test-Path $flutter)) {
    $j = Invoke-RestMethod https://storage.googleapis.com/flutter_infra_release/releases/releases_windows.json
    $rel = $j.releases | Where-Object hash -eq $j.current_release.stable | Select-Object -First 1
    $zip = Join-Path $dl (Split-Path -Leaf $rel.archive)
    Get-File "$($j.base_url)/$($rel.archive)" $zip
    $hash = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLower()
    if ($hash -ne $rel.sha256.ToLower()) { Remove-Item $zip; throw "Flutter checksum mismatch" }
    Expand-To $zip $Tools
}
Write-Host "Flutter: ok"

# ---------------------------------------------------------------- JDK 17
$jdk = Get-ChildItem $Tools -Directory -Filter "jdk-17*" -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $jdk) {
    $zip = Join-Path $dl "temurin17.zip"
    Get-File "https://api.adoptium.net/v3/binary/latest/17/ga/windows/x64/jdk/hotspot/normal/eclipse" $zip
    Expand-To $zip $Tools
    $jdk = Get-ChildItem $Tools -Directory -Filter "jdk-17*" | Select-Object -First 1
}
$env:JAVA_HOME = $jdk.FullName
Write-Host "JDK: $($jdk.FullName)"

# ---------------------------------------------------------------- Android SDK
$sdk = Join-Path $Tools "android-sdk"
$sdkmanager = Join-Path $sdk "cmdline-tools\latest\bin\sdkmanager.bat"
if (-not (Test-Path $sdkmanager)) {
    $x = [xml](Invoke-WebRequest https://dl.google.com/android/repository/repository2-3.xml -UseBasicParsing).Content
    $file = $x.'sdk-repository'.remotePackage | Where-Object { $_.path -eq 'cmdline-tools;latest' } |
        ForEach-Object { $_.archives.archive | Where-Object { $_.'host-os' -eq 'windows' } | ForEach-Object { $_.complete.url } } |
        Select-Object -First 1
    $zip = Join-Path $dl $file
    Get-File "https://dl.google.com/android/repository/$file" $zip
    $tmp = Join-Path $sdk "_ct"
    New-Item -ItemType Directory -Force -Path $tmp | Out-Null
    Expand-To $zip $tmp
    New-Item -ItemType Directory -Force -Path (Join-Path $sdk "cmdline-tools") | Out-Null
    # robocopy instead of Move-Item: freshly unpacked files are often briefly locked by antivirus scans
    $null = & robocopy (Join-Path $tmp "cmdline-tools") (Join-Path $sdk "cmdline-tools\latest") /E /MOVE /R:10 /W:2 /NFL /NDL /NJH /NJS /NP
    if ($LASTEXITCODE -ge 8) { throw "could not move cmdline-tools (robocopy $LASTEXITCODE)" }
    Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
$env:ANDROID_HOME = $sdk
$env:ANDROID_SDK_ROOT = $sdk
Write-Host "Installing Android SDK packages"
$androidCli = Join-Path $sdk "cmdline-tools\latest\bin\android.exe"
if (Test-Path $androidCli) {
    # newer command-line tools: 'android sdk install' (sdkmanager is only a shim, and batch files split on ';')
    # NDK: the version Flutter's Android template asks for (Gradle can't auto-install it through the shim)
    & $androidCli --sdk=$sdk sdk install "platform-tools" "platforms/android-36" "build-tools/36.0.0" "ndk/28.2.13676358"
} else {
    $yes = ("y`n" * 40)
    $yes | & $sdkmanager --sdk_root=$sdk --licenses | Out-Null
    & $sdkmanager --sdk_root=$sdk "platform-tools" '"platforms;android-36"' '"build-tools;36.0.0"' '"ndk;28.2.13676358"'
}
if ($LASTEXITCODE -ne 0) { throw "installing SDK packages failed" }

# ---------------------------------------------------------------- Flutter config
& $flutter config --android-sdk $sdk --jdk-dir $jdk.FullName --no-analytics | Out-Host
& $flutter --disable-analytics | Out-Null
& $flutter precache --android | Out-Host
& $flutter doctor -v | Out-Host
Write-Host ""
Write-Host "Toolchain ready in $Tools" -ForegroundColor Green
