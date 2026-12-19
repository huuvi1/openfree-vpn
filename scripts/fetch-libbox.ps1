$ErrorActionPreference = "Stop"

$DestDir = "android-app\app\libs"
New-Item -ItemType Directory -Force -Path $DestDir | Out-Null

Write-Host "Checking latest SagerNet/sing-box release for libbox.aar..."
$Release = Invoke-RestMethod -Uri "https://api.github.com/repos/SagerNet/sing-box/releases/latest" -Headers @{ "User-Agent" = "OpenFreeVPN-Script" }
$Asset = $Release.assets | Where-Object { $_.name -like "*libbox*.aar" } | Select-Object -First 1

if (-not $Asset) {
    Write-Warning "No standalone libbox.aar asset found in latest sing-box release."
    Write-Host "Download libbox.aar manually (from SagerNet/sing-box-for-android releases or gomobile build) and save it to: $DestDir\libbox.aar"
    exit 1
}

$OutFile = Join-Path $DestDir "libbox.aar"
Write-Host "Downloading $($Asset.browser_download_url) -> $OutFile"
Invoke-WebRequest -Uri $Asset.browser_download_url -OutFile $OutFile
Write-Host "Done: $OutFile"
