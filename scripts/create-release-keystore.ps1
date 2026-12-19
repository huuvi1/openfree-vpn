param(
    [string]$KeystorePath = "android-app\upload-keystore.jks",
    [string]$Alias = "upload",
    [string]$DName = "CN=OpenFreeVPN, OU=Mobile, O=OpenFreeVPN, L=HoChiMinh, ST=SG, C=VN"
)

$ErrorActionPreference = "Stop"

$Keytool = "C:\Users\huuvi\AndroidTools\jdk-17\jdk-17.0.21.1+2\bin\keytool.exe"
if (-not (Test-Path $Keytool)) {
    $cmd = Get-Command keytool -ErrorAction SilentlyContinue
    if ($cmd) { $Keytool = $cmd.Source } else { throw "keytool not found. Install JDK 17 first." }
}

if (Test-Path $KeystorePath) {
    throw "Keystore already exists at $KeystorePath. Refusing to overwrite!"
}

$StorePass = Read-Host "Enter NEW keystore password (min 6 chars)" -AsSecureString
$Bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($StorePass)
$PlainPass = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($Bstr)
[System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($Bstr)

if ($PlainPass.Length -lt 6) {
    throw "Password must be at least 6 characters."
}

$AbsKeystore = (Resolve-Path (Split-Path -Parent $KeystorePath)).Path + "\" + (Split-Path -Leaf $KeystorePath)

& $Keytool -genkeypair -v `
    -keystore $AbsKeystore `
    -keyalg RSA -keysize 4096 -validity 10000 `
    -alias $Alias `
    -storepass $PlainPass -keypass $PlainPass `
    -dname $DName

$PropsPath = "android-app\keystore.properties"
@"
storeFile=$($AbsKeystore -replace '\\','/')
storePassword=$PlainPass
keyAlias=$Alias
keyPassword=$PlainPass
"@ | Set-Content -Path $PropsPath -Encoding UTF8

Write-Host ""
Write-Host "Created upload keystore: $AbsKeystore"
Write-Host "Created signing config:  $PropsPath (gitignored!)"
Write-Host "IMPORTANT: Back up BOTH files offline and NEVER commit them to Git."
Write-Host "Now run: gradle bundleRelease inside android-app/ to produce a Play-Store-ready signed .aab."
