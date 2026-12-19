[CmdletBinding()]
param(
    [string]$HorizonTag = "nightly",
    [string]$NightlyToolchain = "nightly-2026-12-17",
    [string]$OutDir = "dist"
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$WorkDir = Join-Path $RepoRoot "work"
$OutPath = if ([System.IO.Path]::IsPathRooted($OutDir)) { $OutDir } else { Join-Path $RepoRoot $OutDir }
New-Item -ItemType Directory -Force -Path $WorkDir, $OutPath | Out-Null

$YyThunksVersion = "v1.2.3"
$YyThunksUrl = "https://github.com/Chuyu-Team/YY-Thunks/releases/download/$YyThunksVersion/YY-Thunks-Objs.zip"
$YyThunksSha256 = "4dc68ec8784e0afed7284e4393aec672873608161c3a5ae52faf618875d95b81"

Write-Host "=== horizon-win7 builder (upstream tag: $HorizonTag) ===" -ForegroundColor Cyan

# 1. Fetch upstream release metadata
$Headers = @{ "Accept" = "application/vnd.github+json"; "User-Agent" = "horizon-win7-builder" }
if ($env:GITHUB_TOKEN) {
    $Headers["Authorization"] = "Bearer $($env:GITHUB_TOKEN)"
}
$Release = Invoke-RestMethod -Uri "https://api.github.com/repos/horizon-rust/horizon/releases/tags/$HorizonTag" -Headers $Headers
$SrcAsset = $Release.assets | Where-Object { $_.name -eq "horizon-source.tar.gz" } | Select-Object -First 1
$WinAsset = $Release.assets | Where-Object { $_.name -eq "horizon-windows-x64.zip" } | Select-Object -First 1
$SumsAsset = $Release.assets | Where-Object { $_.name -eq "SHA256SUMS" } | Select-Object -First 1
if (-not $SrcAsset -or -not $WinAsset) {
    throw "Upstream release '$HorizonTag' is missing horizon-source.tar.gz or horizon-windows-x64.zip"
}
Write-Host "Upstream release: $($Release.name) ($($Release.published_at))"

# 2. Download & verify YY-Thunks v1.2.3
$YyZip = Join-Path $WorkDir "YY-Thunks-Objs.zip"
$YyDir = Join-Path $WorkDir "yy-thunks"
if (-not (Test-Path $YyZip)) {
    Invoke-WebRequest -Uri $YyThunksUrl -OutFile $YyZip -UseBasicParsing
}
$YyHash = (Get-FileHash -Path $YyZip -Algorithm SHA256).Hash.ToLowerInvariant()
if ($YyHash -ne $YyThunksSha256) {
    throw "YY-Thunks SHA-256 mismatch: expected $YyThunksSha256, got $YyHash"
}
if (-not (Test-Path $YyDir)) {
    Expand-Archive -Path $YyZip -DestinationPath $YyDir -Force
}
$YyObj = Get-ChildItem -Path $YyDir -Recurse -Filter "YY_Thunks_for_Win7.obj" |
    Where-Object { $_.FullName -match "[\\/]x64[\\/]" } | Select-Object -First 1
if (-not $YyObj) {
    throw "x64 YY_Thunks_for_Win7.obj not found"
}

# 3. Download upstream source, binary bundle, and SHA256SUMS
$SrcTar = Join-Path $WorkDir "horizon-source.tar.gz"
$WinZip = Join-Path $WorkDir "horizon-windows-x64.zip"
$SumsTxt = if ($SumsAsset) { (Invoke-WebRequest -Uri $SumsAsset.browser_download_url -UseBasicParsing).Content } else { "" }

Invoke-WebRequest -Uri $SrcAsset.browser_download_url -OutFile $SrcTar -UseBasicParsing
Invoke-WebRequest -Uri $WinAsset.browser_download_url -OutFile $WinZip -UseBasicParsing

foreach ($pair in @(@("horizon-source.tar.gz", $SrcTar), @("horizon-windows-x64.zip", $WinZip))) {
    $name = $pair[0]; $path = $pair[1]
    if ($SumsTxt -match "(?m)^([0-9a-fA-F]{64})\s+\*?$([regex]::Escape($name))\s*$") {
        $expected = $matches[1].ToLowerInvariant()
        $actual = (Get-FileHash -Path $path -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -ne $expected) {
            throw "SHA-256 mismatch for ${name}: expected $expected, got $actual"
        }
        Write-Host "Verified $name SHA-256: $actual"
    }
}

# 4. Extract source and upstream Windows bundle
$SrcDir = Join-Path $WorkDir "src"
$BundleDir = Join-Path $WorkDir "bundle"
if (Test-Path $SrcDir) { Remove-Item -Recurse -Force $SrcDir }
if (Test-Path $BundleDir) { Remove-Item -Recurse -Force $BundleDir }
New-Item -ItemType Directory -Force -Path $SrcDir, $BundleDir | Out-Null

& tar -xzf $SrcTar -C $SrcDir
if ($LASTEXITCODE -ne 0) { throw "Failed to extract horizon-source.tar.gz" }
Expand-Archive -Path $WinZip -DestinationPath $BundleDir -Force

$CargoToml = Get-ChildItem -Path $SrcDir -Recurse -Depth 2 -Filter "Cargo.toml" |
    Where-Object { (Get-Content $_.FullName -Raw) -match "\[workspace\]" } | Select-Object -First 1
if (-not $CargoToml) { throw "Workspace Cargo.toml not found in extracted source" }
$WorkspaceRoot = $CargoToml.Directory.FullName
Write-Host "Workspace root: $WorkspaceRoot"

$PatchDir = Join-Path $WorkDir "win7-patches"
Push-Location $WorkspaceRoot
try {
    & rustup run $NightlyToolchain cargo fetch --target x86_64-pc-windows-msvc
    if ($LASTEXITCODE -ne 0) { throw "cargo fetch failed" }

    & python (Join-Path $PSScriptRoot "prepare_win7_patches.py") `
        --manifest-dir $WorkspaceRoot `
        --yy-thunks-obj $YyObj.FullName `
        --out-dir $PatchDir
    if ($LASTEXITCODE -ne 0) { throw "prepare_win7_patches.py failed" }

    $CfgFile = Join-Path $PatchDir "cargo-win7.toml"
    Write-Host "Building horizon-prepare (x86_64-win7-windows-msvc)..." -ForegroundColor Cyan
    & rustup run $NightlyToolchain cargo build `
        --release `
        -p horizon-prepare `
        --bin horizon-prepare `
        --target x86_64-win7-windows-msvc `
        -Z build-std=std,panic_abort `
        --config $CfgFile
    if ($LASTEXITCODE -ne 0) { throw "horizon-prepare Win7 build failed" }

    Write-Host "Building horizon-client (horizon-game, x86_64-win7-windows-msvc, no controllers/WinRT)..." -ForegroundColor Cyan
    & rustup run $NightlyToolchain cargo build `
        --release `
        -p horizon-game `
        --bin horizon-client `
        --no-default-features `
        --features audio,horizon-extras,horizon-client/client-lib-default `
        --target x86_64-win7-windows-msvc `
        -Z build-std=std,panic_abort `
        --config $CfgFile
    if ($LASTEXITCODE -ne 0) { throw "horizon-client Win7 build failed" }
} finally {
    Pop-Location
}

# 5. Gate BOTH executables through verify_win7_pe.py
$PrepExe = Join-Path $WorkspaceRoot "target\x86_64-win7-windows-msvc\release\horizon-prepare.exe"
$ClientExe = Join-Path $WorkspaceRoot "target\x86_64-win7-windows-msvc\release\horizon-client.exe"
if (-not (Test-Path $PrepExe) -or -not (Test-Path $ClientExe)) {
    throw "Built executables missing under target\x86_64-win7-windows-msvc\release"
}

$PeScript = Join-Path $PSScriptRoot "verify_win7_pe.py"
& python $PeScript $PrepExe --verbose
if ($LASTEXITCODE -ne 0) { throw "PE verification FAILED for horizon-prepare.exe" }
& python $PeScript $ClientExe --verbose
if ($LASTEXITCODE -ne 0) { throw "PE verification FAILED for horizon-client.exe" }

# 6. Replace binaries in upstream bundle directory to preserve research-lock.json and required files
$TargetPrep = Get-ChildItem -Path $BundleDir -Recurse -Filter "horizon-prepare.exe" | Select-Object -First 1
$TargetClient = Get-ChildItem -Path $BundleDir -Recurse -Filter "horizon-client.exe" | Select-Object -First 1
if (-not $TargetPrep -or -not $TargetClient) {
    throw "Could not find horizon-prepare.exe / horizon-client.exe inside extracted upstream zip"
}
Copy-Item -Force $PrepExe $TargetPrep.FullName
Copy-Item -Force $ClientExe $TargetClient.FullName

$OutZip = Join-Path $OutPath "horizon-windows-x64-win7.zip"
if (Test-Path $OutZip) { Remove-Item -Force $OutZip }
Compress-Archive -Path (Join-Path $BundleDir "*") -DestinationPath $OutZip -Force

$ZipHash = (Get-FileHash -Path $OutZip -Algorithm SHA256).Hash.ToLowerInvariant()
Set-Content -Path (Join-Path $OutPath "SHA256SUMS") -Value "$ZipHash  horizon-windows-x64-win7.zip" -Encoding Ascii
@{
    tag = $Release.tag_name
    name = $Release.name
    published_at = $Release.published_at
    sha256 = $ZipHash
} | ConvertTo-Json | Set-Content -Path (Join-Path $OutPath "release-meta.json") -Encoding UTF8

Write-Host "=== Emitted $OutZip ($ZipHash) ===" -ForegroundColor Green
