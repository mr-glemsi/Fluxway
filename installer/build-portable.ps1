$ErrorActionPreference = "Stop"

$cargoBin = Join-Path $env:USERPROFILE ".cargo\bin"
if ((Test-Path $cargoBin) -and ($env:PATH -notlike "*$cargoBin*")) {
    $env:PATH = "$cargoBin;$env:PATH"
}

$repoRoot = Split-Path -Parent $PSScriptRoot
$cargoToml = Join-Path $repoRoot "Cargo.toml"

$versionMatch = Select-String -Path $cargoToml -Pattern '^version\s*=\s*"([^"]+)"' | Select-Object -First 1
if (-not $versionMatch) {
    throw "Cargo.toml içinden sürüm okunamadı."
}
$version = $versionMatch.Matches[0].Groups[1].Value

Write-Host "Building Fluxway v$version (release)..."
Push-Location $repoRoot
try {
    cargo build --release
    if ($LASTEXITCODE -ne 0) {
        throw "cargo build --release başarısız oldu."
    }

    $exeSource = Join-Path $repoRoot "target\release\fluxway.exe"
    if (-not (Test-Path $exeSource)) {
        throw "Çıktı bulunamadı: $exeSource"
    }

    $distDir = Join-Path $repoRoot "dist"
    $stagingDir = Join-Path $env:TEMP ("fluxway-portable-stage-" + [Guid]::NewGuid().ToString("N"))
    $zipPath = Join-Path $distDir "Fluxway-Portable-v$version-win64.zip"

    New-Item -ItemType Directory -Force -Path $distDir | Out-Null
    New-Item -ItemType Directory -Force -Path $stagingDir | Out-Null

    try {
        Copy-Item -Path $exeSource -Destination (Join-Path $stagingDir "Fluxway.exe") -Force
        Set-Content -Path (Join-Path $stagingDir "portable.flag") -Value "portable" -Encoding ASCII

        if (Test-Path $zipPath) {
            Remove-Item -Path $zipPath -Force
        }
        Compress-Archive -Path (Join-Path $stagingDir "*") -DestinationPath $zipPath -CompressionLevel Optimal
        Write-Host "Portable paket hazır: $zipPath"
    } finally {
        if (Test-Path $stagingDir) {
            Remove-Item -Path $stagingDir -Recurse -Force
        }
    }
} finally {
    Pop-Location
}
