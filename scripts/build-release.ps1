param(
    [string]$Version = "v6.1.0",
    [switch]$SkipBuild
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$DistRoot = Join-Path $RepoRoot "dist"
$OutExe   = Join-Path $DistRoot "iPhone-Link-$Version.exe"

Push-Location $RepoRoot
try {
    if (-not $SkipBuild) {
        Write-Host "[1/3] Checking workspace (zero-warning gate)..." -ForegroundColor Cyan
        cargo check --workspace
        if ($LASTEXITCODE -ne 0) { throw "cargo check failed" }

        Write-Host "[2/3] Building virtual camera DLL first (embedded into desktop EXE)..." -ForegroundColor Cyan
        cargo build --release -p iphone-link-vcam
        if ($LASTEXITCODE -ne 0) { throw "cargo build -p iphone-link-vcam failed" }

        Write-Host "[3/3] Building standalone single-file desktop EXE..." -ForegroundColor Cyan
        cargo build --release -p iphone-link-desktop
        if ($LASTEXITCODE -ne 0) { throw "cargo build -p iphone-link-desktop failed" }
    }

    $ExeSrc = Join-Path $RepoRoot "target\release\iphone-link.exe"
    if (-not (Test-Path $ExeSrc)) { throw "Missing release binary: $ExeSrc" }

    New-Item -ItemType Directory -Force -Path $DistRoot | Out-Null
    Copy-Item -Force $ExeSrc $OutExe

    $ExeHash = (Get-FileHash $OutExe -Algorithm SHA256).Hash
    $ChecksumsPath = Join-Path $DistRoot "SHA256SUMS-$Version.txt"
    "$ExeHash  iPhone-Link-$Version.exe" | Set-Content -Path $ChecksumsPath -Encoding ASCII

    Write-Host "Standalone release ready:" -ForegroundColor Green
    Write-Host "  EXE:       $OutExe"
    Write-Host "  Checksums: $ChecksumsPath"
}
finally {
    Pop-Location
}
