# GamingZone Manager — Offline Vendoring Helper
# Run this on a connected build machine to populate .\vendor and enable offline builds.

$ErrorActionPreference = "Stop"

Write-Host "==> Vendoring all workspace dependencies into .\vendor..." -ForegroundColor Cyan
cargo vendor --locked vendor
if ($LASTEXITCODE -ne 0) {
    Write-Host "cargo vendor --locked failed; generating lockfile first..." -ForegroundColor Yellow
    cargo generate-lockfile
    cargo vendor vendor
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

if (-not (Test-Path ".cargo")) {
    New-Item -ItemType Directory -Path ".cargo" | Out-Null
}

$configToml = @"
[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "vendor"

[net]
offline = true
"@

Set-Content -Path ".cargo\config.toml" -Value $configToml -Encoding UTF8
Write-Host "==> Offline vendoring complete! Test with: .\scripts\check.ps1 -Offline" -ForegroundColor Green
