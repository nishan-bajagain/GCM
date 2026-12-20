# GamingZone Manager — Workspace Verification Script
# Usage: .\scripts\check.ps1 [-Offline]

param(
    [switch]$Offline
)

$ErrorActionPreference = "Stop"

$offlineFlag = if ($Offline) { @("--offline") } else { @() }

Write-Host "==> Checking formatting (cargo fmt --check)..." -ForegroundColor Cyan
cargo fmt --all -- --check
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "==> Running Clippy (cargo clippy -- -D warnings)..." -ForegroundColor Cyan
cargo clippy --workspace --all-targets @offlineFlag -- -D warnings
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$hasNextest = Get-Command cargo-nextest -ErrorAction SilentlyContinue
if ($hasNextest) {
    Write-Host "==> Running tests with cargo nextest..." -ForegroundColor Cyan
    cargo nextest run --workspace @offlineFlag
} else {
    Write-Host "==> cargo-nextest not found; falling back to cargo test --workspace..." -ForegroundColor Yellow
    cargo test --workspace @offlineFlag
}
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$hasDeny = Get-Command cargo-deny -ErrorAction SilentlyContinue
if ($hasDeny) {
    Write-Host "==> Running cargo deny check..." -ForegroundColor Cyan
    cargo deny check @offlineFlag
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

$hasAudit = Get-Command cargo-audit -ErrorAction SilentlyContinue
if ($hasAudit) {
    Write-Host "==> Running cargo audit..." -ForegroundColor Cyan
    cargo audit
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

Write-Host "==> All checks passed!" -ForegroundColor Green
