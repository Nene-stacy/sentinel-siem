# apply.ps1 — apply a SEER update zip and rebuild.
#
# Usage (from the repo root, the folder with docker-compose.yml):
#   .\apply.ps1                      # uses the newest seer-*.zip in this folder
#   .\apply.ps1 seer-efficiency.zip  # or name the zip explicitly
#
# It unpacks the zip over the repo (overwriting the changed files), rebuilds
# the containers, and waits for them to come up. Safe to re-run.

param(
    [string]$Zip = ""
)

$ErrorActionPreference = "Stop"

# Must be run from the repo root.
if (-not (Test-Path ".\docker-compose.yml") -and -not (Test-Path ".\compose.yml")) {
    Write-Error "Run this from the SEER repo root (the folder that has docker-compose.yml)."
}

# Pick the zip: the one named, else the newest seer-*.zip here.
if (-not $Zip) {
    $latest = Get-ChildItem -Path . -Filter "seer-*.zip" |
              Sort-Object LastWriteTime -Descending |
              Select-Object -First 1
    if (-not $latest) {
        Write-Error "No seer-*.zip found in this folder. Put the update zip here, or pass its name."
    }
    $Zip = $latest.Name
}

if (-not (Test-Path $Zip)) {
    Write-Error "Zip not found: $Zip"
}

Write-Host "==> Applying $Zip" -ForegroundColor Cyan
Expand-Archive -Force -Path $Zip -DestinationPath .

Write-Host "==> Rebuilding and restarting containers" -ForegroundColor Cyan
docker compose up -d --build

Write-Host "==> Containers:" -ForegroundColor Cyan
docker compose ps

Write-Host "`nDone. $Zip applied and services rebuilt." -ForegroundColor Green
