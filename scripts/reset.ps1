param(
    [switch]$Yes,
    [switch]$NoStart,
    [switch]$Native,
    [switch]$Docker
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

if ($Native -and $Docker) {
    throw "Use either -Native or -Docker, not both."
}

if (-not $Yes) {
    Write-Host "This deletes every memory, tenant, API key, audit event and policy setting."
    Write-Host "Run with -Yes to confirm."
    exit 2
}

$database = "var/memoryguard.db"
$envLine = Select-String -Path ".env" -Pattern '^MEMORYGUARD_DATABASE_PATH=(.+)$' -ErrorAction SilentlyContinue | Select-Object -First 1
if ($envLine) { $database = $envLine.Matches[0].Groups[1].Value.Trim().Trim("'").Trim('"') }

$hasDocker = [bool](Get-Command docker -ErrorAction SilentlyContinue)
$localDatabase = Test-Path $database
$useDocker = if ($Docker) { $true } elseif ($Native) { $false } else { -not $localDatabase -and $hasDocker }

if ($useDocker) {
    docker compose down -v
    if ($LASTEXITCODE -ne 0) {
        throw "docker compose down failed."
    }
    if (-not $NoStart) {
        docker compose up -d
        if ($LASTEXITCODE -ne 0) {
            throw "docker compose up failed."
        }
        Write-Host "Reset complete. The administrator was recreated from .env."
    } else {
        Write-Host "Reset complete. Start the stack with 'docker compose up -d'."
    }
} else {
    foreach ($suffix in @("", "-wal", "-shm")) {
        $path = "$database$suffix"
        if (Test-Path $path) { Remove-Item $path -Force }
    }
    $keyDir = [System.IO.Path]::GetDirectoryName($database)
    if (-not $keyDir) { $keyDir = "." }
    $keyFile = Join-Path $keyDir "demo-api-keys.json"
    if (Test-Path $keyFile) { Remove-Item $keyFile -Force }
    Write-Host "Removed the local database at $database. Run 'memoryguard init' to recreate it."
}
