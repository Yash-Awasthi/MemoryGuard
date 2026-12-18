param(
    [string]$AdminEmail = "",
    [string]$AdminPassword = "",
    [int]$Port = 8080,
    [switch]$SeedDemo,
    [switch]$NoStart
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

function New-RandomSecret {
    $bytes = New-Object byte[] 48
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($bytes)
    $rng.Dispose()
    return [Convert]::ToBase64String($bytes)
}

# Compose interpolates $ in .env and trims spaces around values. Single quotes keep
# credentials literal for both Compose and the app; reject the one character they cannot hold.
function ConvertTo-EnvValue {
    param([string]$Name, [string]$Value)
    if ($Value.Contains("'")) {
        throw "$Name cannot contain a single quote; choose another password."
    }
    if ($Value -match '[\x00-\x1f\x7f]') {
        throw "$Name cannot contain control characters."
    }
    if ($Value -match '^\s|\s$') {
        throw "$Name cannot start or end with a space."
    }
    return "'$Value'"
}

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    throw "Docker is required. Install Docker Desktop or Docker Engine first."
}

docker compose version | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "Docker Compose v2 is required."
}

if (Test-Path ".env") {
    Write-Host "Using the existing .env file."
} else {
    $secret = New-RandomSecret
    if (-not $AdminEmail) {
        $AdminEmail = Read-Host "Administrator email [admin@memoryguard.local]"
        if (-not $AdminEmail) { $AdminEmail = "admin@memoryguard.local" }
    }
    if (-not $AdminPassword) {
        $secure = Read-Host "Administrator password (leave blank to generate)" -AsSecureString
        $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
        try {
            $AdminPassword = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
        } finally {
            [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        }
    }
    $generatedPassword = $false
    if (-not $AdminPassword) {
        $AdminPassword = New-RandomSecret
        $generatedPassword = $true
    }
    if ($AdminPassword.Length -lt 12) {
        throw "The administrator password must be at least 12 characters."
    }
    $envText = Get-Content ".env.example" -Raw
    $envText = $envText.Replace("__SECRET__", (ConvertTo-EnvValue "MEMORYGUARD_SECRET_KEY" $secret))
    $envText = $envText.Replace("__ADMIN_PASSWORD__", (ConvertTo-EnvValue "MEMORYGUARD_ADMIN_PASSWORD" $AdminPassword))
    $envText = $envText.Replace("MEMORYGUARD_ADMIN_EMAIL=admin@memoryguard.local", "MEMORYGUARD_ADMIN_EMAIL=$(ConvertTo-EnvValue "MEMORYGUARD_ADMIN_EMAIL" $AdminEmail)")
    $envText = $envText.Replace("MEMORYGUARD_PORT=8080", "MEMORYGUARD_PORT=$Port")
    if ($SeedDemo) {
        $envText = $envText.Replace("MEMORYGUARD_SEED_DEMO=false", "MEMORYGUARD_SEED_DEMO=true")
    }
    # Compose tolerates a BOM in a comment only by luck; write plain UTF-8.
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText((Join-Path (Get-Location) ".env"), $envText, $utf8)
    if (Select-String -Path ".env" -Pattern '__SECRET__|__ADMIN_PASSWORD__' -Quiet) {
        throw "The generated .env still contains placeholders. Check .env.example."
    }
    Write-Host "Created .env with a generated secret and administrator account."
    Write-Host "Administrator: $AdminEmail"
    if ($generatedPassword) {
        Write-Host "Password: $AdminPassword"
    }
}

if ($NoStart) {
    Write-Host "Skipping docker compose up because -NoStart was set."
    exit 0
}

docker compose up -d --build
if ($LASTEXITCODE -ne 0) {
    throw "docker compose up failed. Run 'docker compose logs memoryguard' for details."
}

Write-Host "Waiting for the health endpoint..."
$portLine = Select-String -Path ".env" -Pattern '^MEMORYGUARD_PORT=[''"]?(\d+)[''"]?' | Select-Object -Last 1
if ($portLine) {
    $Port = [int]$portLine.Matches[0].Groups[1].Value
}
$healthy = $false
for ($i = 0; $i -lt 90; $i++) {
    try {
        $response = Invoke-RestMethod -Uri "http://127.0.0.1:$Port/healthz" -TimeoutSec 2
        if ($response.status -eq "ok") { $healthy = $true; break }
    } catch {
    }
    Start-Sleep -Seconds 2
}
if (-not $healthy) {
    Write-Warning "The health endpoint did not become ready. Check 'docker compose logs memoryguard'."
} else {
    Write-Host ""
    Write-Host "MemoryGuard is running at http://localhost:$Port"
    Write-Host "Sign in with the administrator account from .env."
}
