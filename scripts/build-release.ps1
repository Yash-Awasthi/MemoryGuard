param(
    [string]$Version = "1.0.0",
    [switch]$SkipChecksums
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$release = Join-Path $root "release"
New-Item -ItemType Directory -Force -Path $release | Out-Null
$staging = Join-Path $release "staging"
if (Test-Path $staging) { Remove-Item $staging -Recurse -Force }
New-Item -ItemType Directory -Force -Path $staging | Out-Null

$sourceStage = Join-Path $staging "memoryguard-$Version"
New-Item -ItemType Directory -Force -Path $sourceStage | Out-Null

$include = @(
    "src",
    "tests",
    "scripts",
    "docs",
    "examples",
    "Dockerfile",
    "docker-compose.yml",
    ".env.example",
    ".dockerignore",
    ".gitignore",
    "pyproject.toml",
    "README.md",
    "CHANGELOG.md"
)
foreach ($item in $include) {
    if (Test-Path $item) {
        Copy-Item $item -Destination $sourceStage -Recurse -Force
    }
}
Get-ChildItem -Path $sourceStage -Recurse -Directory -Filter "__pycache__" | Remove-Item -Recurse -Force
Get-ChildItem -Path $sourceStage -Recurse -Directory -Filter "*.egg-info" | Remove-Item -Recurse -Force
Get-ChildItem -Path $sourceStage -Recurse -File -Include "*.pyc" | Remove-Item -Force

$sourceZip = Join-Path $release "memoryguard-$Version-source.zip"
if (Test-Path $sourceZip) { Remove-Item $sourceZip -Force }
Compress-Archive -Path (Join-Path $sourceStage "*") -DestinationPath $sourceZip -CompressionLevel Optimal
# Flat layout: pyproject.toml at the zip root so 'pip install ./memoryguard-<version>-source.zip' works.

$dockerStage = Join-Path $staging "memoryguard-$Version-docker"
New-Item -ItemType Directory -Force -Path $dockerStage | Out-Null
foreach ($item in @("src", "tests", "scripts", "docs", "examples", "Dockerfile", "docker-compose.yml", ".env.example", ".dockerignore", "pyproject.toml", "README.md", "CHANGELOG.md")) {
    if (Test-Path $item) {
        Copy-Item $item -Destination $dockerStage -Recurse -Force
    }
}
Get-ChildItem -Path $dockerStage -Recurse -Directory -Filter "__pycache__" | Remove-Item -Recurse -Force
Get-ChildItem -Path $dockerStage -Recurse -Directory -Filter "*.egg-info" | Remove-Item -Recurse -Force
Get-ChildItem -Path $dockerStage -Recurse -File -Include "*.pyc" | Remove-Item -Force
$dockerZip = Join-Path $release "memoryguard-$Version-docker.zip"
if (Test-Path $dockerZip) { Remove-Item $dockerZip -Force }
Compress-Archive -Path (Join-Path $dockerStage "*") -DestinationPath $dockerZip -CompressionLevel Optimal

if (Test-Path "var\attack-report.json") {
    Copy-Item "var\attack-report.json" (Join-Path $release "attack-report.json") -Force
}

Remove-Item $staging -Recurse -Force

if (-not $SkipChecksums) {
    $files = @(
        "memoryguard-$Version-source.zip",
        "memoryguard-$Version-docker.zip",
        "attack-report.json"
    )
    $lines = foreach ($name in $files) {
        $path = Join-Path $release $name
        if (Test-Path $path) {
            $hash = (Get-FileHash $path -Algorithm SHA256).Hash.ToLower()
            "$hash  $name"
        }
    }
    # LF line endings so sha256sum -c works on Linux and macOS.
    $content = ($lines -join "`n") + "`n"
    [System.IO.File]::WriteAllText(
        (Join-Path $release "SHA256SUMS.txt"),
        $content,
        [System.Text.UTF8Encoding]::new($false)
    )
}

Get-ChildItem $release | Select-Object Name, Length
