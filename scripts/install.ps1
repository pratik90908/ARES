param(
    [switch]$WithTools,
    [string]$InstallDir = "$env:LOCALAPPDATA\Programs\ARES\bin"
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)

if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
    throw "ARES requires Go 1.23 or newer. Install Go from https://go.dev/dl/."
}

$TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("ares-install-" + [guid]::NewGuid())
New-Item -ItemType Directory -Force -Path $TempDir | Out-Null
try {
    Write-Host "Building ARES for Windows..."
    $Output = Join-Path $TempDir "ares.exe"
    Push-Location $Root
    try {
        $env:CGO_ENABLED = "0"
        & go build -trimpath -o $Output ./cmd/ares
        if ($LASTEXITCODE -ne 0) { throw "go build failed" }
    } finally {
        Pop-Location
    }

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    Copy-Item -Force $Output (Join-Path $InstallDir "ares.exe")

    if ($WithTools) {
        Write-Host "Installing pinned Subfinder and httpx adapters..."
        $OldGoBin = $env:GOBIN
        try {
            $env:GOBIN = $InstallDir
            & go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.14.0
            if ($LASTEXITCODE -ne 0) { throw "subfinder installation failed" }
            & go install github.com/projectdiscovery/httpx/cmd/httpx@v1.10.0
            if ($LASTEXITCODE -ne 0) { throw "httpx installation failed" }
        } finally {
            $env:GOBIN = $OldGoBin
        }
    }

    Write-Host "Installed ARES to $(Join-Path $InstallDir 'ares.exe')"
    Write-Host "Add $InstallDir to your user PATH, then run: ares version"
} finally {
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $TempDir
}
