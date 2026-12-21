$ErrorActionPreference = "Stop"
$dest = if ($env:KEYPER_BIN_DIR) { $env:KEYPER_BIN_DIR } else { Join-Path $env:LOCALAPPDATA "FineKeyper\bin" }
New-Item -ItemType Directory -Force -Path $dest | Out-Null
Push-Location (Split-Path $PSScriptRoot -Parent)
try {
  foreach ($name in @('keyper','fkeyper')) {
    $bin = Join-Path $dest "$name.exe"
    if ((Test-Path $bin) -or (Get-Command $name -ErrorAction SilentlyContinue)) { continue }
    $tmp = Join-Path $dest ([guid]::NewGuid().ToString()+'.exe')
    go build -trimpath -o $tmp .
    if ($LASTEXITCODE -ne 0) { throw 'Go build failed' }
    [IO.File]::Move($tmp,$bin)
    Write-Host "Installed $bin. Add $dest to PATH or run: & '$bin' init"
    return
  }
  throw 'Both commands exist. Choose a destination manually with go build -o.'
} finally { Pop-Location }
