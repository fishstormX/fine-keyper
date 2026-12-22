$ErrorActionPreference = "Stop"
$language = if ($env:KEYPER_LANG) { $env:KEYPER_LANG } else { (Get-UICulture).Name }
$code = ($language -split '[-_.@]')[0]
$messages = Get-Content -Encoding UTF8 (Join-Path $PSScriptRoot 'install-messages.txt')
$labels = $messages[0].Split('|')
foreach ($line in $messages) {
  $row = $line.Split('|')
  if ($row[0] -eq $code) { $labels = $row; break }
}
$dest = if ($env:KEYPER_BIN_DIR) { $env:KEYPER_BIN_DIR } else { Join-Path $env:LOCALAPPDATA "FineKeyper\bin" }
New-Item -ItemType Directory -Force -Path $dest | Out-Null
Push-Location (Split-Path $PSScriptRoot -Parent)
try {
  foreach ($name in @('keyper','fkeyper')) {
    $bin = Join-Path $dest "$name.exe"
    if ((Test-Path $bin) -or (Get-Command $name -ErrorAction SilentlyContinue)) { continue }
    $tmp = Join-Path $dest ([guid]::NewGuid().ToString()+'.exe')
    go build -trimpath -o $tmp .
    if ($LASTEXITCODE -ne 0) { throw $labels[5] }
    [IO.File]::Move($tmp,$bin)
    Write-Host "$($labels[1])  $bin"
    Write-Host "$($labels[2])  & '$bin' init"
    Write-Host "$($labels[3])  $dest"
    return
  }
  throw $labels[4]
} finally { Pop-Location }
