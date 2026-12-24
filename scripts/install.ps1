$ErrorActionPreference = "Stop"
Push-Location (Split-Path $PSScriptRoot -Parent)
try {
  npm.cmd ci
  if ($LASTEXITCODE) { throw "npm ci failed" }
  $archive = npm.cmd pack --ignore-scripts --silent
  if ($LASTEXITCODE) { throw "npm pack failed" }
  npm.cmd install --global ".\$archive"
  if ($LASTEXITCODE) { throw "npm install failed" }
} finally { Pop-Location }
