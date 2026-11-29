# Imports the packaged XBETune source into the initialized GitHub repository.
# Requires Git for Windows and an authenticated credential manager or SSH key.
[CmdletBinding()]
param(
    [string]$Repository = 'https://github.com/TroJanVirus/XBETune.git',
    [string]$Branch = 'main',
    [string]$SourceRoot = (Split-Path -Parent $PSScriptRoot),
    [switch]$CommitOnly
)
$ErrorActionPreference = 'Stop'
function Invoke-Git {
    param([string[]]$GitArgs)
    & git @GitArgs
    if ($LASTEXITCODE -ne 0) { throw "git failed: $($GitArgs -join ' ')" }
}
$SourceRoot = (Resolve-Path -LiteralPath $SourceRoot).Path
foreach ($required in @('xbetune', 'tests', 'tools', 'requirements.txt', 'README.md')) {
    if (-not (Test-Path -LiteralPath (Join-Path $SourceRoot $required))) {
        throw "Missing required source item: $required"
    }
}
$tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("xbetune-import-" + [guid]::NewGuid().ToString('N'))
Invoke-Git -GitArgs @('clone', '--branch', $Branch, '--single-branch', $Repository, $tempRoot)
# Explicit allowlist: do not import commercial games, private patches or KB files.
$allowlist = @('xbetune', 'tests', 'tools', 'scripts', '.github', 'docs', 'case-studies',
    'XbSymbolDatabase', 'requirements.txt', 'README.md', 'launch.bat', '.gitignore')
foreach ($item in $allowlist) {
    $from = Join-Path $SourceRoot $item
    if (-not (Test-Path -LiteralPath $from)) { continue }
    $to = Join-Path $tempRoot $item
    $entry = Get-Item -LiteralPath $from
    if ($entry.PSIsContainer) {
        if (-not (Test-Path -LiteralPath $to)) {
            New-Item -ItemType Directory -Path $to -Force | Out-Null
        }
        Get-ChildItem -LiteralPath $from -Force | ForEach-Object {
            Copy-Item -LiteralPath $_.FullName -Destination $to -Recurse -Force
        }
    } else {
        Copy-Item -LiteralPath $from -Destination $to -Force
    }
}
Invoke-Git -GitArgs @('-C', $tempRoot, 'add', '--', '.')
$status = & git -C $tempRoot status --short
if ($LASTEXITCODE -ne 0) { throw 'Unable to read git status' }
if (-not $status) { Write-Host 'Nothing to commit.'; exit 0 }
$status | ForEach-Object { Write-Host $_ }
Invoke-Git -GitArgs @('-C', $tempRoot, 'commit', '-m', 'feat: import XBETune performance and usability source update')
if ($CommitOnly) {
    Write-Host "Review the staged repository at $tempRoot"
} else {
    Invoke-Git -GitArgs @('-C', $tempRoot, 'push', 'origin', $Branch)
    Write-Host 'Source pushed. GitHub Actions should start the debug build.'
}
