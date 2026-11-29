# Imports the packaged XBETune source into the pre-initialized GitHub repository.
# Requires Git for Windows and an authenticated credential manager/SSH key.
# The existing remote branch is cloned first; no forced push or history replacement.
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
    if ($LASTEXITCODE -ne 0) {
        throw "git command failed (exit $LASTEXITCODE): git $($GitArgs -join ' ')"
    }
}

$SourceRoot = (Resolve-Path -LiteralPath $SourceRoot).Path
foreach ($required in @('xbetune', 'tests', 'tools', 'requirements.txt', 'README.md')) {
    if (-not (Test-Path -LiteralPath (Join-Path $SourceRoot $required))) {
        throw "Missing required source item: $required in $SourceRoot"
    }
}

$tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("xbetune-import-" + [guid]::NewGuid().ToString('N'))
Write-Host "Cloning current repository branch into: $tempRoot"
Invoke-Git -GitArgs @('clone', '--branch', $Branch, '--single-branch', $Repository, $tempRoot)

# Explicit allowlist avoids accidentally pushing personal knowledge bases, game dumps,
# patches, reports, virtual environments, or other files beside the application.
$allowlist = @('xbetune', 'tests', 'tools', 'scripts', '.github', 'docs', 'case-studies',
               'XbSymbolDatabase', 'requirements.txt', 'README.md', 'launch.bat', 'Start XBETune.bat',
               'Setup XBETune.bat', '.gitignore')
foreach ($item in $allowlist) {
    $from = Join-Path $SourceRoot $item
    if (-not (Test-Path -LiteralPath $from)) { continue }
    $to = Join-Path $tempRoot $item
    $entry = Get-Item -LiteralPath $from
    if ($entry.PSIsContainer) {
        if (-not (Test-Path -LiteralPath $to)) {
            New-Item -ItemType Directory -Path $to -Force | Out-Null
        }
        # Copy contents recursively; tracked files absent from source are not deleted.
        Get-ChildItem -LiteralPath $from -Force | ForEach-Object {
            Copy-Item -LiteralPath $_.FullName -Destination $to -Recurse -Force
        }
    } else {
        Copy-Item -LiteralPath $from -Destination $to -Force
    }
}

Invoke-Git -GitArgs @('-C', $tempRoot, 'add', '--', '.')
$status = & git -C $tempRoot status --short
if ($LASTEXITCODE -ne 0) { throw 'Unable to read git working tree status' }
if (-not $status) {
    Write-Host 'Repository already matches the packaged files. Nothing to commit.'
    exit 0
}
Write-Host "Files staged:"
$status | ForEach-Object { Write-Host $_ }
Invoke-Git -GitArgs @('-C', $tempRoot, 'commit', '-m', 'feat: import XBETune v0.6.2 guided workflow source')
if ($CommitOnly) {
    Write-Host "Commit created locally at: $tempRoot"
    Write-Host "Review it, then run: git -C `"$tempRoot`" push origin $Branch"
} else {
    Invoke-Git -GitArgs @('-C', $tempRoot, 'push', 'origin', $Branch)
    Write-Host "Source imported into $Repository ($Branch)"
    Write-Host 'The push should trigger Windows debug build once GitHub Actions is enabled.'
}
