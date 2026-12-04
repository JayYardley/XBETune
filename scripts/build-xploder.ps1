# Build the unmodified upstream tool at a pinned revision.
param([Parameter(Mandatory=$true)][string]$OutputDirectory)
$ErrorActionPreference = 'Stop'
$revision = '5973eb2855b337b4deebaf7c8eb7c1455e115478'
$repo = 'https://github.com/grimdoomer/XboxImageXploder.git'
$out = [IO.Path]::GetFullPath($OutputDirectory)
New-Item -ItemType Directory -Force -Path $out | Out-Null
$work = Join-Path ([IO.Path]::GetTempPath()) ('xbetune-xploder-build-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
try {
    git -C $work init --quiet
    if ($LASTEXITCODE -ne 0) { throw 'Cannot initialise upstream checkout' }
    git -C $work fetch --depth 1 $repo $revision
    if ($LASTEXITCODE -ne 0) { throw 'Cannot fetch pinned XboxImageXploder source' }
    git -C $work checkout --detach FETCH_HEAD
    if ($LASTEXITCODE -ne 0 -or ((git -C $work rev-parse HEAD).Trim()) -ne $revision) { throw 'Upstream revision mismatch' }
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
    if (!(Test-Path $vswhere)) { throw 'Visual Studio C++ Build Tools required' }
    $msbuild = & $vswhere -latest -products '*' -requires Microsoft.Component.MSBuild Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -find 'MSBuild\**\Bin\MSBuild.exe' | Select-Object -First 1
    if (!$msbuild) { throw 'MSBuild with C++ tools not found' }
    $project = Join-Path $work 'XboxImageXploder/XboxImageXploder.vcxproj'
    $bin = Join-Path $work 'built'
    & $msbuild $project /m /nologo /p:Configuration=Release /p:Platform=x64 /p:PlatformToolset=v143 "/p:OutDir=$bin/"
    if ($LASTEXITCODE -ne 0 -or !(Test-Path (Join-Path $bin 'XboxImageXploder.exe'))) { throw 'XboxImageXploder build failed' }
    Copy-Item (Join-Path $bin 'XboxImageXploder.exe') (Join-Path $out 'XboxImageXploder.exe') -Force
    Copy-Item (Join-Path $work 'README.md') (Join-Path $out 'UPSTREAM-README.md') -Force
    $digest = (Get-FileHash (Join-Path $out 'XboxImageXploder.exe') -Algorithm SHA256).Hash.ToLowerInvariant()
    @("XboxImageXploder by Grimdoomer", "Source: $repo", "Commit: $revision", "Unmodified upstream build", "SHA256: $digest") | Set-Content -Encoding utf8 (Join-Path $out 'NOTICE.txt')
} finally {
    Remove-Item -LiteralPath $work -Recurse -Force
}
