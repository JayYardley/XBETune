# Compile the pinned MIT upstream database and XBETune's standalone scanner.
param([Parameter(Mandatory=$true)][string]$OutputDirectory)
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
$revision='20eced544726f5558c5a408458f38a086cc4e543'
$out=[IO.Path]::GetFullPath($OutputDirectory)
$work=Join-Path ([IO.Path]::GetTempPath()) ('xbetune-xbsym-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force $out,$work | Out-Null
try {
    git -C $work init --quiet
    if ($LASTEXITCODE -ne 0) { throw 'Cannot initialize symbol database checkout' }
    git -C $work fetch --depth 1 https://github.com/Cxbx-Reloaded/XbSymbolDatabase.git $revision
    if ($LASTEXITCODE -ne 0) { throw 'Cannot fetch pinned symbol database' }
    git -C $work checkout --detach FETCH_HEAD
    if ($LASTEXITCODE -ne 0 -or ((git -C $work rev-parse HEAD).Trim()) -ne $revision) { throw 'Symbol database revision mismatch' }
    Copy-Item (Join-Path $root 'tools/xbsym.c') (Join-Path $work 'xbsym.c')
    Add-Content -Encoding ascii (Join-Path $work 'CMakeLists.txt') @'

add_executable(xbsym xbsym.c)
target_link_libraries(xbsym PRIVATE libXbSymbolDatabase)
set_target_properties(xbsym PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON)
'@
    cmake -S $work -B "$work/build" -G 'Visual Studio 17 2022' -A x64 -DXBSDB_BUILD_CLI=OFF -DXBSDB_BUILD_UNITTEST=OFF -DCMAKE_COMPILE_WARNING_AS_ERROR=OFF -DCMAKE_POLICY_DEFAULT_CMP0091=NEW -DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded
    if ($LASTEXITCODE -ne 0) { throw 'Symbol database configure failed' }
    cmake --build "$work/build" --config Release --target xbsym --parallel 2
    if ($LASTEXITCODE -ne 0) { throw 'Symbol database build failed' }
    Copy-Item "$work/build/Release/xbsym.exe" "$out/xbsym.exe" -Force
    Copy-Item "$work/LICENSE" "$out/XbSymbolDatabase-LICENSE.txt" -Force
    $version = & "$out/xbsym.exe" --version
    if ($LASTEXITCODE -ne 0 -or "$version" -notmatch 'XbSymbolDatabase') { throw 'Symbol helper smoke test failed' }
    @("XbSymbolDatabase authors / Cxbx-Reloaded contributors","https://github.com/Cxbx-Reloaded/XbSymbolDatabase","Commit: $revision","MIT license; wrapper: tools/xbsym.c","$version","SHA256: $((Get-FileHash "$out/xbsym.exe" -Algorithm SHA256).Hash.ToLowerInvariant())") | Set-Content -Encoding utf8 "$out/XbSymbolDatabase-NOTICE.txt"
} finally { Remove-Item -LiteralPath $work -Recurse -Force }
