param(
    [ValidateSet('reference','v10','rotate8','rotate8-bool','rotate8-preload','rotate8-preload-bool','rotate8-full','rotate8-lb5','rotate8-lb6')]
    [string]$Mode='rotate8-full',
    [int]$SelftestCount=64
)
$ErrorActionPreference='Stop'
Set-Location $PSScriptRoot
if($SelftestCount -ne 64){throw 'Recovery must use exactly 64 independent selftest wallets.'}
New-Item -ItemType Directory -Path 'v12_results' -Force | Out-Null
Write-Host "[V12.1] Building recovery mode: $Mode"
& .\build.bat $Mode
if($LASTEXITCODE -ne 0){throw 'Recovery compilation failed; do not run binary.'}
$previous=$ErrorActionPreference
try {
    $ErrorActionPreference='Continue'
    $log=@(& node .\run.mjs --selftest --selftest-count 64 --ed-mode fused 2>&1 | ForEach-Object {[string]$_})
    $exitCode=$LASTEXITCODE
} finally { $ErrorActionPreference=$previous }
$log | ForEach-Object { Write-Host $_ }
if($exitCode -ne 0){throw 'GPU selftest failed! Do not run this binary.'}
$fp='32651cb533174b82c7a69ae362edc261669ddeb3c768878221aaad3ecb1bad04'
if(@($log | Where-Object { $_ -eq "[SELFTEST FINGERPRINT] sha256=$fp vectors=64" }).Count -ne 1){
    throw 'GPU fingerprint mismatch. Refusing to select the binary.'
}
Set-Content '.\v12_results\best_mode.txt' $Mode
Write-Host "[V12.1] VERIFIED AND SELECTED: $Mode"
