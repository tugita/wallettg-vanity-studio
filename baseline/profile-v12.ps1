param(
    [ValidateSet('derive','ed','wallet','all')][string]$Kernel='all',
    [int]$Keys=65536,
    [int]$Batch=65536,
    [switch]$Full
)
$ErrorActionPreference='Stop'
Set-Location $PSScriptRoot
$ncu=Get-Command ncu -ErrorAction SilentlyContinue
if(-not $ncu){throw 'NVIDIA Nsight Compute CLI (ncu / ncu.bat) is not in PATH.'}
if($Keys -lt 65536 -or $Keys -gt 1048576 -or $Batch -ne 65536){throw 'Use Keys>=65536, Batch=65536 for full-size profiling.'}
New-Item -ItemType Directory -Path '.\v12_results' -Force | Out-Null
$codehash='9149ae51c1e4689710cebf7830297b16acfbadb363a920a537893e7ffeeca768'
$kernels=if($Kernel -eq 'all'){@('derive','ed','wallet')}else{@($Kernel)}
$set=if($Full){'full'}else{'basic'}
foreach($k in $kernels){
    $name=if($k -eq 'derive'){'derive_kernel'}elseif($k -eq 'ed'){'ed_kernel'}else{'wallet_kernel'}
    $export=".\v12_results\${k}_profile"
    Write-Host "[V12 NCU] GPU kernel=$name, set=$set, streams=1, batch=$Batch"
    & $ncu.Source --set $set --kernel-name "regex:$name" --launch-count 1 --export $export --force-overwrite '.\v12.exe' `
        --codehash $codehash --depth 0 --suffix TUGITA --format UQ --keys $Keys --batch $Batch --block 128 --streams 1 --ed-mode fused --log-every 100000
    if($LASTEXITCODE -ne 0){throw "Nsight profiling failed for $k; check counter permissions"}
    $report=Get-ChildItem '.\v12_results' -File | Where-Object {$_.Name -match "^${k}_profile\.ncu-rep(z)?$"} | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if(-not $report){Write-Warning "Missing Nsight report for $k";continue}
    & $ncu.Source --import $report.FullName --page details --print-details all | Out-File ".\v12_results\${k}_details.txt" -Encoding utf8
    & $ncu.Source --import $report.FullName --page raw --csv | Out-File ".\v12_results\${k}_metrics.csv" -Encoding utf8
    Write-Host "[V12 NCU] Exported details and metrics: $k"
}
