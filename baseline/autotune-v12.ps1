param(
    [int]$Keys=2097152,
    [int]$Batch=65536,
    [int]$Repeats=2,
    [int[]]$Blocks=@(64,128,256),
    [int[]]$Streams=@(1,2),
    [string]$CurrentMode=''
)
$ErrorActionPreference='Stop'
Set-Location $PSScriptRoot
if($Batch -lt 256 -or $Batch -gt 65536 -or $Keys -lt $Batch -or $Repeats -lt 1){throw 'Invalid Keys/Batch/Repeats'}
if(@($Blocks | Where-Object{$_ -notin @(64,128,256)}).Count -gt 0){throw 'Block must be 64, 128 or 256'}
if(@($Streams | Where-Object{$_ -notin @(1,2)}).Count -gt 0){throw 'Streams must be 1 or 2'}
# Reuse already validated binary selected by benchmark-v12.ps1. This sweep NEVER compiles.
$bestModeFile='v12_results\best_mode.txt'
if(-not $CurrentMode -and (Test-Path $bestModeFile)){$CurrentMode=(Get-Content $bestModeFile -Raw).Trim()}
if($CurrentMode -match '-lb[56]$'){
 if($Blocks.Count -ne 1 -or $Blocks[0] -ne 128){throw 'Launch bounds require block=128. Rebuild a non-LB mode to sweep other block sizes.'}
}
& node .\run.mjs --selftest --selftest-count 64 --ed-mode fused
if($LASTEXITCODE -ne 0){throw 'GPU selftest failed. Stopping autotune.'}
$rows=New-Object System.Collections.Generic.List[object]
New-Item -ItemType Directory -Path 'v12_results' -Force | Out-Null
foreach($block in $Blocks){foreach($stream in $Streams){for($r=1;$r -le $Repeats;$r++){
 Write-Host "[V12 SHAPE] block=$block streams=$stream repeat=$r/$Repeats"
 $log=@(& node .\run.mjs --format UQ --suffix TUGITA --keys $Keys --batch $Batch --block $block --streams $stream --ed-mode fused --log-every 100000 2>&1)
 if($LASTEXITCODE -ne 0){$log | ForEach-Object{Write-Host $_};throw 'GPU run failed'}
 $totals=@($log | Where-Object {$_ -match '^\[TOTAL\]'})
 if($totals.Count -ne 1){throw 'Missing TOTAL'}
 $line=[string]$totals[0]
 Write-Host $line
 $fields=@{};foreach($m in [regex]::Matches($line,'([a-z][a-z0-9_]*)=([0-9.]+)')){$fields[$m.Groups[1].Value]=$m.Groups[2].Value}
 if([long]$fields['checked'] -ne $Keys){throw 'Incorrect checked count'}
 $rows.Add([pscustomobject]@{block=$block;streams=$stream;repeat=$r;checked=$fields['checked'];seconds=$fields['seconds'];overall_per_s=$fields['overall_per_s'];mode=$CurrentMode})
 $rows|Export-Csv 'v12_results\autotune-v12.csv' -NoTypeInformation -Encoding UTF8
}}}
$summary=@($rows | Group-Object block,streams | ForEach-Object {
 $speeds=@($_.Group | ForEach-Object{[double]::Parse([string]$_.overall_per_s,[Globalization.CultureInfo]::InvariantCulture)})
 [pscustomobject]@{block=$_.Group[0].block;streams=$_.Group[0].streams;avg_per_s=[math]::Round(($speeds|Measure-Object -Average).Average,2)}
} | Sort-Object avg_per_s -Descending)
$summary | Format-Table -AutoSize
Write-Host "[V12 SHAPE BEST] block=$($summary[0].block) streams=$($summary[0].streams) speed=$($summary[0].avg_per_s)"
