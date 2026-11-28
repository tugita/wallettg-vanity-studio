param(
    [int]$Keys=2097152,
    [int]$Batch=65536,
    [int]$Repeats=2,
    [string[]]$Modes=@('reference','rotate8','rotate8-bool','rotate8-preload','rotate8-preload-bool','rotate8-full','rotate8-lb5','rotate8-lb6'),
    [int]$Streams=2,
    [int]$Block=128,
    [int]$SelftestCount=64
)
$ErrorActionPreference='Stop'
Set-Location $PSScriptRoot
if($Batch -lt 128 -or $Batch -gt 65536 -or $Keys -lt $Batch -or $Repeats -lt 1 -or $Streams -notin @(1,2) -or $Block -notin @(64,128,256) -or $Modes.Count -eq 0 -or $SelftestCount -lt 8 -or $SelftestCount -gt 256) {
    throw 'Invalid parameter: Keys/Batch/Repeats/Streams/Block/Modes/SelftestCount'
}
New-Item -ItemType Directory -Path '.\v12_results' -Force | Out-Null
$rows=New-Object System.Collections.Generic.List[object]
$finished=$false
$baseFingerprint=''
$lastValidated='reference'
$skipped=New-Object System.Collections.Generic.List[object]
# PowerShell 5.1 converts native stderr into ErrorRecord on 2>&1; the native
# exit code is the authority. Do not treat a correct selftest as a PS exception.
function Invoke-GpuRunner([string[]]$ArgsToRun) {
    $previous=$ErrorActionPreference
    try {
        $ErrorActionPreference='Continue'
        $lines=@(& node .\run.mjs @ArgsToRun 2>&1 | ForEach-Object { [string]$_ })
        $code=$LASTEXITCODE
    } finally { $ErrorActionPreference=$previous }
    return @{lines=$lines;code=$code}
}
function Test-GpuBuild([int]$Count,[string]$ExpectedFp) {
    $call=Invoke-GpuRunner @('--selftest','--selftest-count',"$Count",'--ed-mode','fused')
    $call.lines | ForEach-Object { Write-Host $_ }
    if($call.code -ne 0) { return '' }
    $fprints=@($call.lines | Where-Object { $_ -match '^\[SELFTEST FINGERPRINT\] sha256=([a-f0-9]{64})' })
    if($fprints.Count -ne 1) { return '' }
    $fp=([regex]::Match($fprints[0],'sha256=([a-f0-9]{64})')).Groups[1].Value
    if($Count -eq 64 -and $fp -ne '32651cb533174b82c7a69ae362edc261669ddeb3c768878221aaad3ecb1bad04') { return '' }
    if($ExpectedFp -and $fp -ne $ExpectedFp) { return '' }
    return $fp
}
try {
    foreach($variant in $Modes){
        if($variant -match '-lb[56]$' -and $Block -ne 128){throw "Variant $variant requires Block=128"}
        Write-Host "`n[V12] BUILD $variant"
        if($variant -eq 'rotate8-full-bool') {
            Write-Warning 'Known-bad CUDA mode rotate8-full-bool is disabled (selftest mismatch).'
            $skipped.Add([pscustomobject]@{mode=$variant;reason='CUDA selftest mismatch observed on sm_89'})
            continue
        }
        & .\build.bat $variant
        if($LASTEXITCODE -ne 0){
            Write-Warning "Build failed for $variant. Skipping; last verified build will be restored."
            $skipped.Add([pscustomobject]@{mode=$variant;reason='Build failed'})
            continue
        }
        $fp=Test-GpuBuild $SelftestCount $baseFingerprint
        if(-not $fp){
            Write-Warning "GPU selftest failed for $variant. Skipping without running benchmark."
            $skipped.Add([pscustomobject]@{mode=$variant;reason='GPU selftest or fingerprint mismatch'})
            continue
        }
        if(-not $baseFingerprint){$baseFingerprint=$fp; Write-Host "[V12.1] Reference fingerprint=$fp"}
        $lastValidated=$variant
        $modeRows=New-Object System.Collections.Generic.List[object]
        $modeOk=$true
        for($r=1;$r -le $Repeats;$r++){
            Write-Host "[V12] BENCH $variant repeat=$r/$Repeats keys=$Keys"
            $call=Invoke-GpuRunner @('--format','UQ','--suffix','TUGITA','--keys',"$Keys",'--batch',"$Batch",'--block',"$Block",'--streams',"$Streams",'--ed-mode','fused','--log-every','100000')
            if($call.code -ne 0){
                $call.lines | ForEach-Object {Write-Host $_}
                Write-Warning "Search failed in $variant repeat=$r. Skipping this variant."
                $modeOk=$false;break
            }
            $totals=@($call.lines | Where-Object { $_ -match '^\[TOTAL\]' })
            if($totals.Count -ne 1){Write-Warning "Missing TOTAL in $variant";$modeOk=$false;break}
            $total=[string]$totals[0]
            Write-Host $total
            $fields=@{}
            foreach($m in [regex]::Matches($total,'([a-z][a-z0-9_]*)=([0-9.]+)')){$fields[$m.Groups[1].Value]=$m.Groups[2].Value}
            if([long]$fields['checked'] -ne $Keys){Write-Warning "Incorrect checked count for $variant";$modeOk=$false;break}
            $modeRows.Add([pscustomobject]@{
                utc=[DateTime]::UtcNow.ToString('o');variant=$variant;streams=$Streams;block=$Block;
                repeat=$r;checked=$fields['checked'];seconds=$fields['seconds'];overall_per_s=$fields['overall_per_s'];
                pbkdf2_slip_gpu_ms=$fields['pbkdf2_slip_gpu_ms'];ed25519_gpu_ms=$fields['ed25519_gpu_ms'];
                ton_gpu_ms=$fields['ton_gpu_ms'];fingerprint=$fp
            })
        }
        if($modeOk -and $modeRows.Count -eq $Repeats){
            foreach($item in $modeRows){$rows.Add($item)}
            $rows | Export-Csv '.\v12_results\benchmark-v12.csv' -NoTypeInformation -Encoding UTF8
        }else{
            $skipped.Add([pscustomobject]@{mode=$variant;reason='Incomplete or failed benchmark'})
        }
    }
    if($rows.Count -eq 0){throw 'No successfully benchmarked CUDA variants'}
    $finished=$true
} finally {
    if($finished){
        $summary=@($rows | Group-Object variant | ForEach-Object {
            $speeds=@($_.Group | ForEach-Object{[double]::Parse([string]$_.overall_per_s,[Globalization.CultureInfo]::InvariantCulture)})
            [pscustomobject]@{mode=$_.Name;avg_per_s=[math]::Round(($speeds|Measure-Object -Average).Average,2)}
        } | Sort-Object avg_per_s -Descending)
        $summary | Format-Table -AutoSize
        $best=$summary[0].mode
        Write-Host "[V12.1] Restoring fastest verified variant: $best"
        & .\build.bat $best
        if($LASTEXITCODE -ne 0){throw 'Could not restore winner executable'}
        $fp=Test-GpuBuild $SelftestCount $baseFingerprint
        if(-not $fp){throw 'Winner failed selftest after rebuild'}
        Set-Content '.\v12_results\best_mode.txt' $best
        Write-Host "[V12.1] Selected: $best. Results: v12_results\benchmark-v12.csv"
    }else{
        Write-Warning 'Benchmark interrupted; trying to restore last validated mode.'
        & .\build.bat $lastValidated
        if($LASTEXITCODE -ne 0){throw "Could not recover last valid build: $lastValidated"}
        $fp=Test-GpuBuild $SelftestCount $baseFingerprint
        if(-not $fp){throw 'Recovered build failed GPU selftest; do not run it'}
        Write-Host "[V12.1] Recovered: $lastValidated (GPU selftest PASSED)"
    }
    if($skipped.Count -gt 0){
        Write-Host '[V12.1] Skipped or failed modes:'
        $skipped | Format-Table -AutoSize
        $skipped | Export-Csv '.\v12_results\skipped-v12.csv' -NoTypeInformation -Encoding UTF8
    }
}
