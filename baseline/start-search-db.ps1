param(
 [ValidatePattern('^[A-Za-z0-9_-]{1,12}$')][string]$Suffix='TUGITA',
 [ValidateRange(1,1000000000000)][long]$Keys=1000000000000,
 [ValidateSet(64,128,256)][int]$Block=128,
 [ValidateRange(1,2)][int]$Streams=2,
 [switch]$StopFirst
)
$ErrorActionPreference='Stop'
Set-Location $PSScriptRoot
if(-not (Test-Path '.\v12.exe')){throw 'Missing v12.exe. Run .\recover-v12.ps1 -Mode rotate8-full'}
if(-not (Test-Path '.\WalletTrampoline.boc')){throw 'Missing WalletTrampoline.boc'}
New-Item -ItemType Directory -Force -Path '.\v12_results' | Out-Null
$stamp=(Get-Date).ToUniversalTime().ToString('yyyyMMdd_HHmmss_fff')
$spool="v12_results\all_wallets_${stamp}.bin"
$spoolFull=Join-Path $PSScriptRoot $spool
$db="v12_results\wallets.sqlite"
# Separate SQLite writer: reads append-only output without blocking CUDA/Node console.
$log="v12_results\import_${stamp}.log"
$collector=Start-Process -FilePath (Get-Command node).Source -ArgumentList @('import-db.mjs','--follow','--input',"`"$spoolFull`"",'--db',"`"$db`"") -WorkingDirectory $PSScriptRoot -RedirectStandardOutput $log -RedirectStandardError "v12_results\import_${stamp}.err.log" -PassThru -WindowStyle Hidden
Write-Host "[DB] collector PID=$($collector.Id) SQLite=$db"
Write-Host "[DB] RAW SECRET SPOOL=$spool"
Write-Host '[DB] Ctrl+C stops search. Background importer continues until source is idle.'
Write-Host '[DB] To force final import: node .\import-db.mjs --input PATH --db v12_results\wallets.sqlite'
$call=@('.\run.mjs','--format','UQ','--suffix',$Suffix,'--keys',"$Keys",'--batch','65536','--block',"$Block",'--streams',"$Streams",'--ed-mode','fused','--archive-file',"$spoolFull")
if($StopFirst){$call+='--stop-first'}
& node @call
if($LASTEXITCODE -ne 0){Write-Warning "Search exited with code $LASTEXITCODE. Existing records remain recoverable in $spool"}
Write-Host "[DB] collector may still be importing; follow $log"
