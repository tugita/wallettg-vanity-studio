param(
    [ValidatePattern('^[A-Za-z0-9_-]{1,12}$')][string]$Suffix='TUGITA',
    [ValidateSet('UQ','EQ','BOTH')][string]$Format='UQ',
    [ValidateRange(1,1000000000000)][long]$Keys=1000000000,
    [ValidateSet(64,128,256)][int]$Block=128,
    [ValidateRange(1,2)][int]$Streams=2,
    [switch]$StopFirst
)
$ErrorActionPreference='Stop'
Set-Location $PSScriptRoot
if(-not (Test-Path '.\v12.exe')){throw 'Missing v12.exe; run .\recover-v12.ps1 -Mode rotate8-full'}
if(-not (Test-Path '.\WalletTrampoline.boc')){throw 'Missing WalletTrampoline.boc. Copy the official BOC from the validated prior project.'}
$args=@('.\run.mjs','--format',$Format,'--suffix',$Suffix,'--keys',"$Keys",'--batch','65536','--block',"$Block",'--streams',"$Streams",'--ed-mode','fused')
if($StopFirst){$args+='--stop-first'}
& node @args
if($LASTEXITCODE -ne 0){throw "Search exited with code $LASTEXITCODE"}
