@echo off
setlocal EnableExtensions
cd /d "%~dp0"
set "VSC=C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
if not exist "%VSC%" (
 echo ERROR: Visual Studio 2022 BuildTools with C++ required.
 exit /b 1
)
call "%VSC%" >nul
if errorlevel 1 exit /b 1
where nvcc >nul 2>nul
if errorlevel 1 (
 echo ERROR: NVIDIA CUDA nvcc not found.
 exit /b 1
)
if not exist bip39_wordlist.h (
 node generate_wordlist.mjs
 if errorlevel 1 exit /b 1
)
set "MODE=%~1"
if "%MODE%"=="" set "MODE=reference"
set "FLAGS=-DV7_SPECIAL_U1 -DV9_ED_COMB -DV10_PACKED_NIELS"
if /I "%MODE%"=="reference" (
 set "FLAGS=%FLAGS% -DV8_REG_RING16 -DV11_SHA_BOOLEAN"
 goto COMPILE
)
if /I "%MODE%"=="v10" (
 set "FLAGS=%FLAGS% -DV8_REG_RING16"
 goto COMPILE
)
if /I "%MODE%"=="rotate8" (
 set "FLAGS=%FLAGS% -DV12_ROTATE8"
 goto COMPILE
)
if /I "%MODE%"=="rotate8-bool" (
 set "FLAGS=%FLAGS% -DV12_ROTATE8 -DV11_SHA_BOOLEAN"
 goto COMPILE
)
if /I "%MODE%"=="rotate8-preload" (
 set "FLAGS=%FLAGS% -DV12_ROTATE8 -DV12_SCHED_PRELOAD"
 goto COMPILE
)
if /I "%MODE%"=="rotate8-preload-bool" (
 set "FLAGS=%FLAGS% -DV12_ROTATE8 -DV12_SCHED_PRELOAD -DV11_SHA_BOOLEAN"
 goto COMPILE
)
if /I "%MODE%"=="rotate8-full" (
 set "FLAGS=%FLAGS% -DV12_ROTATE8 -DV12_ROTATE8_FULL"
 goto COMPILE
)
if /I "%MODE%"=="rotate8-full-bool" (
 echo ERROR: rotate8-full-bool is DISABLED: real RTX 4060 selftest produced the WRONG Ed25519 public key.
 echo Use rotate8-full or reference. This unsafe variant will not be compiled.
 exit /b 3
)
if /I "%MODE%"=="rotate8-lb5" (
 set "FLAGS=%FLAGS% -DV12_ROTATE8 -DV11_SHA_BOOLEAN -DV8_DERIVE_LB5"
 goto COMPILE
)
if /I "%MODE%"=="rotate8-lb6" (
 set "FLAGS=%FLAGS% -DV12_ROTATE8 -DV11_SHA_BOOLEAN -DV8_DERIVE_LB6"
 goto COMPILE
)
echo Usage: build.bat [reference^|v10^|rotate8^|rotate8-bool^|rotate8-preload^|rotate8-preload-bool^|rotate8-full^|rotate8-full-bool^|rotate8-lb5^|rotate8-lb6]
exit /b 2
:COMPILE
if "%V12_COMPILE_THREADS%"=="" set "V12_COMPILE_THREADS=8"
if "%V12_NVCC_THREADS%"=="" set "V12_NVCC_THREADS=4"
echo BUILD: V12 mode=%MODE% split-compile=%V12_COMPILE_THREADS% nvcc-threads=%V12_NVCC_THREADS%
nvcc -O3 -std=c++17 -arch=sm_89 -Xptxas=-v --split-compile=%V12_COMPILE_THREADS% --threads=%V12_NVCC_THREADS% %FLAGS% v12.cu bcrypt.lib -o v12.new.exe
if errorlevel 1 (
 echo BUILD FAILED. Previously validated v12.exe unchanged.
 exit /b 1
)
move /Y v12.new.exe v12.exe >nul
if errorlevel 1 exit /b 1
echo BUILT: v12.exe variant=%MODE%
exit /b 0
