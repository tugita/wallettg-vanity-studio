@echo off
rem usage: build.cmd <source.cu> <output.exe> [nvcc flags...]
setlocal
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
set SRC=%1
set OUT=%2
set EXTRA=
if not "%~3"=="" set EXTRA=%~3
if not "%~4"=="" set EXTRA=%EXTRA% %~4
if not "%~5"=="" set EXTRA=%EXTRA% %~5
if not "%~6"=="" set EXTRA=%EXTRA% %~6
if not "%~7"=="" set EXTRA=%EXTRA% %~7
if not "%~8"=="" set EXTRA=%EXTRA% %~8
"C:\Program Files\NVIDIA GPU Computing Toolkit\CUDA\v13.4\bin\nvcc.exe" -O3 -std=c++17 -arch=sm_89 -lineinfo -Xptxas=-v %EXTRA% "%SRC%" -o "%OUT%"
exit /b %errorlevel%
