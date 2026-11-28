@echo off
rem Rebuild the raw-key search kernel used by the "Без 12 слов" tab.
cd /d "%~dp0research"
call build.cmd raw_search.cu raw_search.exe -DV9_ED_COMB -DV10_PACKED_NIELS -DV10_ED_LB3 -DV12_ROTATE8 bcrypt.lib
if errorlevel 1 (
  echo BUILD FAILED - see the nvcc output above
  pause
  exit /b 1
)
echo BUILT research\raw_search.exe
pause
