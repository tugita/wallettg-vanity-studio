@echo off
cd /d "%~dp0"
python -u run_v20.py --cases v211_lop3_ch v211_trimmed64_lop3_ch --only-compile
if errorlevel 1 (echo CUDA compilation failed; check v20_builds\...\compile.log & pause)
