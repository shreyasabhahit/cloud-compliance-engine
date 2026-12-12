@echo off
cd /d "%~dp0\.."
echo ==========================================
echo  Starting Compliance Engine on port 9995  
echo ==========================================

if exist "C:\ProgramData\miniconda3\python.exe" (
    "C:\ProgramData\miniconda3\python.exe" -m uvicorn main:app --host 0.0.0.0 --port 9995 --reload
) else (
    python -m uvicorn main:app --host 0.0.0.0 --port 9995 --reload
)
pause

