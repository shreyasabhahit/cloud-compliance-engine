# PowerShell script to start the Compliance Engine
Set-Location -Path (Split-Path -Parent $PSScriptRoot)

$pythonExe = "C:\ProgramData\miniconda3\python.exe"
if (-not (Test-Path $pythonExe)) {
    $pythonExe = "python"
}

Write-Host "==========================================" -ForegroundColor Cyan
Write-Host " Starting Compliance Engine on port 9995  " -ForegroundColor Cyan
Write-Host "==========================================" -ForegroundColor Cyan

& $pythonExe -m uvicorn main:app --host 0.0.0.0 --port 9995 --reload

