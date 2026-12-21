$ErrorActionPreference = 'Stop'
Push-Location backend
if (-not (Test-Path '.venv')) { throw 'Run .\scripts\install.ps1 first.' }
& .\.venv\Scripts\python.exe -m pip install pyinstaller
& .\.venv\Scripts\pyinstaller.exe --clean --onefile --name ghost-backend --collect-all uvicorn --collect-all fastapi --collect-all pydantic_settings --hidden-import app.api.routes --hidden-import app.core.providers app/main.py
Pop-Location
New-Item -ItemType Directory -Force apps/desktop/src-tauri/resources | Out-Null
Copy-Item backend/dist/ghost-backend.exe apps/desktop/src-tauri/resources/ghost-backend.exe -Force
Write-Host 'Backend resource prepared for Tauri bundling. Test the installer on a clean Windows machine.' -ForegroundColor Green
