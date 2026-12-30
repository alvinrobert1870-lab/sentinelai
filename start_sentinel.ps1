# Launch SentinelAI backend and frontend dev servers in separate windows
Write-Host "Starting SentinelAI FastAPI Backend on http://127.0.0.1:8000 ..." -ForegroundColor Cyan
Start-Process powershell -WorkingDirectory $PSScriptRoot -ArgumentList "-NoExit", "-Command", "python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload"

Write-Host "Starting SentinelAI React Frontend on http://localhost:5173 ..." -ForegroundColor Green
Start-Process powershell -WorkingDirectory $PSScriptRoot -ArgumentList "-NoExit", "-Command", "npm run dev --prefix frontend"
