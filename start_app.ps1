# Live Security Guard — Unified Windows Startup Script
$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $RepoRoot

if (-not (Test-Path ".venv\Scripts\python.exe")) {
    Write-Host "[1/5] Creating Python virtual environment..."
    python -m venv .venv
}

Write-Host "[2/5] Ensuring Python dependencies are installed..."
.\.venv\Scripts\python.exe -m pip install -r requirements.txt --quiet

if (-not (Test-Path ".env")) {
    Write-Host "[3/5] Creating .env from .env.example..."
    Copy-Item .env.example .env
}

Write-Host "[4/5] Initializing unified database and synthetic demo data..."
$env:PYTHONPATH = "$RepoRoot;$RepoRoot\backend_gateway;$RepoRoot\member3-atee-dtde-killswitch\src"
.\.venv\Scripts\python.exe -c "from backend.app.database import init_db, SessionLocal; from backend.app.main import initialize_application_state; init_db(); db = SessionLocal(); initialize_application_state(db); db.close()"

$frontendDir = Join-Path $RepoRoot "member4-dashboard-audit-testing\frontend"
if (-not (Test-Path (Join-Path $frontendDir "node_modules"))) {
    Write-Host "[4b/5] Installing frontend npm dependencies..."
    Push-Location $frontendDir
    npm install --no-audit --no-fund
    Pop-Location
}

Write-Host "[5/5] Starting Unified Backend (http://127.0.0.1:8000) and Frontend (http://127.0.0.1:3000)..."
$backendProc = Start-Process -FilePath (Join-Path $RepoRoot ".venv\Scripts\python.exe") `
    -ArgumentList "-m", "uvicorn", "backend.app.main:app", "--host", "127.0.0.1", "--port", "8000" `
    -WorkingDirectory (Join-Path $RepoRoot "backend_gateway") `
    -PassThru

$frontendProc = Start-Process -FilePath "npm.cmd" `
    -ArgumentList "run", "dev", "--", "--port", "3000" `
    -WorkingDirectory $frontendDir `
    -PassThru

Write-Host ""
Write-Host "Live Security Guard is starting:"
Write-Host "  - Frontend UI : http://127.0.0.1:3000"
Write-Host "  - Backend API : http://127.0.0.1:8000"
Write-Host "  - OpenAPI Docs: http://127.0.0.1:8000/docs"
Write-Host "Press Ctrl+C to stop both processes."

try {
    Wait-Process -Id $backendProc.Id, $frontendProc.Id
} finally {
    if (-not $backendProc.HasExited) { Stop-Process -Id $backendProc.Id -Force -ErrorAction SilentlyContinue }
    if (-not $frontendProc.HasExited) { Stop-Process -Id $frontendProc.Id -Force -ErrorAction SilentlyContinue }
}

