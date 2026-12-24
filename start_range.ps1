# ==============================================================================
# SentinelCloud Cyber-Resilience Platform Windows Runner
# Starts:
#   1. Medical Microservices (vitals:5000, dispenser:5001, ehr:5002, billing:5003)
#   2. Authoritative FastAPI + Socket.IO Backend (:5050)
#   3. Next.js Resilience Dashboard (:3000)
# ==============================================================================

Write-Host "======================================================" -ForegroundColor Cyan
Write-Host "   SentinelCloud-Advanced Unified Platform Launcher   " -ForegroundColor Cyan
Write-Host "======================================================" -ForegroundColor Cyan

# 1. Start Medical Microservices
Write-Host "[1/3] Starting Medical Microservices..." -ForegroundColor Yellow
$p1 = Start-Process python -ArgumentList "services/medical/vitals/app.py" -PassThru -NoNewWindow
$p2 = Start-Process python -ArgumentList "services/medical/drug-dispenser/app.py" -PassThru -NoNewWindow
$p3 = Start-Process python -ArgumentList "services/medical/ehr/app.py" -PassThru -NoNewWindow
$p4 = Start-Process python -ArgumentList "services/medical/billing/app.py" -PassThru -NoNewWindow

Start-Sleep -Seconds 1

# 2. Start FastAPI Backend Server
Write-Host "[2/3] Starting Unified Backend on http://localhost:5050..." -ForegroundColor Yellow
$pBackend = Start-Process python -ArgumentList "-m backend.main" -PassThru -NoNewWindow

Start-Sleep -Seconds 2

# 3. Start Next.js Dev Server
Write-Host "[3/3] Starting Resilience Dashboard on http://localhost:3000..." -ForegroundColor Yellow
$pFrontend = Start-Process npx -ArgumentList "next dev -H 0.0.0.0 -p 3000" -PassThru -NoNewWindow

Write-Host "`nSentinelCloud Platform is running!" -ForegroundColor Green
Write-Host "------------------------------------------------------"
Write-Host "  Command Center:       http://localhost:3000" -ForegroundColor Cyan
Write-Host "  Backend API & Docs:   http://localhost:5050/docs" -ForegroundColor Cyan
Write-Host "  Medical Services:"
Write-Host "    - Vitals Monitor:   http://localhost:5000"
Write-Host "    - Drug Dispenser:   http://localhost:5001"
Write-Host "    - Electronic Health:http://localhost:5002"
Write-Host "    - Billing Ledger:   http://localhost:5003"
Write-Host "------------------------------------------------------"
