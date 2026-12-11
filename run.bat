@echo off
setlocal
cd /d "%~dp0"
title AI Log Analyzer

echo ============================================================
echo   AI Log Analyzer - launcher
echo ============================================================
echo.

REM --- Pick a Python interpreter (.venv if present, else py/python) ---
set "PY=python"
if exist ".venv\Scripts\python.exe" set "PY=.venv\Scripts\python.exe"
if "%PY%"=="python" (
    py -3.12 --version >nul 2>&1 && set "PY=py -3.12"
)
%PY% --version >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Python 3.12+ was not found in PATH.
    echo         Install it from https://www.python.org/downloads/ and re-run.
    pause
    exit /b 1
)
for /f "delims=" %%V in ('%PY% --version 2^>^&1') do echo [OK] Using %%V

REM --- Create .env from the example on first run (app has same defaults) ---
if not exist ".env" if exist ".env.example" (
    copy /Y ".env.example" ".env" >nul
    echo [OK] Created .env from .env.example
)

REM --- Install dependencies if anything importable is missing ---
%PY% -c "import fastapi, uvicorn, drain3, httpx, pydantic_settings" >nul 2>&1
if errorlevel 1 (
    echo [..] Dependencies missing - installing from requirements.txt ...
    %PY% -m pip install -r requirements.txt
    if errorlevel 1 (
        echo [ERROR] pip install failed. See the output above.
        pause
        exit /b 1
    )
    echo [OK] Dependencies installed
) else (
    echo [OK] Dependencies already installed
)

REM --- Start Ollama server if it is not listening yet ---
where ollama >nul 2>&1
if errorlevel 1 (
    echo [WARN] 'ollama' not found in PATH - the API will run with the
    echo        deterministic fallback report. Install Ollama from
    echo        https://ollama.com and pull the model, e.g.:
    echo            ollama pull qwen4:35b-a3b-q4_K_M
) else (
    netstat -ano | findstr ":11434" | findstr "LISTENING" >nul
    if errorlevel 1 (
        echo [..] Starting Ollama server in a separate window ...
        start "Ollama Server" /min ollama serve
        timeout /t 3 /nobreak >nul
        echo [OK] Ollama serve started ^(minimized window^)
    ) else (
        echo [OK] Ollama is already running on port 11434
    )
)

echo.
echo [..] Starting uvicorn on http://127.0.0.1:8000  (Ctrl+C to stop)
echo      Web UI: http://127.0.0.1:8000     API docs: http://127.0.0.1:8000/docs
echo.
%PY% -m uvicorn app.main:app --host 127.0.0.1 --port 8000

echo.
echo [..] Server stopped.
pause
endlocal
