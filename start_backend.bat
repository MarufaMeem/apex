@echo off
REM ACSO Backend Startup Script
REM Ensures both the acso package root and the backend app are on PYTHONPATH.

set PYTHONPATH=%~dp0;%~dp0webapp\backend
cd /d "%~dp0"
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --log-level info
