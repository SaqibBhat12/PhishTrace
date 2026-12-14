@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment not found. Run SETUP_PHISHTRACE.bat first.
  pause
  exit /b 1
)
echo Starting PhishTrace from: %CD%
echo Open http://127.0.0.1:5000 in your browser.
echo Press Ctrl+C in this window to stop the server.
".venv\Scripts\python.exe" app.py
if errorlevel 1 (
  echo PhishTrace stopped with an error. Check that no other server is using port 5000.
  pause
)
endlocal
