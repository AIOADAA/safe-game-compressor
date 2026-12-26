@echo off
setlocal
title Safe Game Compressor
cd /d "%~dp0" || exit /b 1
echo Keep this window open while using the dashboard.
echo Close the game and launcher before applying changes.
py -3 -c "import sys;sys.exit(sys.version_info < (3,11))" >nul 2>&1
if not errorlevel 1 goto usepy
python -c "import sys;sys.exit(sys.version_info < (3,11))" >nul 2>&1
if errorlevel 1 goto missing
python -m safe_game_compressor webui --port 8765 --open
goto done
:usepy
py -3 -m safe_game_compressor webui --port 8765 --open
:done
if not errorlevel 1 exit /b 0
echo Could not run the dashboard. Check the error above.
echo If port 8765 is busy, try python -m safe_game_compressor webui --port 8766 --open
pause
exit /b 1
:missing
echo Python 3.11 or newer is required. Install Python for Windows and try again.
pause
exit /b 1
