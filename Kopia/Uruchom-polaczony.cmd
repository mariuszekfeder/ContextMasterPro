@echo off
setlocal
cd /d "%~dp0"
python.exe -B -c "import PySide6" >nul 2>nul
if not errorlevel 1 goto python
py.exe -3 -B -c "import PySide6" >nul 2>nul
if not errorlevel 1 goto launcher
for /d %%D in ("%LOCALAPPDATA%\Programs\Python\Python*") do (
    "%%~fD\python.exe" -B -c "import PySide6" >nul 2>nul
    if not errorlevel 1 (
        set "CONTEXT_MASTER_PYTHON=%%~fD\python.exe"
        goto localpython
    )
)
echo Brak dostepnej instalacji Pythona z PySide6.
pause
exit /b 1

:python
python.exe -B "%~dp0ContextManagerApp.py" %*
goto result

:launcher
py.exe -3 -B "%~dp0ContextManagerApp.py" %*
goto result

:localpython
"%CONTEXT_MASTER_PYTHON%" -B "%~dp0ContextManagerApp.py" %*

:result
set "CONTEXT_MASTER_EXIT=%ERRORLEVEL%"
if errorlevel 1 pause
exit /b %CONTEXT_MASTER_EXIT%
