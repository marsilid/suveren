@echo off
setlocal
rem Build a verified dist\Suveren.exe. The launcher avoids the Microsoft Store python alias.
where py >nul 2>nul || (
    echo Python launcher not found. Install Python 3.13 with the Windows launcher.
    exit /b 1
)
py -3.13 "%~dp0build_exe.py"
exit /b %errorlevel%
