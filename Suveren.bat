@echo off
rem Run Suveren from the source code: installs it on first launch, then opens the
rem same menu as Suveren.exe (`suveren menu`), so both look and behave alike.
rem "<nul" matters: without it chcp swallows the rest of the input stream.
chcp 65001 >nul <nul
cd /d "%~dp0"
title Suveren
setlocal
rem Existing installations need one refresh for the hash-pinned build backend.
set "deps_marker=.venv\.deps-4"

rem A working project interpreter takes precedence even if only the Store alias is on PATH.
if exist ".venv\Scripts\python.exe" goto :existing_venv
rem Never replace or delete an unrecognized environment.
if exist ".venv" goto :old_venv
py -3.13 -c "import sys; sys.exit(sys.version_info < (3, 11))" >nul 2>nul
if not errorlevel 1 goto :make_313
py -3 -c "import sys; sys.exit(sys.version_info < (3, 11))" >nul 2>nul
if not errorlevel 1 goto :make_py
python -c "import sys; sys.exit(sys.version_info < (3, 11))" >nul 2>nul
if errorlevel 1 goto :no_python
python -m venv ".venv" || goto :install_failed
goto :install
:make_313
py -3.13 -m venv ".venv" || goto :install_failed
goto :install
:make_py
py -3 -m venv ".venv" || goto :install_failed
goto :install

:existing_venv
".venv\Scripts\python.exe" -c "import sys; sys.exit(sys.version_info < (3, 11) or sys.prefix == sys.base_prefix)" >nul 2>nul
if errorlevel 1 goto :old_venv
if exist "%deps_marker%" (
    ".venv\Scripts\python.exe" -m suveren --version >nul 2>nul
    if not errorlevel 1 goto :run
)
:install
echo Устанавливаю Suveren и зависимости, это займёт около минуты...
".venv\Scripts\python.exe" -m pip install -q --disable-pip-version-check --log .venv\install.log --require-hashes -r packaging\requirements-browser.txt -r packaging\requirements-build.txt || goto :install_failed
".venv\Scripts\python.exe" -m pip install -q --disable-pip-version-check --log .venv\install.log --no-index --no-build-isolation --no-deps -e . || goto :install_failed
type nul > "%deps_marker%" || goto :install_failed
:run
if /I "%~1"=="--version" goto :version
".venv\Scripts\python.exe" -m suveren menu
exit /b %errorlevel%
:version
".venv\Scripts\python.exe" -m suveren --version
exit /b %errorlevel%

:no_python
echo.
echo Не найден работающий Python 3.11 или новее. Псевдоним Microsoft Store не заменяет Python.
echo Установите Python с https://www.python.org/downloads/ с лаунчером py
echo или скачайте готовый Suveren.exe: https://github.com/marsilid/suveren/releases
if /I not "%~1"=="--version" pause
exit /b 1

:old_venv
echo.
echo Папка .venv уже существует, но в ней нет работающего окружения Python 3.11+.
echo Она не изменена. Переименуйте её, например в .venv-backup, и запустите Suveren.bat снова.
if /I not "%~1"=="--version" pause
exit /b 1

:install_failed
echo.
echo Не получилось установить зависимости. Последние строки журнала установки:
echo.
if exist ".venv\install.log" powershell -NoProfile -Command "Get-Content -Tail 12 '.venv\install.log'"
echo.
echo Частые причины:
echo   - нет интернета или он идёт через прокси: проверь, открывается ли https://pypi.org
echo   - "THESE PACKAGES DO NOT MATCH THE HASHES": файл скачался не целиком или подменён,
echo     запусти ещё раз; если повторяется, сообщи на github.com/marsilid/suveren/issues
echo   - проверь журнал антивируса и происхождение скачанного архива; не отключай защиту
echo Полный журнал: .venv\install.log. Можно скачать готовый Suveren.exe:
echo https://github.com/marsilid/suveren/releases
if /I not "%~1"=="--version" pause
exit /b 1
