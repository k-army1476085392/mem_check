@echo off
chcp 65001 > nul
cd /d "%~dp0"

where python >nul 2>nul
if errorlevel 1 goto no_python

echo.
echo [1/3] 필요한 패키지 설치 중...
python -m pip install --upgrade pyinstaller psutil
if errorlevel 1 goto fail

echo.
echo [2/3] 실행 파일 만드는 중... 1~2분 정도 걸립니다.
set ICON_OPT=
if exist monitor.ico set ICON_OPT=--icon monitor.ico
python -m PyInstaller --onefile --noconsole --clean --noconfirm --name SystemMonitor %ICON_OPT% system_monitor.py
if errorlevel 1 goto fail

echo.
echo [3/3] 정리 중...
copy /y "dist\SystemMonitor.exe" "SystemMonitor.exe" >nul
if errorlevel 1 goto fail
rmdir /s /q build 2>nul
rmdir /s /q dist 2>nul
del /q SystemMonitor.spec 2>nul

echo.
echo ==========================================
echo  완료! 이 폴더에 SystemMonitor.exe 가 생겼습니다.
echo  다른 컴퓨터에는 이 exe 파일 하나만 옮기면 됩니다.
echo ==========================================
pause
exit /b 0

:no_python
echo Python이 설치되어 있지 않습니다.
echo python.org 에서 설치할 때 "Add Python to PATH" 를 꼭 체크하세요.
pause
exit /b 1

:fail
echo.
echo 오류가 발생했습니다. 위의 메시지를 확인해 주세요.
pause
exit /b 1
