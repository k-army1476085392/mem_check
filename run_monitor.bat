@echo off
chcp 65001 > nul
cd /d "%~dp0"
python -c "import psutil" 2>nul || (
    echo psutil 설치 중...
    python -m pip install psutil
)
start "" pythonw system_monitor.py
