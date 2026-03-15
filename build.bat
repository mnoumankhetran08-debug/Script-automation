@echo off
echo Cleaning old builds...
if exist build rmdir /s /q build
if exist dist rmdir /s /q dist

echo Installing requirements...
pip install -r requirements.txt

echo Building EXE...
pyinstaller --onefile --windowed --name "Pakistan_IPs_Scan_Evening_Report" main.py

echo.
echo Done: dist\Pakistan_IPs_Scan_Evening_Report.exe
pause
