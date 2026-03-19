@echo off
echo.
echo  =========================================
echo    SecureEye - Security Audit Platform
echo  =========================================
echo.
echo  Installing dependencies...
pip install fastapi uvicorn python-multipart reportlab deepface tf-keras opencv-python python-nmap 2>nul

echo.
echo  Starting server...
echo  Open http://localhost:8000 in your browser
echo.
cd backend
python main.py
pause
