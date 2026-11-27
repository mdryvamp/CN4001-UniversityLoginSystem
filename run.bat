@echo off
cd /d "%~dp0"
javac UniversityLoginSystem.java
if errorlevel 1 (
    echo.
    echo Compilation failed. Please check that JDK 8 or later is installed.
    pause
    exit /b 1
)
java UniversityLoginSystem
pause
