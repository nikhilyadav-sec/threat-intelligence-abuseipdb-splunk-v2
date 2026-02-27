@echo off
setlocal

if not exist "logs" mkdir logs
set TS=%date:~-4%%date:~-7,2%%date:~-10,2%_%time:~0,2%%time:~3,2%
set TS=%TS: =0%
set LOGFILE=logs\scheduled_update_%TS%.log

call venv\Scripts\activate.bat
python scripts\ioc_pipeline.py >> "%LOGFILE%" 2>&1
set EXIT_CODE=%ERRORLEVEL%

echo Completed with exit code %EXIT_CODE% >> "%LOGFILE%"
echo Log file: %LOGFILE%

endlocal & exit /b %EXIT_CODE%

