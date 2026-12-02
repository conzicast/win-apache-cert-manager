@echo off
setlocal EnableExtensions DisableDelayedExpansion
set "APP=%~dp0GestioneCertificatiIIS.exe"
if not exist "%APP%" (
    echo Eseguibile IIS assente accanto al batch.
    exit /b 1
)
start "" /wait "%APP%" --renew-all
set "RESULT=%ERRORLEVEL%"
if "%RESULT%"=="0" (
    echo Controllo IIS completato.
) else (
    echo Controllo IIS con errori. Consultare il file mensile in "%~dp0logs".
)
exit /b %RESULT%
