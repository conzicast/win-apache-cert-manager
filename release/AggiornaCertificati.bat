@echo off
setlocal EnableExtensions DisableDelayedExpansion

rem Avvia il controllo e il rinnovo di tutti i certificati HTTPS configurati.
rem Per l'uso pianificato, eseguire questa procedura con privilegi elevati.

set "APP=%~dp0GestioneCertificati.exe"

if not exist "%APP%" (
    echo ERRORE: GestioneCertificati.exe non trovato accanto al file batch.
    exit /b 1
)

echo Avvio controllo periodico dei certificati...
start "" /wait "%APP%" --renew-all --report-renewal
set "RESULT=%ERRORLEVEL%"

if "%RESULT%"=="10" goto updated
if "%RESULT%"=="11" goto updated
goto finish

:updated
call :restart_mail
if errorlevel 1 set "RESULT=1"
if "%RESULT%"=="10" set "RESULT=0"
if "%RESULT%"=="11" set "RESULT=1"

:finish
if "%RESULT%"=="0" (
    echo Controllo completato correttamente.
) else (
    echo Controllo concluso con errori. Consultare "%~dp0logs\GestioneCertificati-AAAA-MM.log".
)

exit /b %RESULT%

:restart_mail
"%SystemRoot%\System32\sc.exe" query hMailServer >nul 2>&1
set "SC_RESULT=%ERRORLEVEL%"
if "%SC_RESULT%"=="1060" (
    echo hMailServer non installato. Riavvio posta saltato.
    exit /b 0
)
if not "%SC_RESULT%"=="0" (
    echo ERRORE: impossibile verificare il servizio hMailServer.
    exit /b 1
)

echo Riavvio hMailServer dopo l'aggiornamento dei certificati...
"%SystemRoot%\System32\net.exe" stop hMailServer <nul
if errorlevel 1 (
    echo ERRORE: arresto hMailServer non riuscito.
    exit /b 1
)
"%SystemRoot%\System32\net.exe" start hMailServer <nul
if errorlevel 1 (
    echo ERRORE: avvio hMailServer non riuscito. Verificare subito il servizio.
    exit /b 1
)
exit /b 0
