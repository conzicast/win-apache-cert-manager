@echo off
setlocal EnableExtensions DisableDelayedExpansion

set "CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
set "SHARED=%~dp0..\src\CertificatiWeb"
set "STAGE=%~dp0..\build\iis"
if not exist "%CSC%" (
    echo Compilatore .NET Framework x64 non trovato.
    exit /b 1
)
if not exist "%STAGE%\" mkdir "%STAGE%"
if errorlevel 1 exit /b 1

"%CSC%" /nologo /target:winexe /optimize+ /platform:x64 /define:IIS_BUILD /main:IisCertificati.Program ^
    /win32manifest:"%~dp0src\app.manifest" ^
    /reference:System.dll /reference:System.Core.dll /reference:System.Drawing.dll /reference:System.Windows.Forms.dll ^
    /reference:System.Management.dll /reference:System.ServiceProcess.dll /reference:System.Xml.Linq.dll /reference:Microsoft.CSharp.dll ^
    /reference:System.Runtime.Serialization.dll ^
    /out:"%STAGE%\GestioneCertificatiIIS.exe" ^
    "%SHARED%\Program.cs" "%SHARED%\ApachePort80.cs" "%SHARED%\PublicDnsPreflight.cs" "%~dp0src\Program.cs" "%~dp0src\Version.cs" ^
    "%~dp0src\ChallengeListener.cs" "%~dp0src\IisBindings.cs" "%~dp0src\IisRenewal.cs"
if errorlevel 1 exit /b 1

copy /y "%~dp0release\AggiornaCertificatiIIS.bat" "%STAGE%\" >nul
if errorlevel 1 exit /b 1
copy /y "%~dp0release\LEGGIMI-IIS.txt" "%STAGE%\" >nul
if errorlevel 1 exit /b 1
echo Build IIS completata in "%STAGE%".
