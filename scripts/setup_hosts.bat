@echo off
chcp 949 >nul 2>&1
setlocal enabledelayedexpansion

:: SYW2+ hosts setup script
:: Overrides hqteam.hqteam.net / chat.hqteam.net to a given IP
:: Idempotent: updates existing entries or adds new ones

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [!] Run as Administrator
    pause
    exit /b 1
)

if "%~1"=="" (
    set /p SERVER_IP="Server IP: "
) else (
    set "SERVER_IP=%~1"
)

if "!SERVER_IP!"=="" (
    echo [!] No IP address given.
    pause
    exit /b 1
)

set "HOSTS=%SystemRoot%\System32\drivers\etc\hosts"
set "DOMAINS=hqteam.hqteam.net chat.hqteam.net"

for %%D in (%DOMAINS%) do (
    set "FOUND=0"
    findstr /i /r /c:"[ 	]%%D$" /c:"[ 	]%%D " "%HOSTS%" >nul 2>&1
    if !errorlevel! equ 0 (
        set "FOUND=1"
    )

    if !FOUND! equ 1 (
        set "TMPFILE=%HOSTS%.tmp"
        findstr /i /v /r /c:"[ 	]%%D$" /c:"[ 	]%%D " "%HOSTS%" > "!TMPFILE!"
        copy /y "!TMPFILE!" "%HOSTS%" >nul
        del "!TMPFILE!"
    )

    >>"%HOSTS%" echo !SERVER_IP!	%%D
    if !FOUND! equ 1 (
        echo [*] Updated: %%D -^> !SERVER_IP!
    ) else (
        echo [+] Added:   %%D -^> !SERVER_IP!
    )
)

echo.
echo Flushing DNS cache...
ipconfig /flushdns >nul 2>&1
echo Done.
pause
