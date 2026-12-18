@echo off
rem Builds packsync.jar (needs JDK 17+ and Maven). Output runs on Java 17+.
rem Usage: build.bat [folder]
setlocal
if "%~1"=="" (set "CFG=%~dp0.") else (set "CFG=%~f1")
cd /d "%~dp0"
if exist build\resources rmdir /s /q build\resources
mkdir build\resources
set "ICON="
if exist "%CFG%\installer.properties" (
    copy /y "%CFG%\installer.properties" build\resources\packsync-installer.properties >nul
    for /f "usebackq tokens=1,* delims==" %%a in (`findstr /r /b /c:"icon *=" "%CFG%\installer.properties"`) do set "ICON=%%b"
)
if defined ICON for /f "tokens=*" %%i in ("%ICON%") do set "ICON=%%i"
if defined ICON (
    pushd "%CFG%"
    if not exist "%ICON%" ( echo installer.properties: icon file "%ICON%" not found & popd & exit /b 1 )
    copy /y "%ICON%" "%~dp0build\resources\packsync-icon.png" >nul
    popd
    echo Baked in installer.properties and icon %ICON%
)
set "KEYS="
if exist "%CFG%\installer.properties" (
    for /f "usebackq tokens=1,* delims==" %%a in (`findstr /r /b /c:"keys *=" "%CFG%\installer.properties"`) do set "KEYS=%%b"
)
if defined KEYS for /f "tokens=*" %%k in ("%KEYS%") do set "KEYS=%%k"
if defined KEYS (
    pushd "%CFG%"
    if not exist "%KEYS%" ( echo installer.properties: keys file "%KEYS%" not found & popd & exit /b 1 )
    copy /y "%KEYS%" "%~dp0build\resources\packsync-keys.json" >nul
    popd
    echo Baked in signing public keys from %KEYS%
) else if exist "%CFG%\packsync-keys.json" (
    copy /y "%CFG%\packsync-keys.json" build\resources\packsync-keys.json >nul
    echo Baked in signing public keys from %CFG%\packsync-keys.json
)
call mvn -q -DskipTests clean package || exit /b 1
copy /y target\packsync-2.0.0.jar packsync.jar >nul
echo Built %CD%\packsync.jar
