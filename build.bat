@echo off
rem Builds packsync.jar (needs a JDK 17+). Output runs on Java 17+, i.e. Minecraft 1.18+.
rem Usage: build.bat [folder]
rem If folder\installer.properties exists (default folder: this one; copy installer.properties.example), its defaults
rem and icon (path relative to that folder) are baked into the jar.
setlocal
if "%~1"=="" (set "CFG=%~dp0.") else (set "CFG=%~f1")
if not "%~1"=="" if not exist "%CFG%\installer.properties" ( echo "%CFG%\installer.properties" not found & exit /b 1 )
cd /d "%~dp0"
if exist build rmdir /s /q build
mkdir build\classes
dir /s /b src\*.java > build\sources.txt
javac --release 17 -encoding UTF-8 -d build\classes @build\sources.txt || exit /b 1
set "ICON="
if exist "%CFG%\installer.properties" (
    copy /y "%CFG%\installer.properties" build\classes\packsync-installer.properties >nul
    for /f "usebackq tokens=1,* delims==" %%a in (`findstr /r /b /c:"icon *=" "%CFG%\installer.properties"`) do set "ICON=%%b"
)
if defined ICON for /f "tokens=*" %%i in ("%ICON%") do set "ICON=%%i"
if defined ICON (
    pushd "%CFG%"
    if not exist "%ICON%" ( echo installer.properties: icon file "%ICON%" not found & popd & exit /b 1 )
    copy /y "%ICON%" "%~dp0build\classes\packsync-icon.png" >nul
    popd
    echo Baked in installer.properties and icon %ICON%
)
jar --create --file packsync.jar --manifest MANIFEST.MF -C build\classes . || exit /b 1
echo Built %CD%\packsync.jar
