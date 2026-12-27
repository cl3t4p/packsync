@echo off
rem Builds packsync.jar via Gradle wrapper (needs JDK 17+). Output is a single self-contained jar
rem with shaded, minimized Bouncy Castle ML-DSA-87 verifier that runs on Java 17+.
rem Usage: build.bat [--allow-no-keys] [folder]
rem If folder\installer.properties, icon, or packsync-keys.json exists (default folder: this one),
rem they are baked into packsync.jar. Fails by default if no signing public keys are found unless
rem --allow-no-keys is passed explicitly.
setlocal
set "ALLOW_NO_KEYS="
set "FOLDER_ARG="
:parse_args
if "%~1"=="" goto args_done
if "%~1"=="--allow-no-keys" (
    set "ALLOW_NO_KEYS=-PallowNoKeys=true"
    shift
    goto parse_args
)
if not defined FOLDER_ARG (
    set "FOLDER_ARG=%~f1"
    shift
    goto parse_args
)
echo Usage: build.bat [--allow-no-keys] [folder] >&2
exit /b 2
:args_done

cd /d "%~dp0"
set "GRADLE_ARGS=-q -PjarName=packsync.jar"
if defined FOLDER_ARG set "GRADLE_ARGS=%GRADLE_ARGS% -Ppack=%FOLDER_ARG%"
if defined ALLOW_NO_KEYS set "GRADLE_ARGS=%GRADLE_ARGS% %ALLOW_NO_KEYS%"

call gradlew.bat %GRADLE_ARGS% clean shadowJar || exit /b 1
copy /y build\libs\packsync.jar packsync.jar >nul || exit /b 1
echo Built %CD%\packsync.jar
