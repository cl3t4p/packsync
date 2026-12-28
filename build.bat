@echo off
rem Builds packsync-core.jar (updatable runner) and packsync.jar (immutable bootstrapper) via Gradle wrapper (JDK 17+).
rem Usage: build.bat [--allow-no-keys] [--allow-legacy-keys] [--root <packsync-root.json>] [folder]
setlocal
set "ALLOW_NO_KEYS="
set "ALLOW_LEGACY_KEYS="
set "ROOT_ARG="
set "FOLDER_ARG="
:parse_args
if "%~1"=="" goto args_done
if "%~1"=="--allow-no-keys" (
    set "ALLOW_NO_KEYS=-PallowNoKeys=true"
    shift
    goto parse_args
)
if "%~1"=="--allow-legacy-keys" (
    set "ALLOW_LEGACY_KEYS=-PallowLegacyKeys=true"
    shift
    goto parse_args
)
if "%~1"=="--root" (
    if "%~2"=="" (
        echo missing value for --root >&2
        exit /b 2
    )
    set "ROOT_ARG=%~f2"
    shift
    shift
    goto parse_args
)
if not defined FOLDER_ARG (
    set "FOLDER_ARG=%~f1"
    shift
    goto parse_args
)
echo Usage: build.bat [--allow-no-keys] [--allow-legacy-keys] [--root ^<file^>] [folder] >&2
exit /b 2
:args_done

cd /d "%~dp0"
set "GRADLE_ARGS=-q -PjarName=packsync.jar"
if defined FOLDER_ARG set "GRADLE_ARGS=%GRADLE_ARGS% -Ppack=%FOLDER_ARG%"
if defined ROOT_ARG set "GRADLE_ARGS=%GRADLE_ARGS% -Proot=%ROOT_ARG%"
if defined ALLOW_NO_KEYS set "GRADLE_ARGS=%GRADLE_ARGS% %ALLOW_NO_KEYS%"
if defined ALLOW_LEGACY_KEYS set "GRADLE_ARGS=%GRADLE_ARGS% %ALLOW_LEGACY_KEYS%"

call gradlew.bat %GRADLE_ARGS% clean shadowJar || exit /b 1
copy /y build\libs\packsync-core.jar packsync-core.jar >nul || exit /b 1
copy /y build\libs\packsync.jar packsync.jar >nul || exit /b 1
echo Built %CD%\packsync-core.jar
echo Built %CD%\packsync.jar
