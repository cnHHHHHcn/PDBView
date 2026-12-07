@echo off
rem PDBView exporter build script (x64)
rem Usage: run "build.cmd" in a terminal, or double click it
rem Requires: Visual Studio 2022/2026 with the "Desktop development with C++"
rem           workload (MSVC + Windows SDK + DIA SDK)
setlocal enabledelayedexpansion

set "HERE=%~dp0"
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"

rem ---------- locate Visual Studio ----------
set "VS="
if exist "%VSWHERE%" (
  for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VS=%%i"
)
if not defined VS (
  for %%p in (
    "%ProgramFiles%\Microsoft Visual Studio\2022\BuildTools"
    "%ProgramFiles%\Microsoft Visual Studio\2022\Community"
    "%ProgramFiles%\Microsoft Visual Studio\2022\Professional"
    "%ProgramFiles%\Microsoft Visual Studio\2022\Enterprise"
    "%ProgramFiles(x86)%\Microsoft Visual Studio\18\BuildTools"
  ) do if not defined VS if exist "%%~p\VC\Tools\MSVC" set "VS=%%~p"
)
if not defined VS goto :no_vs
echo [1/5] VS: %VS%

rem ---------- newest MSVC toolset ----------
set "MSVC="
for /f "delims=" %%d in ('dir /b /ad /o-n "%VS%\VC\Tools\MSVC" 2^>nul') do if not defined MSVC set "MSVC=%VS%\VC\Tools\MSVC\%%d"
if not defined MSVC goto :no_vs
if not exist "%MSVC%\bin\Hostx64\x64\cl.exe" goto :no_vs
echo [2/5] MSVC: %MSVC%

rem ---------- Windows SDK ----------
set "SDKROOT=%WindowsSdkDir%"
if not defined SDKROOT set "SDKROOT=%ProgramFiles(x86)%\Windows Kits\10"
set "SDKVER="
for /f "delims=" %%d in ('dir /b /ad /o-n "%SDKROOT%\Include" 2^>nul') do if not defined SDKVER set "SDKVER=%%d"
if not defined SDKVER goto :no_sdk
echo [3/5] Windows SDK: %SDKVER%

rem ---------- DIA SDK ----------
set "DIA=%VS%\DIA SDK"
if not exist "%DIA%\include\dia2.h" set "DIA=%SDKROOT%\DIA SDK"
if not exist "%DIA%\include\dia2.h" goto :no_dia

rem ---------- build environment (no vcvars needed) ----------
rem PDBParser.h includes "DIA SDK/include/dia2.h" relative to the VS root,
rem so the VS root itself has to be on INCLUDE.
set "INCLUDE=%MSVC%\include;%SDKROOT%\Include\%SDKVER%\ucrt;%SDKROOT%\Include\%SDKVER%\shared;%SDKROOT%\Include\%SDKVER%\um;%VS%"
set "LIB=%MSVC%\lib\x64;%SDKROOT%\Lib\%SDKVER%\ucrt\x64;%SDKROOT%\Lib\%SDKVER%\um\x64;%DIA%\lib\amd64"
set "PATH=%MSVC%\bin\Hostx64\x64;%SDKROOT%\bin\%SDKVER%\x64;%PATH%"

echo [4/5] Compiling
pushd "%HERE%"
cl -nologo -utf-8 -EHsc -std:c++20 -O2 -MT -I src ^
   main.cpp src\PDBParser.cpp src\PDBSymbol.cpp ^
   -link diaguids.lib ole32.lib oleaut32.lib ^
   -out:PDBView.Export.exe
if errorlevel 1 goto :build_failed

if not exist "PDBView.Export.exe" goto :build_failed

rem msdia140.dll must sit next to the exporter (registration-free loading)
if exist "%DIA%\bin\amd64\msdia140.dll" copy /y "%DIA%\bin\amd64\msdia140.dll" msdia140.dll >nul

del /q *.obj 2>nul
del /q PDBView.Export.ilk 2>nul
popd

echo [5/5] Done
echo.
echo   %HERE%PDBView.Export.exe
echo.
echo Try it:  PDBView.Export.exe your.pdb out.json
exit /b 0

:no_vs
echo.
echo [ERROR] Visual Studio C++ toolchain not found.
echo Install "Desktop development with C++" first:
echo   https://visualstudio.microsoft.com/downloads/
exit /b 1

:no_sdk
echo.
echo [ERROR] Windows SDK not found under "%SDKROOT%\Include".
exit /b 1

:no_dia
echo.
echo [ERROR] DIA SDK not found. In the Visual Studio Installer, add the
echo         "C++ profiling tools" component, then rerun this script.
exit /b 1

:build_failed
echo.
echo [ERROR] cl.exe failed, see the messages above.
popd
exit /b 1
