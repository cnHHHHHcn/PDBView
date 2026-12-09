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
rem Reading the registry backfired before: some machines leave a
rem WindowsSdkDir pointing at an uninstalled version, and reg.exe may even be
rem blocked by policy. Probe the filesystem instead and require um\windows.h.
set "SDKROOT="
for %%r in (
  "%ProgramFiles(x86)%\Windows Kits\10"
  "%ProgramFiles%\Windows Kits\10"
  "%ProgramFiles(x86)%\Windows Kits\8.1"
) do if not defined SDKROOT if exist "%%~r\Include" set "SDKROOT=%%~r"
if not defined SDKROOT goto :no_sdk
set "SDKVER="
for /f "delims=" %%d in ('dir /b /ad /o-n "%SDKROOT%\Include" 2^>nul') do (
  if not defined SDKVER if exist "%SDKROOT%\Include\%%d\um\windows.h" set "SDKVER=%%d"
)
if not defined SDKVER goto :no_sdk
echo [3/5] Windows SDK: %SDKVER%  (%SDKROOT%)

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
rem Every source path needs its own directory prefix: without one, "main.cpp"
rem resolves against the caller's cwd (e.g. the repo root) and fails.
cl -nologo -utf-8 -EHsc -std:c++20 -O2 -MT -I "%HERE%src" ^
   "%HERE%main.cpp" "%HERE%src\PDBParser.cpp" "%HERE%src\PDBSymbol.cpp" ^
   -link diaguids.lib ole32.lib oleaut32.lib ^
   -out:"%HERE%PDBView.Export.exe"
if errorlevel 1 goto :build_failed

if not exist "%HERE%PDBView.Export.exe" goto :build_failed

rem msdia140.dll must sit next to the exporter (registration-free loading)
if exist "%DIA%\bin\amd64\msdia140.dll" copy /y "%DIA%\bin\amd64\msdia140.dll" "%HERE%msdia140.dll" >nul

del /q "%HERE%*.obj" 2>nul
del /q "%HERE%*.ilk" 2>nul
del /q "%HERE%*.exe.manifest" 2>nul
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
echo [ERROR] Windows SDK not found, or its headers are incomplete.
echo         %SDKROOT%\Include needed a version folder containing um\windows.h
echo In the Visual Studio Installer, open "Desktop development with C++" and
echo make sure "Windows 10/11 SDK" is ticked, then rerun this script.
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
