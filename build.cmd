@echo off
rem PDBView desktop app build script
rem Requires: .NET 8 SDK or newer   (https://dotnet.microsoft.com/download)
rem
rem Output: dist\PDBView.exe  plus  WebView2Loader.dll and runtimes\
rem
rem Note: WebView2's native loader must stay OUTSIDE the single-file bundle,
rem       otherwise the renderer process dies on startup (exit code 5) on
rem       machines with a locked-down sandbox policy. That is why this is a
rem       small folder instead of one loose exe.
setlocal

set "ROOT=%~dp0"
set "DIST=%ROOT%dist"

where dotnet >nul 2>&1
if errorlevel 1 goto :no_dotnet

echo [1/3] Checking the C++ exporter
if not exist "%ROOT%native\PDBView.Export.exe" (
  echo       not built yet, running native\build.cmd first
  call "%ROOT%native\build.cmd"
  if errorlevel 1 goto :no_exporter
)
if not exist "%ROOT%native\msdia140.dll" goto :no_exporter

echo [2/3] Publishing the desktop app
rem --configfile pins restore to nuget.org only. A stale local feed on the
rem user's machine (e.g. a deleted folder) otherwise fails with NU1301 even
rem though this project only needs Microsoft.Web.WebView2.
dotnet publish "%ROOT%desktop\PDBView.Desktop\PDBView.Desktop.csproj" ^
  -c Release -r win-x64 --self-contained true ^
  -p:PublishSingleFile=true ^
  -p:EnableCompressionInSingleFile=true ^
  -p:IncludeNativeLibrariesForSelfExtract=false ^
  --configfile "%ROOT%NuGet.config" ^
  -o "%DIST%"
if errorlevel 1 goto :failed

echo [3/3] Done
echo.
echo   %DIST%\PDBView.Export.exe
echo.
echo Run it:  dist\PDBView.exe your.pdb
exit /b 0

:no_dotnet
echo.
echo [ERROR] .NET SDK not found.
echo Install the .NET 8 SDK (or newer):
echo   https://dotnet.microsoft.com/download
exit /b 1

:no_exporter
echo.
echo [ERROR] native\PDBView.Export.exe or msdia140.dll missing.
echo Run native\build.cmd directly to see why it failed.
exit /b 1

:failed
echo.
echo [ERROR] dotnet publish failed, see the messages above.
echo If it mentions NU1301, a package source is unreachable; this script
echo already limits restore to nuget.org via NuGet.config.
exit /b 1
