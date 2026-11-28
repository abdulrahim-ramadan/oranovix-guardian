# Builds the folder "dist\Oranovix Guardian\" (one-folder build) and the
# installer "dist\Oranovix_Guardian_Setup_v<version>.exe", which ships that folder.
# The version comes from src\oranovix_guardian\core\version.py, the only place
# it is written: it goes into the exe (Properties, Details) through a generated
# PyInstaller --version-file, and into the installer as ISCC /DAppVer=<version>.
#
#   powershell -ExecutionPolicy Bypass -File src\build_tools\build.ps1
#   powershell -ExecutionPolicy Bypass -File src\build_tools\build.ps1 -NoInstaller
#   powershell -ExecutionPolicy Bypass -File src\build_tools\build.ps1 -OneFile
#
# The installer needs the one-folder build. A one-file exe runs as a
# windowless bootloader plus the app, which Restart Manager cannot close
# ("DeleteFile failed; code 5"), and it unpacks itself to %TEMP% at every
# start, which antivirus products dislike. -OneFile builds the portable
# "dist\Oranovix Guardian.exe" instead, and no installer.
#
# Needs the project venv (venv\) with the packages of src\requirements.txt
# and PyInstaller, and Inno Setup 6 for the installer.

param([switch]$NoInstaller, [switch]$OneFile)

$ErrorActionPreference = "Stop"
$Root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$Package = Join-Path $Root "src\oranovix_guardian"
Set-Location $Root
$Python = Join-Path $Root "venv\Scripts\python.exe"

# version.py imports nothing, so it runs on its own.
$Version = (& $Python -c "import runpy; print(runpy.run_path(r'src\oranovix_guardian\core\version.py')['APP_VERSION'])").Trim()
if ($LASTEXITCODE -ne 0 -or $Version -notmatch '^\d+\.\d+\.\d+$') { throw "Could not read APP_VERSION from core\version.py" }
Write-Host "Building Oranovix Guardian $Version"

$VersionFile = Join-Path $Root "build\pyinstaller\version_info.txt"
& $Python (Join-Path $PSScriptRoot "version_info.py") $VersionFile
if ($LASTEXITCODE -ne 0) { throw "version_info.py failed with exit code $LASTEXITCODE" }

# Read-only resources go into the bundle (sys._MEIPASS). Data the app writes
# lives in %LOCALAPPDATA%\Oranovix Guardian (core\app_paths.py), so
# rules\custom_rules.json is not bundled.
$PyInstallerArgs = @(
    "-m", "PyInstaller", "--noconfirm", "--clean", "--onedir", "--windowed",
    "--paths", (Join-Path $Root "src"),
    "--name", "Oranovix Guardian",
    "--icon", (Join-Path $Root "assets\icon.ico"),
    "--version-file", $VersionFile,
    "--add-data", "$(Join-Path $Root 'assets');assets",
    "--add-data", "$(Join-Path $Package 'translations');translations",
    "--add-data", "$(Join-Path $Package 'rules\default_rules.json');rules",
    "--collect-all", "bandit",
    "--collect-all", "stevedore",
    "--copy-metadata", "bandit",
    "--hidden-import", "keyring.backends.Windows",
    "--hidden-import", "truststore",
    "--hidden-import", "regex",
    "--hidden-import", "PIL._tkinter_finder",
    "--collect-data", "certifi",
    "--collect-data", "customtkinter",
    "--collect-submodules", "arabic_reshaper",
    "--distpath", (Join-Path $Root "dist"),
    "--workpath", (Join-Path $Root "build\pyinstaller"),
    "--specpath", (Join-Path $Root "build\pyinstaller"),
    (Join-Path $Root "main.py")
)
if ($OneFile) { $PyInstallerArgs[$PyInstallerArgs.IndexOf("--onedir")] = "--onefile" }
& $Python @PyInstallerArgs
if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed with exit code $LASTEXITCODE" }

if ($NoInstaller -or $OneFile) { return }

$Iscc = @(
    "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
    "$env:ProgramFiles\Inno Setup 6\ISCC.exe",
    "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
) | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $Iscc) { throw "Inno Setup 6 (ISCC.exe) not found" }
& $Iscc "/DAppVer=$Version" (Join-Path $PSScriptRoot "installer.iss")
if ($LASTEXITCODE -ne 0) { throw "Inno Setup failed with exit code $LASTEXITCODE" }
