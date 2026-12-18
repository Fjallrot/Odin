# Odin Windows one-line installer — hosted at https://odin.fjallrot.com/install.ps1
# Usage: irm https://odin.fjallrot.com/install.ps1 | iex
$ErrorActionPreference = "Stop"

$Repo = if ($env:ODIN_REPO) { $env:ODIN_REPO } else { "Fjallrot/Odin" }
$InstallDir = if ($env:ODIN_INSTALL_DIR) { $env:ODIN_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "Odin\bin" }
$Url = "https://github.com/$Repo/releases/latest/download/odin-windows-x86_64.zip"

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("odin-install-" + [System.Guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

try {
    $ZipPath = Join-Path $TmpDir "odin.zip"
    Write-Host "Downloading Odin for Windows..."
    Invoke-WebRequest -Uri $Url -OutFile $ZipPath -UseBasicParsing

    Expand-Archive -Path $ZipPath -DestinationPath $TmpDir -Force
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

    $BinPath = Join-Path $InstallDir "odin.exe"
    Move-Item -Path (Join-Path $TmpDir "odin.exe") -Destination $BinPath -Force
    Write-Host "Installed Odin to $BinPath"

    # Add to User PATH if not already present
    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if ($UserPath -notlike "*$InstallDir*") {
        $NewPath = if ([string]::IsNullOrEmpty($UserPath)) { $InstallDir } else { "$UserPath;$InstallDir" }
        [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
        Write-Host "Added $InstallDir to your User PATH."
    }

    Write-Host ""
    Write-Host "Configuring AI platforms & silent Windows Startup..."
    & $BinPath install --all

    # Launch Odin silently in the system tray (no console window)
    Start-Process -FilePath $BinPath -ArgumentList "daemon" -WindowStyle Hidden
    Write-Host "Odin is now watching quietly in your Windows system tray!"
} finally {
    Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
}
