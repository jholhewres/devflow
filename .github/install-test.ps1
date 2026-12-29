<#
install.ps1 against releases made up here: GitHub's answers are played by
the two functions below, which PowerShell calls before its own commands.

    .github/install-test.ps1 -Exe <devflow.exe>
#>
param([Parameter(Mandatory)][string]$Exe)

$ErrorActionPreference = 'Stop'
$script:Installer = Join-Path $PSScriptRoot '..\install.ps1'
$global:Here = Join-Path $env:RUNNER_TEMP 'an install with spaces'
New-Item -ItemType Directory -Force -Path $Here | Out-Null
$env:USERPROFILE = Join-Path $Here 'home'
New-Item -ItemType Directory -Force -Path $env:USERPROFILE | Out-Null

function Check([bool]$Holds, [string]$What) {
    if (-not $Holds) { throw "failed: $What" }
    Write-Host "ok  $What"
}

# Global: `$script:` in a function is the script that calls it.
$global:Zip = 'devflow_0.15.0_windows_amd64.zip'
$staged = Join-Path $Here 'staged'
New-Item -ItemType Directory -Force -Path $staged | Out-Null
Copy-Item $Exe (Join-Path $staged 'devflow.exe')
Compress-Archive -Path (Join-Path $staged 'devflow.exe') -DestinationPath (Join-Path $Here $Zip) -Force
$global:Sum = (Get-FileHash -Algorithm SHA256 (Join-Path $Here $Zip)).Hash.ToLower()
$global:Asked = @()

# The newest is a pre-release, the oldest has no Windows zip.
function Invoke-RestMethod {
    ConvertFrom-Json @'
[
  {"tag_name": "v0.16.0-rc.1", "draft": false, "prerelease": true, "assets": [{"name": "devflow_0.16.0-rc.1_linux_amd64.tar.gz"}]},
  {"tag_name": "v0.15.0", "draft": false, "prerelease": false, "assets": [{"name": "devflow_0.15.0_windows_amd64.zip"}, {"name": "checksums.txt"}]},
  {"tag_name": "v0.14.1", "draft": false, "prerelease": false, "assets": [{"name": "devflow_0.14.1_linux_amd64.tar.gz"}]}
]
'@
}
function Invoke-WebRequest([switch]$UseBasicParsing, [string]$Uri, [string]$OutFile) {
    $global:Asked += $Uri
    if ($Uri -like '*.zip') { Copy-Item (Join-Path $global:Here $global:Zip) $OutFile; return }
    if ($Uri -like '*/checksums.txt') { Set-Content $OutFile "$global:Sum  $global:Zip"; return }
    throw "404 $Uri"
}

$bin = Join-Path $env:USERPROFILE '.local\bin\devflow.exe'
& $Installer -DryRun -NoRegister
Check (-not (Test-Path $bin)) 'a dry run installs nothing'
Check ($Asked[0] -like '*/v0.15.0/devflow_0.15.0_windows_amd64.zip') 'the newest release with a Windows zip is found'

& $Installer -NoRegister
Check (Test-Path $bin) 'it installs under the profile'
$path = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment').GetValue('Path')
Check ($path -like "*$(Split-Path $bin)*") 'its folder is on the PATH'

# A server an agent CLI holds open.
$start = New-Object System.Diagnostics.ProcessStartInfo $bin, 'mcp'
$start.UseShellExecute = $false
$start.RedirectStandardInput = $true
$running = [System.Diagnostics.Process]::Start($start)
& $Installer -NoRegister
Check (-not $running.HasExited) 'the one that ran still runs'
& $bin --version | Out-Null
Check ($LASTEXITCODE -eq 0) 'installed again over one in use'
$global:Sum = '0' * 64
$refused = ''
try { & $Installer -NoRegister } catch { $refused = "$_" }
Check ($refused -like '*does not match its checksum*') 'a zip that is not the one signed is refused'

# Now the one an agent CLI holds open is the one uninstalled.
$start.RedirectStandardInput = $true
$latest = [System.Diagnostics.Process]::Start($start)
& $Installer -Uninstall
Check (-not (Test-Path $bin)) 'uninstalled while in use'
$path = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment').GetValue('Path')
Check ($path -notlike "*$(Split-Path $bin)*") 'its folder is off the PATH'
foreach ($one in $running, $latest) { $one.StandardInput.Close(); $one.WaitForExit() }

# A folder with a tool of the person's own stays on their PATH.
$global:Sum = (Get-FileHash -Algorithm SHA256 (Join-Path $Here $Zip)).Hash.ToLower()
& $Installer -NoRegister
Set-Content (Join-Path (Split-Path $bin) 'deploy.cmd') '@echo off'
& $Installer -Uninstall
$path = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment').GetValue('Path')
Check ($path -like "*$(Split-Path $bin)*") 'a folder with another tool stays on the PATH'
