<#
Installs devflow on Windows and registers it with the agent CLIs and IDEs
found here.

    irm https://raw.githubusercontent.com/jholhewres/devflow/main/install.ps1 | iex

With options, for one run:

    & ([scriptblock]::Create((irm https://raw.githubusercontent.com/jholhewres/devflow/main/install.ps1))) -DryRun

What it does, in order, and nothing else:

  1. asks GitHub for the newest release with a Windows build, or takes
     -Version;
  2. downloads its zip and checksums.txt;
  3. with minisign installed, refuses to go on unless checksums.txt is
     signed by devflow's release key; without it, says it was not checked;
  4. refuses to go on unless the zip matches its checksum;
  5. puts devflow.exe in %USERPROFILE%\.local\bin (or -BinDir), and that
     folder on your own PATH;
  6. runs `devflow register`, which adds devflow to each tool found. Run
     again, it changes only what differs.

Checks run in the `sh` of Git for Windows: https://git-scm.com/download/win
#>
param(
    # Only these: claude, codex, gemini, cursor, opencode, vscode.
    [string]$Tools = '',
    # That release instead of the newest.
    [string]$Version = $env:DEVFLOW_VERSION,
    [string]$BinDir = $env:DEVFLOW_BIN_DIR,
    # A local zip or devflow.exe, no download.
    [string]$From = '',
    # The binary only.
    [switch]$NoRegister,
    # Download and verify, then say what would change.
    [switch]$DryRun,
    # Take devflow out of the tools, then the binary.
    [switch]$Uninstall
)

$Repo = 'jholhewres/devflow'
# devflow's release key, minisign's: release.pub in the repository, which a
# test keeps equal to this copy.
$ReleaseKey = 'RWQTOZOiXgGYDBHQBCICVyR3H11ac+vgPI4/NBDBaU4J6VG5DKz8RwT5'

function Say([string]$Text) { Write-Host "devflow: $Text" }

function Get-File([string]$Url, [string]$To) {
    Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $To
}

# The newest release with a Windows zip: a stable one first, else a
# pre-release. `releases/latest` may be one of before Windows had a build.
function Find-Version {
    $releases = Invoke-RestMethod -UseBasicParsing -Uri "https://api.github.com/repos/$Repo/releases?per_page=50"
    $built = @($releases | Where-Object {
            $name = "devflow_$($_.tag_name -replace '^v', '')_windows_amd64.zip"
            -not $_.draft -and @($_.assets | Where-Object { $_.name -eq $name }).Count -gt 0
        })
    $found = @(@($built | Where-Object { -not $_.prerelease }) + @($built | Where-Object { $_.prerelease }))
    if ($found.Count -eq 0) { throw 'devflow: no release has a Windows build; pass -Version' }
    return ($found[0].tag_name -replace '^v', '')
}

function Test-Signature([string]$Work, [string]$Base) {
    $minisign = Get-Command minisign -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $minisign) {
        Say 'signature not checked: minisign is not installed (install it and run this again to check it)'
        return
    }
    try { Get-File "$Base/checksums.txt.minisig" "$Work\checksums.txt.minisig" }
    catch { throw 'devflow: the release has no checksums.txt.minisig: refusing to install it unsigned' }
    & $minisign.Source -V -q -m "$Work\checksums.txt" -P $ReleaseKey | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "devflow: checksums.txt is not signed by devflow's release key: refusing to install it"
    }
    Say 'signature verified'
}

# Only devflow.exe, from the top of the zip.
function Expand-Devflow([string]$Zip, [string]$To) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [System.IO.Compression.ZipFile]::OpenRead($Zip)
    try {
        $entry = $archive.GetEntry('devflow.exe')
        if (-not $entry) { throw "devflow: $Zip holds no devflow.exe" }
        [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $To, $true)
    }
    finally { $archive.Dispose() }
}

function Get-Devflow([string]$Work) {
    $exe = "$Work\devflow.exe"
    if ($From) {
        $local = (Resolve-Path -LiteralPath $From).ProviderPath
        if ($local -like '*.zip') { Expand-Devflow $local $exe } else { Copy-Item -LiteralPath $local $exe }
        Say "using $From"
        return $exe
    }
    $wanted = $Version -replace '^v', ''
    if (-not $wanted) { $wanted = Find-Version }
    if ($wanted -notmatch '^[0-9A-Za-z.+-]+$') { throw "devflow: $wanted is not a version" }
    $name = "devflow_${wanted}_windows_amd64.zip"
    $base = "https://github.com/$Repo/releases/download/v$wanted"
    Say "downloading $name"
    try { Get-File "$base/$name" "$Work\$name" } catch { throw "devflow: no $name in release v$wanted" }
    Get-File "$base/checksums.txt" "$Work\checksums.txt"
    Test-Signature $Work $base
    $line = Get-Content "$Work\checksums.txt" | Where-Object { ($_ -split '\s+\*?', 2)[1] -eq $name } | Select-Object -First 1
    if (-not $line) { throw "devflow: checksums.txt does not list $name" }
    $want = ($line -split '\s+')[0]
    $got = (Get-FileHash -Algorithm SHA256 -LiteralPath "$Work\$name").Hash
    if ($want -ne $got) { throw "devflow: $name does not match its checksum: refusing to install it" }
    Say 'checksum verified'
    Expand-Devflow "$Work\$name" $exe
    return $exe
}

# $Dir on the person's own PATH. Read and written unexpanded, so an entry
# such as %JAVA_HOME%\bin stays as it is.
function Add-ToPath([string]$Dir) {
    $key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
    try {
        $path = [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
        $has = $path -split ';' | Where-Object { [Environment]::ExpandEnvironmentVariables($_).TrimEnd('\') -eq $Dir.TrimEnd('\') }
        if (-not $has) {
            $new = (@($path.TrimEnd(';'), $Dir) | Where-Object { $_ }) -join ';'
            $key.SetValue('Path', $new, 'ExpandString')
            # Setting any variable tells the programs already open.
            [Environment]::SetEnvironmentVariable('DEVFLOW_INSTALLING', $null, 'User')
            Say "$Dir is on your PATH now: open a new terminal to find devflow in it"
        }
    }
    finally { $key.Dispose() }
    if (($env:Path -split ';') -notcontains $Dir) { $env:Path = "$Dir;$env:Path" }
}

# $Dir off the person's own PATH.
function Remove-FromPath([string]$Dir) {
    $key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
    try {
        $path = [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
        $kept = $path -split ';' | Where-Object { $_ -and $_.TrimEnd('\') -ne $Dir.TrimEnd('\') }
        $key.SetValue('Path', (@($kept) -join ';'), 'ExpandString')
        [Environment]::SetEnvironmentVariable('DEVFLOW_INSTALLING', $null, 'User')
    }
    finally { $key.Dispose() }
}

function Install-Devflow {
    # Set in here, never in the terminal of who runs `irm | iex`.
    $ErrorActionPreference = 'Stop'
    # The progress bar makes a download many times slower.
    $ProgressPreference = 'SilentlyContinue'
    if (-not [Environment]::Is64BitOperatingSystem) { throw 'devflow: no build for 32-bit Windows' }
    # Windows PowerShell 5.1 may still offer an older TLS first.
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $dir = if ($BinDir) { $BinDir } else { Join-Path $env:USERPROFILE '.local\bin' }
    $dir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($dir)
    $target = Join-Path $dir 'devflow.exe'
    $with = @()
    if ($Tools) { $with += "--tools=$Tools" }
    if ($DryRun) { $with += '--dry-run' }

    if ($Uninstall) {
        if (-not (Test-Path -LiteralPath $target)) { throw "devflow: $target is not there" }
        & $target unregister @with
        if ($LASTEXITCODE -ne 0) { Say 'some tools kept devflow; see above' }
        if ($DryRun) { Say "would remove $target"; return }
        # An agent CLI may still run it: renamed, it is out of the way.
        $old = Join-Path $dir ".devflow-new-$([Guid]::NewGuid().ToString('N')).old"
        Move-Item -LiteralPath $target $old
        Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue
        Say "removed $target"
        if (Test-Path -LiteralPath $old) { Say "still running: delete $old once your agent CLIs are closed" }
        # Anything else in that folder, a script too, keeps it on the PATH.
        if (-not (Get-ChildItem -LiteralPath $dir -Force | Where-Object { $_.Name -notlike '.devflow-new-*' -and $_.Name -ne 'devflow.exe.prev' })) {
            Remove-FromPath $dir
        }
        return
    }

    $work = Join-Path ([IO.Path]::GetTempPath()) "devflow.$([Guid]::NewGuid().ToString('N'))"
    New-Item -ItemType Directory -Path $work | Out-Null
    try {
        $exe = Get-Devflow $work
        $is = & $exe --version
        if ($LASTEXITCODE -ne 0) { throw 'devflow: the binary does not run on this machine' }
        $run = $target
        if ($DryRun) {
            Say "would install $is to $target"
            $run = $exe
        }
        else {
            New-Item -ItemType Directory -Force -Path $dir | Out-Null
            Copy-Item -LiteralPath $exe "$target.new" -Force
            if (Test-Path -LiteralPath $target) {
                # One that runs can be renamed, never replaced; the next
                # `devflow update` clears what is left under this name.
                $old = Join-Path $dir ".devflow-new-$([Guid]::NewGuid().ToString('N')).old"
                Move-Item -LiteralPath $target $old
                try { Move-Item -LiteralPath "$target.new" $target }
                catch { Move-Item -LiteralPath $old $target; throw }
                Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue
            }
            else { Move-Item -LiteralPath "$target.new" $target }
            Say "installed $is to $target"
            Add-ToPath $dir
        }
        if (-not $NoRegister) {
            & $run register "--bin=$target" @with
            if ($LASTEXITCODE -ne 0) { Say 'some tools were not registered; see above' }
        }
        if (-not (Get-Command git -CommandType Application -ErrorAction SilentlyContinue)) {
            Say 'git was not found: devflow needs Git for Windows, whose sh runs the checks (https://git-scm.com/download/win)'
        }
        if (-not $DryRun) {
            Say 'next: run `devflow setup` in your project, which sets it up and switches devflow on with your yes'
        }
    }
    finally { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
}

Install-Devflow
