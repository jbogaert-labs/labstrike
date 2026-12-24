# =============================================================================
# LabStrike: one-line install and update for Windows
# =============================================================================
#   irm https://docs.jbogaert.be/labstrike/install.ps1 | iex
#
# Only scan systems you own, or whose owner gave you written permission.
#
# What it does:
#   1. checks CPU architecture, RAM and free disk space against the requirements in
#      the documentation;
#   2. offers to install Docker Desktop with winget when it is missing (start it and
#      run the command again afterwards);
#   3. downloads compose.yaml of the latest release to %USERPROFILE%\pentest;
#   4. creates .env with random secrets, readable only by you. An existing .env is
#      never overwritten, so the same command also updates;
#   5. pulls the images, starts the app and opens your browser.
#
# Options: $env:INSTALL_DIR, $env:COMPOSE_URL, $env:PORT, $env:APP_TAAL and
#   $env:IGNORE_REQUIREMENTS = '1' (continue below the minimum requirements).
#
# Works with Windows PowerShell 5.1 and PowerShell 7. No secrets are printed. All logic
# is in one function, called on the last line. It returns on an error and never closes
# your PowerShell window.
# =============================================================================

function Install-Pentesting {
    $ErrorActionPreference = 'Stop'
    # The folder keeps its first name, so the same command also updates older installations.
    $Folder = 'pentest'
    $InstallDir = if ($env:INSTALL_DIR) { $env:INSTALL_DIR } else { Join-Path $env:USERPROFILE $Folder }
    $ComposeUrl = if ($env:COMPOSE_URL) { $env:COMPOSE_URL } else { '' }   # empty: the latest release
    $DocsUrl = "https://docs.jbogaert.be/labstrike/"

    # Minimum and recommended requirements (same values as install.sh; more RAM because
    # Docker Desktop itself needs a WSL 2 VM with at least 4 GB).
    $MinRamMb = 4096; $RecRamMb = 8192
    $MinDiskGb = 5;   $RecDiskGb = 20
    $MinCpus = 1;     $RecCpus = 2

    function Say([string]$m)  { Write-Host "==> $m" }
    function Warn([string]$m) { Write-Host "WARNING: $m" -ForegroundColor Yellow }
    function Fail([string]$m) { Write-Host "ERROR: $m" -ForegroundColor Red }

    # Stop below the minimum (unless IGNORE_REQUIREMENTS=1), warn below the recommendation.
    function Test-Min([string]$Name, [double]$Value, [double]$Min, [double]$Rec, [string]$Unit) {
        if ($Value -lt $Min) {
            if ($env:IGNORE_REQUIREMENTS -eq '1') {
                Warn "${Name}: $Value $Unit is below the minimum of $Min $Unit (IGNORE_REQUIREMENTS=1, continuing)."
                return $true
            }
            Fail "${Name}: $Value $Unit is below the minimum of $Min $Unit. Set `$env:IGNORE_REQUIREMENTS='1' to continue anyway."
            return $false
        }
        if ($Value -lt $Rec) { Warn "${Name}: $Value $Unit is below the recommended $Rec $Unit." }
        else { Say "${Name}: $Value $Unit OK" }
        return $true
    }

    # Run a program without showing its output; the caller reads $LASTEXITCODE. With 'Stop',
    # Windows PowerShell 5.1 turns every redirected stderr line (also a mere warning of
    # docker) into an error that ends the script.
    function Invoke-Quiet([scriptblock]$Command) {
        $ErrorActionPreference = 'Continue'
        & $Command *> $null
    }

    # IANA name of the time zone of this PC (e.g. Europe/Paris), or empty when unknown.
    function Get-IanaTimeZone {
        $zone = ''
        try {
            if ($PSVersionTable.PSVersion.Major -ge 6) {
                # .NET 6 or newer (PowerShell 7.2+).
                $found = ''
                if ([TimeZoneInfo]::TryConvertWindowsIdToIanaId([TimeZoneInfo]::Local.Id, [ref]$found)) { $zone = $found }
            } else {
                # Windows PowerShell 5.1: the Windows Runtime knows the IANA name.
                $null = [Windows.Globalization.Calendar, Windows.Globalization, ContentType = WindowsRuntime]
                $zone = (New-Object Windows.Globalization.Calendar).GetTimeZone()
            }
        } catch { $zone = '' }
        # Only a plain zone name goes into .env.
        if ($zone -match '^[A-Za-z0-9_+/-]{1,64}$') { return $zone }
        return ''
    }

    # Random hex string from the cryptographic RNG of .NET.
    function New-HexSecret([int]$Bytes) {
        $buf = New-Object byte[] $Bytes
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        try { $rng.GetBytes($buf) } finally { $rng.Dispose() }
        return (($buf | ForEach-Object { $_.ToString('x2') }) -join '')
    }

    # --- 1. Requirements -------------------------------------------------------------
    $arch = $env:PROCESSOR_ARCHITECTURE
    if ($env:PROCESSOR_ARCHITEW6432) { $arch = $env:PROCESSOR_ARCHITEW6432 }
    if ($arch -notin @('AMD64', 'ARM64')) { Fail "CPU architecture $arch is not supported (amd64 or arm64 required)."; return }
    Say "CPU architecture: $($arch.ToLower()) OK"
    if (-not (Test-Min 'CPU cores' ([Environment]::ProcessorCount) $MinCpus $RecCpus 'core(s)')) { return }
    $ramMb = [math]::Floor((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1MB)
    if (-not (Test-Min 'RAM' $ramMb $MinRamMb $RecRamMb 'MB')) { return }
    $drive = (Split-Path -Qualifier $InstallDir).TrimEnd(':')
    $freeGb = [math]::Floor((Get-PSDrive -Name $drive).Free / 1GB)
    if (-not (Test-Min "Free disk ($drive`:)" $freeGb $MinDiskGb $RecDiskGb 'GB')) { return }

    # --- 2. Docker Desktop ----------------------------------------------------------
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
        Warn 'Docker Desktop is not installed.'
        if (-not (Get-Command winget -ErrorAction SilentlyContinue)) {
            Fail 'winget is not available. Install Docker Desktop from https://docs.docker.com/desktop/setup/install/windows-install/ and run this command again.'
            return
        }
        $answer = Read-Host 'Install Docker Desktop now with winget? [y/N]'
        if ($answer -notmatch '^[yYjJ]') {
            Fail 'Docker Desktop is required. Install it and run this command again.'
            return
        }
        winget install -e --id Docker.DockerDesktop --accept-source-agreements --accept-package-agreements
        if ($LASTEXITCODE -ne 0) { Fail "winget failed (exit code $LASTEXITCODE)."; return }
        # Stop here: at its first start Docker Desktop asks to accept terms and sometimes
        # for a reboot (WSL 2). The script cannot do that for you.
        Write-Host ''
        Write-Host 'Docker Desktop is installed. Start Docker Desktop (sign out/in or reboot if asked),' -ForegroundColor Green
        Write-Host 'wait until it says "Engine running", then run this command again:' -ForegroundColor Green
        Write-Host "  irm $($DocsUrl)install.ps1 | iex"
        return
    }
    # 'docker info' fails when the engine is not running; hide its long error text.
    Invoke-Quiet { docker info }
    if ($LASTEXITCODE -ne 0) {
        Fail 'Docker is installed but not running. Start Docker Desktop, wait until it says "Engine running", and run this command again.'
        return
    }
    # The images are Linux images; Docker Desktop can also be set to Windows containers.
    if ((docker info --format '{{.OSType}}') -eq 'windows') {
        Fail 'Docker is set to Windows containers. Right-click the Docker Desktop icon in the taskbar, choose "Switch to Linux containers" and run this command again.'
        return
    }
    Invoke-Quiet { docker compose version }
    if ($LASTEXITCODE -ne 0) { Fail 'Docker Compose v2 is missing. Update Docker Desktop and run this command again.'; return }
    Say "Docker $(docker version --format '{{.Server.Version}}'), Compose $(docker compose version --short) OK"

    # --- 3. Download compose.yaml ----------------------------------------------------
    Say "Downloading compose.yaml to $InstallDir"
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    $tmp = Join-Path $InstallDir 'compose.yaml.download'
    try {
        # TLS 1.2 explicitly: Windows PowerShell 5.1 may still use TLS 1.0 otherwise.
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        if (-not $ComposeUrl) {
            $tag = (Invoke-RestMethod -UseBasicParsing -Uri 'https://api.github.com/repos/jbogaert-labs/labstrike/releases/latest').tag_name
            if ($tag -notmatch '^v[0-9]') { throw 'no release found' }
            Say "Latest release: $tag"
            $ComposeUrl = "https://raw.githubusercontent.com/jbogaert-labs/labstrike/$tag/deploy/compose.yaml"
        }
        Invoke-WebRequest -UseBasicParsing -Uri $ComposeUrl -OutFile $tmp
    } catch {
        Remove-Item -Force -ErrorAction SilentlyContinue $tmp
        Fail "Could not download compose.yaml of the latest release from github.com ($($_.Exception.Message))"
        return
    }
    # Replace only after a complete download: an interrupted one keeps the previous file.
    Move-Item -Force $tmp (Join-Path $InstallDir 'compose.yaml')

    # --- 4. .env (never overwritten) ---------------------------------------------
    $envPath = Join-Path $InstallDir '.env'
    if (Test-Path $envPath) {
        Say 'Keeping existing .env (never overwritten)'
        # Only add secrets that are missing (.env of an older version); the app does not start
        # without them. Existing lines stay as they are.
        foreach ($secret in @(@('SESSION_SECRET', 48), @('GEHEIM_SLEUTEL', 32))) {
            if (-not (Select-String -Quiet -CaseSensitive -Path $envPath -Pattern "^$($secret[0])=")) {
                Say "Adding missing $($secret[0]) to .env"
                [IO.File]::AppendAllText($envPath, "`n$($secret[0])=$(New-HexSecret $secret[1])`n", (New-Object System.Text.UTF8Encoding $false))
            }
        }
        # Older versions looked up CVE details without a line in .env. Keep that on for an
        # existing installation; only a new one starts with it off.
        if (-not (Select-String -Quiet -Path $envPath -Pattern '^\s*(export\s+)?CVE_ENRICH_ENABLED\s*=')) {
            Say 'Adding CVE_ENRICH_ENABLED=true to .env (keeps the current behaviour)'
            # The leading newline also covers a file without one at the end.
            [IO.File]::AppendAllText($envPath, "`n# Look up CVE details at NVD and FIRST (sends product names and versions found).`nCVE_ENRICH_ENABLED=true`n", (New-Object System.Text.UTF8Encoding $false))
        }
    } else {
        Say 'Creating .env with random secrets'
        $port = if ($env:PORT) { $env:PORT } else { '8090' }
        $lang = if ($env:APP_TAAL) { $env:APP_TAAL } else { 'en' }
        # LAN addresses of this PC (never a target); empty when they cannot be read.
        $hostAddresses = ''
        try {
            $hostAddresses = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop |
                Where-Object { $_.IPAddress -notmatch '^(127\.|169\.254\.)' -and $_.InterfaceAlias -notmatch 'vEthernet' } |
                Select-Object -ExpandProperty IPAddress) -join ','
        } catch { $hostAddresses = '' }
        $content = @(
            "# LabStrike settings. Created by install.ps1 on $(Get-Date -Format 'yyyy-MM-dd').",
            '# Never overwritten by install.ps1: edit freely, then run: docker compose up -d',
            "# All keys: $($DocsUrl)configuration/",
            '',
            '# Secrets (random, keep private). SESSION_SECRET signs the login cookie,',
            '# GEHEIM_SLEUTEL encrypts stored audit credentials (32 bytes hex).',
            "SESSION_SECRET=$(New-HexSecret 48)",
            "GEHEIM_SLEUTEL=$(New-HexSecret 32)",
            '',
            '# Web UI. BIND_ADDRESS=127.0.0.1 keeps it on this PC only.',
            "PORT=$port",
            'BIND_ADDRESS=0.0.0.0',
            "APP_TAAL=$lang",
            '# Time zone for times, daily windows and deadlines, e.g. Europe/Paris. Empty = UTC.',
            "TIMEZONE=$(Get-IanaTimeZone)",
            '',
            '# Scope: empty = nothing in scope. Comma-separated CIDRs.',
            '# SCOPE_HOST_ADDRESSES: LAN addresses of this PC, never a target.',
            'SCOPE_ALLOWED_SUBNETS=',
            "SCOPE_HOST_ADDRESSES=$hostAddresses",
            'SCOPE_NEVER_TOUCH=',
            '',
            '# What is yours. Empty = nothing can be scanned. Only add systems you own.',
            '# Web pentest: your own host names, comma-separated, e.g. app.example.com',
            'WEBPENTEST_ALLOWLIST=',
            '# Web pentest: IP addresses or CIDRs of your own apps on the LAN, e.g. 10.0.0.5',
            'WEBPENTEST_LAN_VIPS=',
            '# Database pentest: IP addresses or CIDRs of your own database servers',
            'DBPENTEST_ALLOWLIST=',
            '',
            '# Optional: look up CVE details at NVD and FIRST (sends product names and versions found).',
            'CVE_ENRICH_ENABLED=false',
            '',
            '# Delete old history from the database after this many days (0 = never): logs and light',
            '# scans, differences between runs, and the runs. Findings and the action log always stay.',
            'BEWAAR_LOGS_DAGEN=90',
            'BEWAAR_VERGELIJK_DAGEN=180',
            'BEWAAR_RUNS_DAGEN=365',
            '',
            '# Optional: local LLM (Ollama), e.g. http://host.docker.internal:11434',
            'AI_ENABLED=false',
            'OLLAMA_URL='
        ) -join "`n"
        # UTF-8 without BOM and with LF, so that Compose reads every key correctly.
        [IO.File]::WriteAllText($envPath, $content + "`n", (New-Object System.Text.UTF8Encoding $false))
        # Same idea as chmod 600: no inheritance, only the current user.
        Invoke-Quiet { icacls $envPath /inheritance:r /grant:r "$($env:USERNAME):(R,W)" }
    }

    # --- 5. Start ---------------------------------------------------------------
    Push-Location $InstallDir
    try {
        Say 'Pulling images'
        docker compose pull
        if ($LASTEXITCODE -ne 0) {
            $hint = 'Could not download the images from ghcr.io. Check that this machine can reach ghcr.io and pkg-containers.githubusercontent.com (firewall, proxy, DNS), then run the command again.'
            foreach ($image in @(docker compose config --images)) {
                Invoke-Quiet { docker image inspect $image }
                if ($LASTEXITCODE -ne 0) { Fail $hint; return }
            }
            Warn "$hint Continuing with the images that are already on this machine."
        }
        Say 'Starting'
        docker compose up -d --remove-orphans
        if ($LASTEXITCODE -ne 0) { Fail "Start failed. See: docker compose logs (in $InstallDir) and $DocsUrl"; return }
    } finally {
        Pop-Location
    }

    $port = ((Get-Content $envPath | Where-Object { $_ -match '^PORT=' } | Select-Object -Last 1) -replace '^PORT=', '')
    if (-not $port) { $port = '8090' }
    $url = "http://localhost:$port"
    # Wait until the app answers, so that the browser does not show an error page.
    for ($i = 0; $i -lt 30; $i++) {
        try { Invoke-WebRequest -UseBasicParsing -Uri "$url/health" -TimeoutSec 3 | Out-Null; break } catch { Start-Sleep -Seconds 2 }
    }
    Write-Host ''
    Write-Host 'Ready.' -ForegroundColor Green
    Write-Host "  Web UI:         $url"
    Write-Host "  Documentation:  $DocsUrl"
    Write-Host "  Folder:         $InstallDir (settings in .env)"
    Write-Host "  First account:  cd `"$InstallDir`"; docker compose exec orchestrator python -m backend.lokale_accounts create <name>"
    Write-Host '  Update later:   run the same install command again.'
    Write-Host ''
    Write-Host 'Only scan systems you own, or whose owner gave you written permission.' -ForegroundColor Yellow
    Start-Process $url
}

Install-Pentesting
