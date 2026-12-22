# =============================================================================
# docs/install.ps1  -  1-regel-installatie (en update) voor Windows
# =============================================================================
# GEBRUIK:  irm https://docs.jbogaert.be/pentest/install.ps1 | iex
# WAT:   1. controleert CPU-architectuur, RAM en vrije schijfruimte tegen de minimale
#           vereisten (zelfde waarden als README en docs/install.md);
#        2. ontbreekt Docker Desktop: biedt 'winget install -e --id Docker.DockerDesktop'
#           aan en vraagt daarna om Docker Desktop te starten en dit commando opnieuw te
#           draaien; draait Docker niet: duidelijke melding;
#        3. haalt compose.yaml uit de repo (main) naar %USERPROFILE%\pentest;
#        4. maakt .env met geheimen uit RandomNumberGenerator, enkel leesbaar voor de
#           huidige gebruiker. Een bestaande .env wordt NOOIT overschreven, zodat
#           hetzelfde commando ook updatet;
#        5. docker compose pull + up -d en opent de browser.
# WAAROM: Jonas 14-12 (online zetten): ook op Windows installeren in één regel.
# VEILIG: alles zit in één functie die op de laatste regel draait. WAAROM: met 'irm | iex'
#        loopt het script in de PowerShell-sessie van de gebruiker; 'exit' zou dat venster
#        sluiten, daarom 'return' bij een fout. Geen geheimen in de uitvoer.
# OMGEVING (optioneel): $env:INSTALL_DIR, $env:COMPOSE_URL, $env:PORT, $env:APP_TAAL,
#        $env:IGNORE_REQUIREMENTS = '1' (doorgaan onder de minimale vereisten).
# Werkt met Windows PowerShell 5.1 en PowerShell 7.
# =============================================================================

function Install-Pentesting {
    $ErrorActionPreference = 'Stop'
    $Repo = 'pentest'
    $InstallDir = if ($env:INSTALL_DIR) { $env:INSTALL_DIR } else { Join-Path $env:USERPROFILE $Repo }
    $ComposeUrl = if ($env:COMPOSE_URL) { $env:COMPOSE_URL } else { "https://raw.githubusercontent.com/jbogaert-labs/pentest/main/deploy/compose.yaml" }
    $DocsUrl = "https://docs.jbogaert.be/$Repo/"

    # Minimale en aanbevolen vereisten (zelfde waarden als install.sh; de RAM-waarden
    # liggen hoger omdat Docker Desktop zelf een WSL 2-VM met minstens 4 GB nodig heeft).
    $MinRamMb = 4096; $RecRamMb = 8192
    $MinDiskGb = 5;   $RecDiskGb = 20
    $MinCpus = 1;     $RecCpus = 2

    function Say([string]$m)  { Write-Host "==> $m" }
    function Warn([string]$m) { Write-Host "WARNING: $m" -ForegroundColor Yellow }
    function Fail([string]$m) { Write-Host "ERROR: $m" -ForegroundColor Red }

    # Onder minimum = stoppen (tenzij IGNORE_REQUIREMENTS=1), onder aanbevolen = waarschuwen.
    function Test-Min([string]$Naam, [double]$Waarde, [double]$Min, [double]$Rec, [string]$Eenheid) {
        if ($Waarde -lt $Min) {
            if ($env:IGNORE_REQUIREMENTS -eq '1') {
                Warn "${Naam}: $Waarde $Eenheid is below the minimum of $Min $Eenheid (IGNORE_REQUIREMENTS=1, continuing)."
                return $true
            }
            Fail "${Naam}: $Waarde $Eenheid is below the minimum of $Min $Eenheid. Set `$env:IGNORE_REQUIREMENTS='1' to continue anyway."
            return $false
        }
        if ($Waarde -lt $Rec) { Warn "${Naam}: $Waarde $Eenheid is below the recommended $Rec $Eenheid." }
        else { Say "${Naam}: $Waarde $Eenheid OK" }
        return $true
    }

    # Willekeurige hex-string uit de cryptografische RNG van .NET.
    function New-HexSecret([int]$Bytes) {
        $buf = New-Object byte[] $Bytes
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        try { $rng.GetBytes($buf) } finally { $rng.Dispose() }
        return (($buf | ForEach-Object { $_.ToString('x2') }) -join '')
    }

    # --- 1. Vereisten -------------------------------------------------------------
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
        $antwoord = Read-Host 'Install Docker Desktop now with winget? [y/N]'
        if ($antwoord -notmatch '^[yYjJ]') {
            Fail 'Docker Desktop is required. Install it and run this command again.'
            return
        }
        winget install -e --id Docker.DockerDesktop --accept-source-agreements --accept-package-agreements
        if ($LASTEXITCODE -ne 0) { Fail "winget failed (exit code $LASTEXITCODE)."; return }
        # WAAROM stoppen: Docker Desktop vraagt bij de eerste start om voorwaarden en
        # soms een herstart (WSL 2); dat kan dit script niet voor de gebruiker doen.
        Write-Host ''
        Write-Host 'Docker Desktop is installed. Start Docker Desktop (sign out/in or reboot if asked),' -ForegroundColor Green
        Write-Host 'wait until it says "Engine running", then run this command again:' -ForegroundColor Green
        Write-Host "  irm $($DocsUrl)install.ps1 | iex"
        return
    }
    # 'docker info' faalt als de engine niet draait; stderr niet tonen (lange foutmelding).
    docker info *> $null
    if ($LASTEXITCODE -ne 0) {
        Fail 'Docker is installed but not running. Start Docker Desktop, wait until it says "Engine running", and run this command again.'
        return
    }
    docker compose version *> $null
    if ($LASTEXITCODE -ne 0) { Fail 'Docker Compose v2 is missing. Update Docker Desktop and run this command again.'; return }
    Say "Docker $(docker version --format '{{.Server.Version}}'), Compose $(docker compose version --short) OK"

    # --- 3. compose.yaml ophalen ----------------------------------------------------
    Say "Downloading compose.yaml to $InstallDir"
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    $tmp = Join-Path $InstallDir 'compose.yaml.download'
    try {
        # TLS 1.2 expliciet: Windows PowerShell 5.1 gebruikt anders soms nog TLS 1.0.
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -UseBasicParsing -Uri $ComposeUrl -OutFile $tmp
    } catch {
        Remove-Item -Force -ErrorAction SilentlyContinue $tmp
        Fail "Could not download $ComposeUrl ($($_.Exception.Message))"
        return
    }
    # Pas na een gelukte download vervangen: een afgebroken download laat de oude staan.
    Move-Item -Force $tmp (Join-Path $InstallDir 'compose.yaml')

    # --- 4. .env (nooit overschrijven) ---------------------------------------------
    $envPath = Join-Path $InstallDir '.env'
    if (Test-Path $envPath) {
        Say 'Keeping existing .env (never overwritten)'
    } else {
        Say 'Creating .env with random secrets'
        $port = if ($env:PORT) { $env:PORT } else { '8090' }
        $taal = if ($env:APP_TAAL) { $env:APP_TAAL } else { 'en' }
        # LAN-adressen van deze pc (nooit een doel); leeg als ze niet te lezen zijn.
        $hostAdressen = ''
        try {
            $hostAdressen = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop |
                Where-Object { $_.IPAddress -notmatch '^(127\.|169\.254\.)' -and $_.InterfaceAlias -notmatch 'vEthernet' } |
                Select-Object -ExpandProperty IPAddress) -join ','
        } catch { $hostAdressen = '' }
        $inhoud = @(
            "# Pentest orchestrator settings. Created by install.ps1 on $(Get-Date -Format 'yyyy-MM-dd').",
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
            "APP_TAAL=$taal",
            '',
            '# Scope: empty = nothing in scope. Comma-separated CIDRs.',
            '# SCOPE_HOST_ADDRESSES: LAN addresses of this PC, never a target.',
            'SCOPE_ALLOWED_SUBNETS=',
            "SCOPE_HOST_ADDRESSES=$hostAdressen",
            'SCOPE_NEVER_TOUCH=',
            '',
            '# Optional: local LLM (Ollama), e.g. http://host.docker.internal:11434',
            'AI_ENABLED=false',
            'OLLAMA_URL='
        ) -join "`n"
        # UTF-8 zonder BOM en met LF: compose leest dan elke sleutel correct.
        [IO.File]::WriteAllText($envPath, $inhoud + "`n", (New-Object System.Text.UTF8Encoding $false))
        # Gelijkwaardig aan chmod 600: overerving weg, enkel de huidige gebruiker.
        icacls $envPath /inheritance:r /grant:r "$($env:USERNAME):(R,W)" *> $null
    }

    # --- 5. Starten ---------------------------------------------------------------
    Push-Location $InstallDir
    try {
        Say 'Pulling images'
        docker compose pull
        if ($LASTEXITCODE -ne 0) {
            Warn "Pull failed: the images could not be downloaded from ghcr.io. If this is the first release, the packages may not be public yet; see $DocsUrl"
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
    # Even wachten tot de app antwoordt, zodat de browser geen foutpagina toont.
    for ($i = 0; $i -lt 30; $i++) {
        try { Invoke-WebRequest -UseBasicParsing -Uri "$url/health" -TimeoutSec 3 | Out-Null; break } catch { Start-Sleep -Seconds 2 }
    }
    Write-Host ''
    Write-Host 'Ready.' -ForegroundColor Green
    Write-Host "  Web UI:         $url"
    Write-Host "  Documentation:  $DocsUrl"
    Write-Host "  Folder:         $InstallDir (settings in .env)"
    Write-Host "  First account:  cd `"$InstallDir`"; docker compose exec orchestrator python -m backend.lokale_accounts aanmaken <name>"
    Write-Host '  Update later:   run the same install command again.'
    Start-Process $url
}

Install-Pentesting
