<#
 GPO computer STARTUP script: installs the MrMonitor agent once per PC. NOT TESTED on a real
 domain or a real Windows PC. Idempotent: if the service already exists it does nothing.

 Prerequisites on each PC (or from the same share): Python 3.10+ at $Python, the agent folder at
 $AgentSrc (copy of this repo's `agent` package plus requirements installed), and a one-time code
 file $CodeShare\<COMPUTERNAME>.code made by scripts/gpo/make_codes.py.

 GPO: Computer Configuration > Policies > Windows Settings > Scripts > Startup.
 Startup scripts run as SYSTEM, so the PC account needs read access to $CodeShare
 (grant "Domain Computers" read on that share only).
#>
$ErrorActionPreference = 'Stop'
$Server    = 'https://mrm.example.local:8443'   # CHANGE
$CodeShare = '\\fileserver\mrm-codes$'           # CHANGE
$AgentSrc  = 'C:\ProgramData\MrMonitorAgentSrc'  # CHANGE
$Python    = 'C:\Program Files\Python310\python.exe'  # CHANGE
$Log       = Join-Path $env:ProgramData 'MrMonitorAgent-gpo.log'

function Log($m) { "$(Get-Date -Format s) $m" | Add-Content -Path $Log }

if (Get-Service -Name 'MrMonitorAgent' -ErrorAction SilentlyContinue) { Log 'already installed'; exit 0 }
$codeFile = Join-Path $CodeShare ("{0}.code" -f $env:COMPUTERNAME.ToUpper())
if (-not (Test-Path $codeFile)) { Log "no code file $codeFile"; exit 0 }
if (-not (Test-Path $Python)) { Log "python missing at $Python"; exit 1 }
$code = (Get-Content $codeFile -Raw).Trim()
Push-Location $AgentSrc
try {
    & $Python -m agent install --server-url $Server --code $code 2>&1 | ForEach-Object { Log $_ }
    if ($LASTEXITCODE -ne 0) { Log "install failed, exit $LASTEXITCODE"; exit 1 }
    Log 'installed'
} finally { Pop-Location }
