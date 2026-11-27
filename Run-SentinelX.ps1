param([string]$PythonPath)
$ErrorActionPreference = 'Stop'
$projectRoot = $PSScriptRoot
if (-not $PythonPath) {
    $candidates = @((Join-Path $projectRoot '.venv\Scripts\python.exe'), (Join-Path $projectRoot '..\..\work\venv\Scripts\python.exe'))
    $PythonPath = $candidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
}
if (-not $PythonPath) { throw 'Python environment not found. Follow README setup or pass -PythonPath.' }
$PythonPath = (Resolve-Path -LiteralPath $PythonPath).Path
$nodePath = (Get-Command node -ErrorAction Stop).Source
$nextPath = Join-Path $projectRoot 'frontend\node_modules\next\dist\bin\next'
if (-not (Test-Path -LiteralPath $nextPath)) { throw 'Frontend dependencies are missing. Run npm ci in the frontend folder.' }
foreach ($port in @(18080, 3000)) {
    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, $port)
    try { $listener.Start() } catch { throw "Port $port is busy. Stop the previous SentinelX server before starting this launcher." } finally { $listener.Stop() }
}
$logDirectory = Join-Path $projectRoot '.local'
New-Item -ItemType Directory -Force -Path $logDirectory | Out-Null
$databaseFile = Join-Path $projectRoot 'backend\sentinelx.db'
$env:DATABASE_URL = 'sqlite:///' + $databaseFile.Replace('\', '/')
$env:SX_BOOTSTRAP_TOKENS = 'false'
$env:API_URL = 'http://127.0.0.1:18080'
$env:NEXT_TELEMETRY_DISABLED = '1'
$apiProcess = $null
$uiProcess = $null
Push-Location (Join-Path $projectRoot 'backend')
try {
    & $PythonPath -m sentinelx.cli migrate --database $env:DATABASE_URL
    if ($LASTEXITCODE -ne 0) { throw 'Database migration failed.' }
    $administratorCount = & $PythonPath -c "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); print(c.execute('SELECT COUNT(*) FROM accounts WHERE role=? AND disabled=0',('admin',)).fetchone()[0])" $databaseFile
    if ([int]$administratorCount -eq 0) {
        $administratorName = Read-Host 'Choose your administrator username'
        & $PythonPath -m sentinelx.cli create-admin --database $env:DATABASE_URL --username $administratorName
        if ($LASTEXITCODE -ne 0) { throw 'Administrator setup failed.' }
    }
    $apiProcess = Start-Process -FilePath $PythonPath -ArgumentList '-m uvicorn sentinelx.api:create_app --factory --host 127.0.0.1 --port 18080' -WorkingDirectory (Join-Path $projectRoot 'backend') -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $logDirectory 'api.log') -RedirectStandardError (Join-Path $logDirectory 'api-error.log')
    $uiProcess = Start-Process -FilePath $nodePath -ArgumentList ('"' + $nextPath + '" dev --hostname 127.0.0.1 --port 3000') -WorkingDirectory (Join-Path $projectRoot 'frontend') -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $logDirectory 'console.log') -RedirectStandardError (Join-Path $logDirectory 'console-error.log')
    Write-Host 'SentinelX is starting at http://localhost:3000'
    Write-Host 'Open the individual analyst sign-in section, sign in, then click Connect / refresh.'
    Write-Host 'No shared access token is needed. Logs are in the .local folder.'
    Read-Host 'Keep this window open. Press Enter to stop both servers'
} finally {
    foreach ($process in @($apiProcess, $uiProcess)) {
        if ($process -and -not $process.HasExited) { Stop-Process -Id $process.Id -ErrorAction SilentlyContinue }
    }
    Pop-Location
}
