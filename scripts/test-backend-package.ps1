param(
    [string]$ExecutablePath = (Join-Path (Split-Path -Parent $PSScriptRoot) 'apps\desktop\src-tauri\resources\ghost-backend.exe'),
    [int]$StartupTimeoutSeconds = 30,
    [int]$ShutdownTimeoutSeconds = 10
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path $ExecutablePath)) {
    throw "Packaged backend executable not found at '$ExecutablePath'. Run .\scripts\build-backend.ps1 first."
}

function Get-FreeLoopbackPort {
    $listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
    $listener.Start()
    try {
        return $listener.LocalEndpoint.Port
    } finally {
        $listener.Stop()
    }
}

function New-ApiToken {
    $bytes = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($bytes)
    } finally {
        $rng.Dispose()
    }
    return ([System.BitConverter]::ToString($bytes)).Replace('-', '').ToLowerInvariant()
}

function Start-FrozenBackendProcess {
    param(
        [string]$Exe,
        [int]$Port,
        [string]$InstanceId,
        [string]$TempLocalAppData,
        [string]$ApiToken = '',
        [switch]$OmitApiToken
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Exe
    $psi.Arguments = "--host 127.0.0.1 --port $Port --shutdown-on-stdin"
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true

    $psi.EnvironmentVariables['LOCALAPPDATA'] = $TempLocalAppData
    $psi.EnvironmentVariables['GHOST_INSTANCE_ID'] = $InstanceId
    if ($OmitApiToken) {
        $psi.EnvironmentVariables.Remove('GHOST_API_TOKEN') | Out-Null
    } else {
        $psi.EnvironmentVariables['GHOST_API_TOKEN'] = $ApiToken
    }
    $psi.EnvironmentVariables.Remove('DATABASE_PATH') | Out-Null
    $psi.EnvironmentVariables.Remove('LOG_DIR') | Out-Null

    $proc = [System.Diagnostics.Process]::Start($psi)
    if ($null -eq $proc) {
        throw "Failed to start '$Exe'."
    }
    return $proc
}

function Get-HttpStatusCode {
    param(
        [string]$Url,
        [hashtable]$Headers = @{}
    )
    try {
        $resp = Invoke-WebRequest -Uri $Url -Headers $Headers -UseBasicParsing -TimeoutSec 2
        return [int]$resp.StatusCode
    } catch [System.Net.WebException] {
        if ($null -ne $_.Exception.Response) {
            return [int]$_.Exception.Response.StatusCode
        }
        throw
    }
}

function Wait-HealthMatch {
    param(
        [System.Diagnostics.Process]$Proc,
        [int]$Port,
        [string]$ExpectedInstanceId,
        [string]$ApiToken,
        [int]$TimeoutSeconds
    )
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $url = "http://127.0.0.1:$Port/api/health"
    $headers = @{ Authorization = "Bearer $ApiToken" }
    while ((Get-Date) -lt $deadline) {
        if ($Proc.HasExited) {
            $errText = $Proc.StandardError.ReadToEnd()
            throw "Packaged backend exited early with code $($Proc.ExitCode). stderr: $errText"
        }
        try {
            $resp = Invoke-WebRequest -Uri $url -Headers $headers -UseBasicParsing -TimeoutSec 2
            if ($resp.StatusCode -eq 200) {
                $json = $resp.Content | ConvertFrom-Json
                if ($json.status -ne 'ok' -or $json.service -ne 'ghost-api' -or $json.instance_id -ne $ExpectedInstanceId) {
                    throw "Health payload mismatch: $($resp.Content)"
                }
                if ($resp.Content -match [regex]::Escape($ApiToken)) {
                    throw 'Health response leaked GHOST_API_TOKEN.'
                }
                return $json
            }
        } catch [System.Net.WebException] {
            Start-Sleep -Milliseconds 200
            continue
        }
        Start-Sleep -Milliseconds 200
    }
    throw "Timed out waiting for packaged backend health on port $Port."
}

$tempRoot = Join-Path $env:TEMP ("ghost-pkg-smoke-" + [guid]::NewGuid().ToString('N').Substring(0, 10))
New-Item -ItemType Directory -Force $tempRoot | Out-Null

try {
    $expectedDb = Join-Path $tempRoot 'GHOST\data\ghost.db'
    $expectedLog = Join-Path $tempRoot 'GHOST\logs\backend.log'

    # --- Test 1: startup, auth (401/200), identity, frozen paths, stdin 'shutdown' ---
    Write-Host 'Smoke Test 1: startup, Bearer auth, /api/health identity, frozen paths, stdin shutdown...' -ForegroundColor Cyan
    $port1 = Get-FreeLoopbackPort
    $id1 = [guid]::NewGuid().ToString()
    $token1 = New-ApiToken
    $proc1 = Start-FrozenBackendProcess -Exe $ExecutablePath -Port $port1 -InstanceId $id1 -TempLocalAppData $tempRoot -ApiToken $token1
    try {
        $health1 = Wait-HealthMatch -Proc $proc1 -Port $port1 -ExpectedInstanceId $id1 -ApiToken $token1 -TimeoutSeconds $StartupTimeoutSeconds
        Write-Host "  Health OK: status=$($health1.status) service=$($health1.service) instance_id=$($health1.instance_id)"

        $healthUrl1 = "http://127.0.0.1:$port1/api/health"
        $noAuthStatus = Get-HttpStatusCode -Url $healthUrl1
        if ($noAuthStatus -ne 401) { throw "Expected 401 without token, got $noAuthStatus." }
        $wrongAuthStatus = Get-HttpStatusCode -Url $healthUrl1 -Headers @{ Authorization = "Bearer $(New-ApiToken)" }
        if ($wrongAuthStatus -ne 401) { throw "Expected 401 with wrong token, got $wrongAuthStatus." }
        Write-Host '  Auth checks OK: missing=401, wrong=401, valid=200.'

        if (-not (Test-Path $expectedDb)) { throw "Expected frozen DB not created at '$expectedDb'." }
        if (-not (Test-Path $expectedLog)) { throw "Expected frozen log not created at '$expectedLog'." }

        # Ensure no persistent ghost.db or backend.log was created under any _MEI* folder inside tempRoot.
        $meiFiles = Get-ChildItem -Path $tempRoot -Recurse -ErrorAction SilentlyContinue | Where-Object {
            $_.FullName -match '_MEI' -and ($_.Name -eq 'ghost.db' -or $_.Name -eq 'backend.log')
        }
        if ($meiFiles) {
            throw "Persistent data found under _MEI directory: $($meiFiles.FullName -join ', ')"
        }

        $proc1.StandardInput.WriteLine('shutdown')
        $proc1.StandardInput.Flush()
        $proc1.StandardInput.Close()

        if (-not $proc1.WaitForExit($ShutdownTimeoutSeconds * 1000)) {
            $proc1.Kill()
            throw 'Packaged backend did not exit gracefully on stdin shutdown.'
        }
        if ($proc1.ExitCode -ne 0) {
            throw "Packaged backend exited with non-zero code $($proc1.ExitCode) after stdin shutdown."
        }
    } finally {
        if (-not $proc1.HasExited) { $proc1.Kill(); $proc1.WaitForExit(3000) | Out-Null }
        $proc1.Dispose()
    }

    $logText1 = Get-Content $expectedLog -Raw
    if ($logText1 -match [regex]::Escape($token1)) {
        throw 'GHOST_API_TOKEN was leaked into frozen backend.log.'
    }
    if ($logText1 -notmatch 'shutdown_requested source=stdin_command') {
        throw "Missing 'shutdown_requested source=stdin_command' in frozen backend.log."
    }
    if ($logText1 -notmatch 'backend_shutdown_complete') {
        throw "Missing 'backend_shutdown_complete' in frozen backend.log."
    }
    Write-Host '  Test 1 PASSED (exit code 0, auth enforced, token not logged, stdin_command + lifespan teardown confirmed).' -ForegroundColor Green

    # --- Test 2: EOF-only shutdown ---
    Write-Host 'Smoke Test 2: stdin EOF graceful shutdown...' -ForegroundColor Cyan
    $port2 = Get-FreeLoopbackPort
    $id2 = [guid]::NewGuid().ToString()
    $token2 = New-ApiToken
    $logBefore2 = (Get-Item $expectedLog).Length
    $proc2 = Start-FrozenBackendProcess -Exe $ExecutablePath -Port $port2 -InstanceId $id2 -TempLocalAppData $tempRoot -ApiToken $token2
    try {
        $health2 = Wait-HealthMatch -Proc $proc2 -Port $port2 -ExpectedInstanceId $id2 -ApiToken $token2 -TimeoutSeconds $StartupTimeoutSeconds
        Write-Host "  Health OK: instance_id=$($health2.instance_id)"

        $proc2.StandardInput.Close()
        if (-not $proc2.WaitForExit($ShutdownTimeoutSeconds * 1000)) {
            $proc2.Kill()
            throw 'Packaged backend did not exit gracefully on stdin EOF.'
        }
        if ($proc2.ExitCode -ne 0) {
            throw "Packaged backend exited with non-zero code $($proc2.ExitCode) after stdin EOF."
        }
    } finally {
        if (-not $proc2.HasExited) { $proc2.Kill(); $proc2.WaitForExit(3000) | Out-Null }
        $proc2.Dispose()
    }

    $fs = [System.IO.File]::Open($expectedLog, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    $fs.Seek($logBefore2, [System.IO.SeekOrigin]::Begin) | Out-Null
    $sr = New-Object System.IO.StreamReader($fs)
    $logText2 = $sr.ReadToEnd()
    $sr.Dispose(); $fs.Dispose()

    if ($logText2 -match [regex]::Escape($token2)) {
        throw 'GHOST_API_TOKEN was leaked into frozen backend.log (EOF test).'
    }
    if ($logText2 -notmatch 'shutdown_requested source=stdin_eof') {
        throw "Missing 'shutdown_requested source=stdin_eof' in frozen backend.log."
    }
    if ($logText2 -notmatch 'backend_shutdown_complete') {
        throw "Missing 'backend_shutdown_complete' in frozen backend.log (EOF test)."
    }
    Write-Host '  Test 2 PASSED (exit code 0, stdin_eof + lifespan teardown confirmed).' -ForegroundColor Green

    # --- Test 3: port conflict exits non-zero ---
    Write-Host 'Smoke Test 3: port conflict returns non-zero exit code...' -ForegroundColor Cyan
    $blocker = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
    $blocker.Start()
    $busyPort = $blocker.LocalEndpoint.Port
    try {
        $id3 = [guid]::NewGuid().ToString()
        $token3 = New-ApiToken
        $proc3 = Start-FrozenBackendProcess -Exe $ExecutablePath -Port $busyPort -InstanceId $id3 -TempLocalAppData $tempRoot -ApiToken $token3
        try {
            if (-not $proc3.WaitForExit($StartupTimeoutSeconds * 1000)) {
                $proc3.Kill()
                throw 'Packaged backend did not exit promptly on port conflict.'
            }
            if ($proc3.ExitCode -eq 0) {
                throw 'Packaged backend unexpectedly exited 0 on port conflict.'
            }
            Write-Host "  Test 3 PASSED (exit code $($proc3.ExitCode))." -ForegroundColor Green
        } finally {
            if (-not $proc3.HasExited) { $proc3.Kill(); $proc3.WaitForExit(3000) | Out-Null }
            $proc3.Dispose()
        }
    } finally {
        $blocker.Stop()
    }

    # --- Test 4: missing GHOST_API_TOKEN fails closed ---
    Write-Host 'Smoke Test 4: missing GHOST_API_TOKEN returns non-zero exit code...' -ForegroundColor Cyan
    $port4 = Get-FreeLoopbackPort
    $id4 = [guid]::NewGuid().ToString()
    $proc4 = Start-FrozenBackendProcess -Exe $ExecutablePath -Port $port4 -InstanceId $id4 -TempLocalAppData $tempRoot -OmitApiToken
    try {
        if (-not $proc4.WaitForExit($StartupTimeoutSeconds * 1000)) {
            $proc4.Kill()
            throw 'Packaged backend did not exit promptly when GHOST_API_TOKEN was missing.'
        }
        if ($proc4.ExitCode -eq 0) {
            throw 'Packaged backend unexpectedly exited 0 without GHOST_API_TOKEN.'
        }
        Write-Host "  Test 4 PASSED (exit code $($proc4.ExitCode))." -ForegroundColor Green
    } finally {
        if (-not $proc4.HasExited) { $proc4.Kill(); $proc4.WaitForExit(3000) | Out-Null }
        $proc4.Dispose()
    }

    Write-Host 'All packaged backend smoke tests PASSED.' -ForegroundColor Green
} finally {
    Start-Sleep -Milliseconds 300
    if (Test-Path $tempRoot) {
        Remove-Item -Path $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
