# C:\lab\run.ps1   - runs an exe, captures everything
param([string]$Exe = 'C:\lab\in\app.exe', [Alias('Args')][string]$Arguments = '', [int]$TimeoutSec = 30)

$outDir = 'C:\lab\out'
Remove-Item "$outDir\*" -Force -ErrorAction SilentlyContinue

$startArgs = @{
    FilePath               = $Exe
    PassThru               = $true
    NoNewWindow            = $true
    RedirectStandardOutput = "$outDir\stdout.txt"
    RedirectStandardError  = "$outDir\stderr.txt"
}
if ($Arguments) { $startArgs['ArgumentList'] = $Arguments }

$p = Start-Process @startArgs
# Cache the process handle before exit so ExitCode is populated in Windows PowerShell 5.1.
$null = $p.Handle

if (-not $p.WaitForExit($TimeoutSec * 1000)) {
    Write-Output "TIMEOUT after ${TimeoutSec}s (pid $($p.Id)) - killing"
    Stop-Process -Id $p.Id -Force; $code = 'TIMEOUT'
} else {
    $p.WaitForExit()
    $p.Refresh()
    $code = $p.ExitCode
}

Write-Output "exitcode=$code"
Get-Content "$outDir\stdout.txt" -ErrorAction SilentlyContinue
Get-Content "$outDir\stderr.txt" -ErrorAction SilentlyContinue | ForEach-Object { "ERR: $_" }
