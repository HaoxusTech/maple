param(
    [Parameter(Mandatory=$true)][string]$Distribution,
    [Parameter(Mandatory=$true)][string]$LinuxUser
)

$ErrorActionPreference = 'Continue'
while ($true) {
    & "$env:SystemRoot\System32\wsl.exe" --distribution $Distribution --user $LinuxUser --exec /usr/bin/sleep infinity
    Start-Sleep -Seconds 5
}
