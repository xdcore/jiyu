# test-setup.ps1 SETUP PROBE: the installer as a user has it, on a Windows that is thrown away after it: installed, connected, installed again
# over itself while connected, taken away
param([string]$Setup, [string]$Probe)
$ErrorActionPreference = 'Continue'
$script:fails = 0
function Check($Name, $Ok, $Why = '') {
  if ($Ok) { Write-Host "ok   $Name" } else { Write-Host "FAIL $Name $Why"; $script:fails++ }
}
function Trace { (curl.exe -s -m 15 https://www.cloudflare.com/cdn-cgi/trace) -join ' ' }
function Install { $began = Get-Date; $p = Start-Process $Setup '/S' -PassThru -Wait; "exit $($p.ExitCode) in $([int]((Get-Date) - $began).TotalSeconds) s" }
function Settings($Way) {
  $env:SETTINGS = @{ 'enable-tun' = $true; 'chain-status' = 'off'; 'remote-dns-address' = 'udp://1.1.1.1'; 'direct-dns-address' = 'udp://8.8.8.8'; region = 'other'; 'route-rule' = @{ rules = @() }; 'builtin-profile' = $Way } | ConvertTo-Json -Compress -Depth 8
}
New-Item -ItemType Directory -Force seen | Out-Null
$home_ = "$env:ProgramFiles\Jiyu"
$env:JIYU_SERVICE_DATA = "$env:ProgramData\Jiyu"
$env:OWNER_PID = $PID
$env:CONFIG = '{"outbounds":[{"type":"direct","tag":"Jiyu"}]}'

$said = Install
Check 'installs' ($said -match 'exit 0 ' -and (Test-Path "$home_\jiyu.exe")) $said
Write-Host $said
$service = Get-Service JiyuAdminBG -ErrorAction SilentlyContinue
Check 'the service runs, and starts with Windows' ($service.Status -eq 'Running' -and $service.StartType -eq 'Automatic')
Check 'it is in the Start menu' (Test-Path "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Jiyu.lnk")
Get-ChildItem $home_ | Format-Table Name, Length | Out-String | Write-Host

# the app as somebody who is no administrator
$ui = "$home_\jiyu.exe"
runas /trustlevel:0x20000 "`"$ui`"" | Out-Null
Start-Sleep 6
Check 'the app opens with no administrator' ([bool](Get-Process jiyu -ErrorAction SilentlyContinue))
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
$area = [Windows.Forms.SystemInformation]::VirtualScreen
$picture = [Drawing.Bitmap]::new($area.Width, $area.Height)
[Drawing.Graphics]::FromImage($picture).CopyFromScreen($area.Location, [Drawing.Point]::Empty, $area.Size)
$picture.Save((Join-Path $PWD 'seen\installed.png'))
Stop-Process -Name jiyu -ErrorAction SilentlyContinue

foreach ($way in @(@('fragment', 'ip='), @('warp', 'warp=on'), @('warp_masque', 'warp=on'))) {
  Settings $way[0]
  & $Probe start
  Check "$($way[0]) connects and carries" ((Trace) -match $way[1])
  Write-Host ("{0}: {1:n0} Mbit/s down" -f $way[0], ([double](curl.exe -s -m 30 -o NUL -w '%{speed_download}' 'https://speed.cloudflare.com/__down?bytes=50000000') * 8 / 1e6))
  & $Probe stop
}

Settings 'fragment'
& $Probe start
$said = Install
Check 'a newer one goes over it while it is connected' ($said -match 'exit 0 ' -and (Get-Service JiyuAdminBG).Status -eq 'Running') $said
Check 'and leaves the host its network' ((Trace) -match 'ip=')
& $Probe start
Check 'and connects' ((Trace) -match 'ip=')
& $Probe stop

Start-Process "$home_\uninstall.exe" '/S' -Wait
for ($i = 0; $i -lt 20 -and (Test-Path "$home_\jiyu.exe"); $i++) { Start-Sleep 1 }
Check 'taken away' (-not (Get-Service JiyuAdminBG -ErrorAction SilentlyContinue) -and -not (Test-Path "$home_\jiyu.exe"))
Check 'the network is as before' ((Trace) -match 'ip=')
Copy-Item "$env:ProgramData\Jiyu\service.log" seen -ErrorAction SilentlyContinue
Write-Host "$script:fails failed"
exit [int]($script:fails -gt 0)
