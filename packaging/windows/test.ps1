# test.ps1 FOLDER: Jiyu on a real Windows that is thrown away after it (GitHub's), as an administrator. FOLDER has the test programs, the
# app, the service, `probe` and the drivers. Pictures of the app go to FOLDER\pictures
param([string]$Folder)
$ErrorActionPreference = 'Continue'
$script:fails = 0
function Check($Name, $Ok, $Why = '') {
  if ($Ok) { Write-Host "ok   $Name" } else { Write-Host "FAIL $Name $Why"; $script:fails++ }
}
function Trace { (curl.exe -s -m 15 https://www.cloudflare.com/cdn-cgi/trace) -join ' ' }
Set-Location $Folder
New-Item -ItemType Directory -Force pictures | Out-Null

Write-Host '== the tests of the code'
foreach ($name in 'net', 'service', 'app') {
  & ".\test-$name.exe" 2>&1 | Tee-Object "$name.log" | Select-String 'test result|FAILED|failed|panicked' | ForEach-Object { "$_" }
  Check "the tests of $name" ($LASTEXITCODE -eq 0)
}
& .\test-net.exe --ignored --nocapture windows::tests::this_host 2>&1 | Select-String 'out by|panicked|test result' | ForEach-Object { "$_" }
Check 'this host: its way out, DNS and ping' ($LASTEXITCODE -eq 0)
& .\test-service.exe --ignored --nocapture holds_back_and_lets_go 2>&1 | Select-String 'panicked|firewall|test result' | ForEach-Object { "$_" }
Check "Windows' firewall: held back, and let go" ($LASTEXITCODE -eq 0)

Write-Host '== the service'
$home_ = 'C:\Program Files\Jiyu'
New-Item -ItemType Directory -Force $home_ | Out-Null
Copy-Item jiyu.exe, jiyu-service.exe, *.dll, *.sys $home_
& "$home_\jiyu-service.exe" install
Check 'installed' ($LASTEXITCODE -eq 0)
$service = Get-Service JiyuAdminBG
Check 'runs, and starts with Windows' ($service.Status -eq 'Running' -and $service.StartType -eq 'Automatic') "$($service.Status) $($service.StartType)"
$secret = "$env:ProgramData\Jiyu\control.secret"
$who = (Get-Acl $secret).Access.IdentityReference.Value -join ', '
Check 'the secret is for the system, administrators and who is logged in' ($who -notmatch 'Everyone|BUILTIN\\Users|Authenticated') $who
$env:JIYU_SERVICE_DATA = "$env:ProgramData\Jiyu"
$env:OWNER_PID = $PID
$env:CONFIG = '{"outbounds":[{"type":"direct","tag":"Jiyu"}]}'
function Settings($More) {
  $all = @{ 'enable-tun' = $true; 'chain-status' = 'off'; 'remote-dns-address' = 'udp://1.1.1.1'; 'direct-dns-address' = 'udp://8.8.8.8'; region = 'other'; 'route-rule' = @{ rules = @() } }
  foreach ($k in $More.Keys) { $all[$k] = $More[$k] }
  $env:SETTINGS = $all | ConvertTo-Json -Compress -Depth 8
}
$before = Trace
Write-Host "before: $before"

function Carried($Name, $Settings, $Expect) {
  Write-Host "== $Name"
  Settings $Settings
  $said = & .\probe.exe start 2>&1 | Out-String
  Write-Host $said
  Check "$Name connects" ($said -match 'start: OK')
  if ($said -notmatch 'start: OK') { return }
  $adapter = Get-NetAdapter -Name Jiyu -ErrorAction SilentlyContinue
  Check "$Name has its adapter up" ($adapter.Status -eq 'Up') $adapter.Status
  $asked = Resolve-DnsName example.com -Type A -DnsOnly -ErrorAction SilentlyContinue
  Check "$Name answers the system's lookups" ($asked.IPAddress.Count -gt 0)
  $now = Trace
  Write-Host "through it: $now"
  Check "$Name carries HTTPS" ($now -match $Expect) $now
  $file = Join-Path $Folder 'down.bin'
  $speed = curl.exe -s -m 40 -o $file -w '%{speed_download} %{size_download}' 'https://speed.cloudflare.com/__down?bytes=50000000'
  Write-Host "50 MB: $speed (bytes/s, bytes)"
  Check "$Name carries 50 MB whole" ("$speed" -match ' 50000000$') $speed
  $up = curl.exe -s -m 40 -o NUL -w '%{speed_upload} %{http_code}' -H 'Expect:' --data-binary "@$file" 'https://speed.cloudflare.com/__up'
  Write-Host "up: $up"
  Check "$Name takes an upload" ("$up" -match ' 200$') $up
  & .\probe.exe streams 2>&1 | Tee-Object streams.log | Select-Object -First 25 | ForEach-Object { "$_" }
  Check "$Name tells whose the connections are" ((Get-Content streams.log | Out-String) -match 'connection: \S+ pid [1-9]')
  & .\probe.exe stop
  Start-Sleep 1
  Check "$Name is gone after it" (-not (Get-NetAdapter -Name Jiyu -ErrorAction SilentlyContinue))
  Check "$Name leaves the host its network" ((Trace) -match 'ip=')
}
Carried 'Fragment' @{ 'builtin-profile' = 'fragment' } 'ip='
Carried 'WARP' @{ 'builtin-profile' = 'warp' } 'warp=on'
Carried 'MASQUE' @{ 'builtin-profile' = 'warp_masque' } 'warp=on'
Carried 'WARP by the rules' @{ 'builtin-profile' = 'warp'; 'route-rule' = @{ rules = @(@{ enabled = $true; name = 'one'; outbound = 'direct'; domain_suffix = @('example.org') }) } } 'warp=on'

Write-Host '== the kill switch'
$app = Start-Process "$env:SystemRoot\System32\ping.exe" '-n 200 127.0.0.1' -PassThru -WindowStyle Hidden
$env:OWNER_PID = $app.Id
Settings @{ 'builtin-profile' = 'fragment'; 'kill-switch' = $true }
& .\probe.exe start
Check 'open while the VPN runs' ((Trace) -match 'ip=')
& .\probe.exe stop
Start-Sleep 1
Check 'nothing gets out once it is down' ((curl.exe -s -m 6 https://1.1.1.1/cdn-cgi/trace | Out-String) -notmatch 'ip=')
Stop-Process $app.Id
Start-Sleep 8
Check 'open again once the app is gone' ((Trace) -match 'ip=')
$env:OWNER_PID = $PID

Write-Host '== the spoof: a site that opens with a fake packet before it, by each way'
& .\test-net.exe --ignored --nocapture spoof::tests::live 2>&1 | Tee-Object spoof.log | Select-String 'opened|panicked|test result' | ForEach-Object { "$_" }
foreach ($mode in 'seq', 'ttl', 'timestamp', 'ack', 'no-ack') {
  Check "the spoof by $mode ends no connection" ((Get-Content spoof.log | Out-String) -match "(?m)^$mode\s+a fake name let through\s+1[12] of 12")
}

Write-Host '== the same with the TUN up: do they leave by the real network, or go into the TUN?'
Settings @{ 'builtin-profile' = 'fragment' }
& .\probe.exe start
$parts = pktmon list
$parts | Select-Object -First 25 | ForEach-Object { "$_" }
$nic = $parts | Select-String '^\s*(\d+)\s+\S+.*(Hyper-V|Ethernet|Virtual Function|Mellanox)' | Where-Object { "$_" -notmatch 'Jiyu|Wintun|Loopback' } | Select-Object -First 1
if ($nic) {
  $id = $nic.Matches[0].Groups[1].Value
  foreach ($mode in 'seq-http', 'ttl-http', 'timestamp-http', 'ack-http', 'no-ack-http') {
    pktmon start --capture --pkt-size 0 --comp $id --file-name wire.etl | Out-Null
    $env:WAYS = $mode
    & .\test-net.exe --ignored --nocapture spoof::tests::live 2>&1 | Select-String 'let through|panicked' | ForEach-Object { "$_" }
    pktmon stop | Out-Null
    pktmon etl2pcap wire.etl --out wire.pcapng | Out-Null
    $seen = [regex]::Matches([Text.Encoding]::Latin1.GetString([IO.File]::ReadAllBytes((Join-Path $Folder 'wire.pcapng'))), 'Host: www\.speedtest\.net').Count
    Write-Host "$mode : $seen fake packets on component $id"
    Check "the fake packets of $mode leave by the real network" ($seen -ge 12)
  }
  Remove-Item Env:WAYS, wire.*
} else { Check 'a network card to look at' $false }
& .\probe.exe stop

Write-Host "== Proton's CAPTCHA window"
$page = Start-Job {
  $l = [Net.HttpListener]::new(); $l.Prefixes.Add('http://localhost:8099/'); $l.Start()
  while ($true) {
    $c = $l.GetContext()
    $b = [Text.Encoding]::UTF8.GetBytes("<h1>A test page</h1><script>setTimeout(() => window.postMessage({type: 'pm_captcha', token: 'a-token'}, '*'), 2500)</script>")
    $c.Response.ContentType = 'text/html'; $c.Response.OutputStream.Write($b, 0, $b.Length); $c.Response.Close()
  }
}
Start-Sleep 3
$out = Start-Process "$home_\jiyu.exe" '--proton-captcha http://localhost:8099/' -PassThru -RedirectStandardOutput token.txt -RedirectStandardError token.err
if (-not $out.WaitForExit(40000)) { $out.Kill() }
Check 'it gives the token' ((Get-Content token.txt -Raw) -match 'a-token') (Get-Content token.err -Raw)
Remove-Job $page -Force

Write-Host '== the app'
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
function Picture($Name) {
  $area = [Windows.Forms.SystemInformation]::VirtualScreen
  $picture = [Drawing.Bitmap]::new($area.Width, $area.Height)
  [Drawing.Graphics]::FromImage($picture).CopyFromScreen($area.Location, [Drawing.Point]::Empty, $area.Size)
  $picture.Save((Join-Path $Folder "pictures\$Name.png"))
}
foreach ($page in '0', '1:4', '1:12') {
  $env:JIYU_OPEN = $page
  $ui = Start-Process "$home_\jiyu.exe" -PassThru -RedirectStandardError ui.err
  Start-Sleep 7
  Picture "page-$($page.Replace(':', '-'))"
  Check "the app stays open at $page" (-not $ui.HasExited) (Get-Content ui.err -Raw)
  $second = Start-Process "$home_\jiyu.exe" -PassThru
  Check 'a second one leaves it to the first' ($second.WaitForExit(8000))
  Stop-Process $ui.Id -ErrorAction SilentlyContinue
  Start-Sleep 1
}

Write-Host '== the end of it'
& "$home_\jiyu-service.exe" uninstall
Check 'uninstalled' ($LASTEXITCODE -eq 0 -and -not (Get-Service JiyuAdminBG -ErrorAction SilentlyContinue))
Copy-Item "$env:ProgramData\Jiyu\service.log" . -ErrorAction SilentlyContinue
Write-Host "$script:fails failed"
exit [int]($script:fails -gt 0)
