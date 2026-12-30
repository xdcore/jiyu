# test.ps1 FOLDER: Jiyu on a real Windows that is thrown away after it (GitHub's), as an administrator. FOLDER has the test programs, the
# app, the service, `probe` and the drivers. Pictures of the app go to FOLDER\pictures
param([string]$Folder, [switch]$Quick)
$ErrorActionPreference = 'Continue'
$script:fails = 0
function Check($Name, $Ok, $Why = '') {
  if ($Ok) { Write-Host "ok   $Name" } else { Write-Host "FAIL $Name $Why"; $script:fails++ }
}
function Trace { (curl.exe -s -m 15 https://www.cloudflare.com/cdn-cgi/trace) -join ' ' }
Set-Location $Folder
New-Item -ItemType Directory -Force pictures | Out-Null

if ($Quick) {
  # one question asked of a real Windows, and nothing else
  function Look { & .\test-net.exe --ignored --nocapture this_windows 2>&1 | Select-String 'sends by|sent from|panicked' | ForEach-Object { "$_" } }
  function Which {
    $l = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 4188); $l.Start()
    $open = foreach ($to in '127.0.0.1:4188', '1.1.1.1:443', '8.8.8.8:443') { $c = [Net.Sockets.TcpClient]::new(); $c.Connect($to.Split(':')[0], $to.Split(':')[1]); $c }
    Get-NetTCPConnection -State Established | Where-Object RemotePort -in 4188, 443 | Format-Table RemoteAddress, RemotePort, AppliedSetting | Out-String | Write-Host
    $open | ForEach-Object { $_.Close() }; $l.Stop()
  }
  Look; Which
  $script = @('set supplemental template=internetcustom congestionprovider=bbr2 delayedackfrequency=8 delayedacktimeout=10',
    'add supplementalsubnet template=internetcustom family=ipv4 address=0.0.0.0/1', 'add supplementalsubnet template=internetcustom family=ipv4 address=128.0.0.0/1',
    'add supplementalsubnet template=automatic family=ipv4 address=127.0.0.0/8', 'add supplementalsubnet template=automatic family=ipv4 address=10.0.0.0/8',
    'add supplementalsubnet template=internetcustom family=ipv6 address=2000::/3') | ForEach-Object { "int tcp $_" }
  Set-Content way.txt $script
  Measure-Command { netsh -f way.txt | Out-Host } | ForEach-Object { "netsh took $($_.TotalMilliseconds) ms" }
  netsh int tcp show supplementalsubnets
  netsh int tcp show supplemental template=internetcustom
  Look; Which
  Set-Content back.txt ((($script | Select-Object -Skip 1) -replace ' add ', ' delete ' -replace 'template=\S+ ', '') + 'int tcp set supplemental template=internetcustom congestionprovider=cubic delayedackfrequency=2 delayedacktimeout=40')
  netsh -f back.txt
  netsh int tcp show supplementalsubnets
  exit 0
}

Write-Host '== the tests of the code'
$env:HELLOS = "$PSScriptRoot\..\..\net\src\hellos"
foreach ($name in 'net', 'service', 'app') {
  & ".\test-$name.exe" 2>&1 | Tee-Object "$name.log" | Select-String 'test result|FAILED|failed|panicked' | ForEach-Object { "$_" }
  Check "the tests of $name" ($LASTEXITCODE -eq 0)
}
& .\test-net.exe --ignored --nocapture windows::tests::this_host 2>&1 | Select-String 'out by|panicked|test result' | ForEach-Object { "$_" }
Check 'this host: its way out, DNS and ping' ($LASTEXITCODE -eq 0)
& .\test-service.exe --ignored --nocapture holds_back_and_lets_go 2>&1 | Select-String 'panicked|firewall|test result' | ForEach-Object { "$_" }
Check "Windows' firewall: held back, and let go" ($LASTEXITCODE -eq 0)

Write-Host '== DNS and the network with no tunnel, to compare with'
& .\test-net.exe --ignored --nocapture every_way_for_real 2>&1 | Select-String '://|panicked' | ForEach-Object { "$_" }
$nics = Get-NetAdapter | Where-Object Status -eq 'Up'
$nics | Format-Table Name, InterfaceDescription, ifIndex, LinkSpeed | Out-String -Width 160 | Write-Host
Get-NetIPAddress -AddressFamily IPv4 | Format-Table InterfaceAlias, IPAddress, PrefixLength | Out-String -Width 160 | Write-Host
function Sent { ($nics | Get-NetAdapterStatistics | Measure-Object SentUnicastPackets -Maximum).Maximum }

Write-Host '== the ACKs of a slow download by TCP: read at once and at intervals, then with the system told to send fewer'
function Acks { & .\test-service.exe --ignored --nocapture acks_of_a_slow_line 2>&1 | Select-String 'fewer|panicked' | ForEach-Object { "$_" } }
Acks
foreach ($number in 8, 32) {
  try {
    Set-NetTCPSetting -SettingName InternetCustom -DelayedAckFrequency $number -DelayedAckTimeout 10
    Get-NetTCPSetting -SettingName InternetCustom | Format-List DelayedAckFrequency, DelayedAckTimeout, CongestionProvider | Out-String | Write-Host
    netsh int tcp add supplementalsubnet template=internetcustom family=ipv4 address=203.0.113.0/24
    netsh int tcp show supplementalsubnets
    Write-Host "one ACK for $number packets:"
    Acks
    netsh int tcp delete supplementalsubnet family=ipv4 address=203.0.113.0/24
  } catch { Write-Host "not so: $_" }
}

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
# the first page of all: Windows asks who revoked its certificate, and looks for a proxy
function First { certutil -urlcache '*' delete | Out-Null; Clear-DnsClientCache; curl.exe -s -m 30 -o NUL -w 'the first page: name %{time_namelookup} s, TCP %{time_connect}, TLS %{time_appconnect}' https://speed.cloudflare.com/ }
Write-Host "no tunnel: $(First)"
Write-Host "again: $(First)"
$before = Trace
Write-Host "before: $before"

# What a lookup that fails did: the host's side of the TUN, and each packet of one more
function Look {
  Get-NetIPAddress -AddressFamily IPv4 | Format-Table InterfaceAlias, IPAddress, PrefixLength, AddressState | Out-String -Width 160 | Write-Host
  Get-NetRoute -AddressFamily IPv4 | Where-Object DestinationPrefix -NotMatch '^(127|224|255)' | Format-Table InterfaceAlias, DestinationPrefix, NextHop, RouteMetric, InterfaceMetric | Out-String -Width 160 | Write-Host
  Get-DnsClientServerAddress | Format-Table InterfaceAlias, AddressFamily, ServerAddresses | Out-String -Width 160 | Write-Host
  pktmon start --capture --pkt-size 200 --file-name look.etl --file-size 20 | Out-Null
  nslookup -timeout=3 example.org 172.19.0.53 2>&1 | ForEach-Object { "nslookup: $_" }
  pktmon stop | Out-Null
  pktmon etl2txt look.etl --out look.log | Out-Null
  Remove-Item look.etl
  Get-Content look.log | Select-String '172\.19\.0\.|1\.1\.1\.1|[Dd]rop' | Select-Object -First 40 | ForEach-Object { "$_" }
}

function Carried($Name, $Settings, $Expect) {
  Write-Host "== $Name"
  Settings $Settings
  $said = & .\probe.exe start 2>&1 | Out-String
  Write-Host $said
  Check "$Name connects" ($said -match 'start: OK')
  if ($said -notmatch 'start: OK') { return }
  $adapter = Get-NetAdapter -Name Jiyu -ErrorAction SilentlyContinue
  Check "$Name has its adapter up" ($adapter.Status -eq 'Up') $adapter.Status
  Write-Host "${Name}: $(First)"
  Write-Host "again: $(First)"
  $began = Get-Date
  $asked = Resolve-DnsName example.com -Type A -DnsOnly -ErrorAction SilentlyContinue
  Check "$Name answers the system's lookups" ($asked.IPAddress.Count -gt 0) "in $(((Get-Date) - $began).TotalMilliseconds) ms"
  if (-not $asked) { Look }
  $now = Trace
  Write-Host "through it: $now"
  Check "$Name carries HTTPS" ($now -match $Expect) $now
  $file = Join-Path $Folder 'down.bin'
  $speed = curl.exe -v --trace-time -s -m 40 -o $file -w '%{speed_download} %{size_download}' 'https://speed.cloudflare.com/__down?bytes=50000000' 2> "curl-$Name.log"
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

Write-Host "== beside another network with the DNS server's address, as Docker's or WSL's may be"
New-NetIPAddress -InterfaceAlias ($nics | Where-Object Name -like 'vEthernet*' | Select-Object -First 1).Name -IPAddress 172.19.7.1 -PrefixLength 16 | Out-Null
Settings @{ 'builtin-profile' = 'fragment' }
& .\probe.exe start | Out-Null
Check 'the lookups still go into the tunnel' ((Resolve-DnsName example.net -Type A -DnsOnly -ErrorAction SilentlyContinue).IPAddress.Count -gt 0)
& .\probe.exe stop | Out-Null
Remove-NetIPAddress -IPAddress 172.19.7.1 -Confirm:$false

Write-Host '== what 50 MB take: speed, and the packets sent for them'
function Weigh($Name) {
  $sent = Sent
  $speed = [double](curl.exe -s -m 30 -o NUL -w '%{speed_download}' 'https://speed.cloudflare.com/__down?bytes=50000000')
  Write-Host ('{0,-28} {1,6:n0} Mbit/s, {2,7} packets sent' -f $Name, ($speed * 8 / 1e6), ((Sent) - $sent))
}
Weigh 'no tunnel'
foreach ($few in $true, $false) {
  foreach ($way in 'fragment', 'warp', 'warp_masque') {
    Settings @{ 'builtin-profile' = $way; 'fewer-acks' = $few }
    & .\probe.exe start | Out-Null
    Weigh "$way, Fewer ACKs $few"
    & .\probe.exe stop | Out-Null
  }
}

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
& .\test-net.exe --ignored --nocapture --exact spoof::tests::live 2>&1 | Tee-Object spoof.log | Select-String 'opened|panicked|test result' | ForEach-Object { "$_" }
pktmon start --capture --pkt-size 120 --file-name stamps.etl | Out-Null
& .\test-net.exe --ignored --nocapture this_windows 2>&1 | Select-String 'TTL|stamped|after|interface|sent from|panicked' | ForEach-Object { "$_" }
pktmon stop | Out-Null
pktmon etl2txt stamps.etl --out stamps.log | Out-Null
Get-Content stamps.log | Select-String 'TS val' | Select-String '> 1\.1\.1\.1\.(443|80):' | Select-Object -First 40 | ForEach-Object { "$_".Trim() }
Remove-Item stamps.etl
$env:WAYS = 'timestamp-http,seq-http'
foreach ($site in 'www.wikipedia.org', 'github.com', 'www.google.com') {
  $env:SITE = $site
  Write-Host "at ${site}:"
  & .\test-net.exe --ignored --nocapture --exact spoof::tests::live 2>&1 | Select-String 'let through|panicked' | ForEach-Object { "$_" }
}
Remove-Item Env:WAYS, Env:SITE
foreach ($mode in 'seq', 'ttl', 'timestamp', 'ack', 'no-ack') {
  Check "the spoof by $mode ends no connection" ((Get-Content spoof.log | Out-String) -match "(?m)^$mode\d*\s+a fake name let through\s+1[12] of 12")
}

Write-Host '== the same with the TUN up: do they leave by the real network, or go into the TUN?'
# the test is there as the app, which may ask the network's own DNS server while the TUN is up
Move-Item "$home_\jiyu.exe" app.exe
Copy-Item test-net.exe "$home_\jiyu.exe"
Settings @{ 'builtin-profile' = 'fragment' }
& .\probe.exe start
$parts = pktmon list
$parts | Select-Object -First 25 | ForEach-Object { "$_" }
$mac = (Get-NetAdapter -InterfaceIndex (Get-NetRoute -DestinationPrefix 0.0.0.0/0 | Where-Object InterfaceAlias -ne 'Jiyu' | Select-Object -First 1).ifIndex).MacAddress
$id = $parts | Select-String "^\s*(\d+)\s+$mac" | ForEach-Object { $_.Matches[0].Groups[1].Value }
if ($id) {
  foreach ($mode in 'seq-http', 'ttl-http', 'timestamp-http', 'ack-http', 'no-ack-http') {
    pktmon start --capture --pkt-size 0 --comp $id --file-name wire.etl | Out-Null
    $env:WAYS = $mode
    & "$home_\jiyu.exe" --ignored --nocapture --exact spoof::tests::live 2>&1 | Select-String 'let through|panicked' | ForEach-Object { "$_" }
    pktmon stop | Out-Null
    pktmon etl2pcap wire.etl --out wire.pcapng | Out-Null
    $seen = [regex]::Matches([Text.Encoding]::Latin1.GetString([IO.File]::ReadAllBytes((Join-Path $Folder 'wire.pcapng'))), 'Host: www\.speedtest\.net').Count
    Write-Host "$mode : $seen fake packets on component $id"
    Check "the fake packets of $mode leave by the real network" ($seen -ge 12)
  }
  Remove-Item Env:WAYS, wire.*
} else { Check 'a network card to look at' $false }
& .\probe.exe stop
Move-Item app.exe "$home_\jiyu.exe" -Force

Write-Host "== Proton's CAPTCHA window"
Set-Content page.ps1 @'
$l = [Net.HttpListener]::new(); $l.Prefixes.Add('http://localhost:8099/'); $l.Start()
while ($true) {
  $c = $l.GetContext()
  $b = [Text.Encoding]::UTF8.GetBytes("<h1>A test page</h1><script>setTimeout(() => window.postMessage({type: 'pm_captcha', token: 'a-token'}, '*'), 2500)</script>")
  $c.Response.ContentType = 'text/html'; $c.Response.OutputStream.Write($b, 0, $b.Length); $c.Response.Close()
}
'@
$page = Start-Process pwsh '-NoProfile -File page.ps1' -PassThru -WindowStyle Hidden
Start-Sleep 3
$out = Start-Process "$home_\jiyu.exe" '--proton-captcha http://localhost:8099/' -PassThru -RedirectStandardOutput token.txt -RedirectStandardError token.err
if (-not $out.WaitForExit(40000)) { $out.Kill() }
Check 'it gives the token' ((Get-Content token.txt -Raw) -match 'a-token') (Get-Content token.err -Raw)
Stop-Process $page.Id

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
