param([ValidateRange(40000,49151)][int]$Port)
$ErrorActionPreference='Stop'
if ($env:USERNAME -ne 'WDAGUtilityAccount' -or $env:PR56_PEER_RULE -notmatch '^PR56-peer-[a-f0-9]{32}$') {throw 'invalid test context'}
$null = New-NetFirewallRule -Name $env:PR56_PEER_RULE -DisplayName $env:PR56_PEER_RULE -Direction Inbound -Action Allow -Protocol TCP -LocalAddress '127.0.0.1' -RemoteAddress '127.0.0.1' -LocalPort $Port -Package $env:PR56_PEER_SID -Program 'C:\Program Files\CageforgePeerHttpPR56\peer-http.exe'
