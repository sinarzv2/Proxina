# PowerShell Direct only. Host inventory and keys must be archived before this file runs.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Run,
    [ValidateSet('Guard','Baseline','Apply','Verify','Rollback','Lease','Capture','Monitor','BrowserAdmission')][string]$Phase='Guard'
)
$ErrorActionPreference='Stop'
if(!$PSSenderInfo -or $env:COMPUTERNAME -ne 'PX-WFP12' -or $Run -cnotmatch '^[0-9a-f]{32}$'){
    throw 'Require the expected remote lab session'
}
$pins=Get-Content "C:\ProxinaLab\inventory-$Run.json" -Raw | ConvertFrom-Json
$nic=@(Get-NetAdapter)
$routes=@(Get-NetRoute -ErrorAction Stop | Where-Object DestinationPrefix -in '0.0.0.0/0','::/0')
if($pins.Run -cne $Run -or $pins.VMId -ne $env:PROXINA_VM_ID -or !$env:PROXINA_VM_ID -or
   $env:PROXINA_RUN -cne $Run -or (Get-CimInstance Win32_ComputerSystem).Model -ne 'Virtual Machine' -or
   (Get-CimInstance Win32_ComputerSystemProduct).UUID -ne $pins.Uuid -or
   $nic.Count -ne 1 -or $nic[0].MacAddress.Replace('-','') -ne $pins.Mac -or
   $routes.Count -ne 0 -or (Get-Service BFE).Status -ne 'Running'){
    throw 'Guest verification failed'
}
$keys=@($pins.Provider,$pins.Sub,$pins.V4,$pins.V6 | ForEach-Object {[guid]$_})
if(($keys|Sort-Object -Unique).Count -ne 4 -or $keys -contains [guid]::Empty){throw 'Invalid keys'}
if($Phase -eq 'Guard'){return}
$root="C:\ProxinaLab\Runs\$Run"
function Invoke-LabWriter([string]$Mode) {
    & "$root\Store.exe" $Mode
    if($LASTEXITCODE){throw "Writer failed during $Mode"}
    Write-Output "PASS writer $Mode exited"
}
function Confirm-Delivery([bool]$Deny) {
    foreach($client in 'Control','Managed'){
        foreach($family in 4,6){
            $ip=if($family -eq 4){[Net.IPAddress]::Loopback}else{[Net.IPAddress]::IPv6Loopback}
            $listener=[Net.Sockets.TcpListener]::new($ip,0)
            try{
                $listener.Start()
                $port=$listener.LocalEndpoint.Port
                $start=[Diagnostics.ProcessStartInfo]::new("$root\$client.exe","$family $port")
                $start.UseShellExecute=$false
                $start.CreateNoWindow=$true
                $p=[Diagnostics.Process]::Start($start)
                if(!$p.WaitForExit(6000)){$p.Kill();throw 'Client timeout'}
                if($Deny -and $client -eq 'Managed'){
                    if($p.ExitCode -ne 10013 -or $listener.Pending()){throw "Expected WSAEACCES on IPv$family, got $($p.ExitCode)"}
                    Write-Output "PASS $client IPv$family denied 10013 no delivery"
                }else{
                    if($p.ExitCode -ne 0 -or !$listener.Pending()){throw "Missing positive control $client IPv$family code $($p.ExitCode)"}
                    $peer=$listener.AcceptTcpClient()
                    try{
                        $peer.ReceiveTimeout=2000
                        if($peer.GetStream().ReadByte() -ne 42){throw 'Payload mismatch'}
                    }finally{$peer.Dispose()}
                    Write-Output "PASS $client IPv$family delivered"
                }
            }finally{$listener.Stop()}
        }
    }
}
function Invoke-NicEvidence([bool]$Restricted) {
    $index=$nic[0].ifIndex
    $env:PX_NIC=[string]$index
    $name=if($Restricted){'restricted'}else{'positive'}
    $file="$root\$name"
    $created=@()
    $mac='02-00-00-00-13-77'
    try{
        foreach($ip in '169.254.213.77','fe80::1377'){
            if(Get-NetIPAddress -IPAddress $ip -ErrorAction SilentlyContinue){throw 'Synthetic destination is local'}
            if(Get-NetNeighbor -InterfaceIndex $index -IPAddress $ip -ErrorAction SilentlyContinue){throw 'Neighbor already in use'}
            New-NetNeighbor -InterfaceIndex $index -IPAddress $ip -LinkLayerAddress $mac -State Permanent -PolicyStore ActiveStore |Out-Null
            $created+=$ip
        }
        & pktmon.exe start --capture --comp nics --pkt-size 128 --file-name "$file.etl" |Out-Host
        if($LASTEXITCODE){throw 'Cannot start guest NIC capture'}
        try{
            Start-Sleep -Milliseconds 400
            $port=38140
            foreach($client in 'Control','Managed'){
                foreach($family in 4,6){
                    foreach($mode in 'tcp','udp'){
                        $code=if($Restricted -and $client -eq 'Managed'){
                            if($mode -eq 'udp'){0,10013}else{10013}
                        }elseif($mode -eq 'tcp'){3}else{0}
                        Invoke-ClientProbe $client $family $port $mode $code
                        $port++
                    }
                }
            }
            Start-Sleep -Milliseconds 500
        }finally{& pktmon.exe stop |Out-Host}
        & pktmon.exe etl2pcap "$file.etl" --out "$file.pcapng" |Out-Host
        if($LASTEXITCODE){throw 'Capture conversion failed'}
        # Count Ethernet frames to the synthetic neighbor, grouped by probe port.
        # The positive run must show each signature before zero counts can pass.
        @'
const fs=require('fs'), assert=require('assert/strict')
const b=fs.readFileSync(process.argv[2]), hits=Array(8).fill(0)
const u=n=>b.readUInt32LE(n)
let p=0
while(p<b.length){
  const n=u(p+4)
  assert(n>=12 && p+n<=b.length && u(p+n-4)===n)
  if(u(p)===6){
    const frame=b.subarray(p+28,p+28+u(p+20))
    if(frame.subarray(0,6).toString('hex')==='020000001377'){
      const ip=frame.subarray(14), v=ip[0]>>4
      const proto=v===4?ip[9]:ip[6], off=v===4?(ip[0]&15)*4:40
      if((v===4||v===6)&&(proto===6||proto===17)){
        const k=ip.readUInt16BE(off+2)-38140
        if(k>=0&&k<8){
          assert.equal(v,(k&2)?6:4)
          assert.equal(proto,(k&1)?17:6)
          hits[k]++
        }
      }
    }
  }
  p+=n
}
console.log('Guest NIC TCP4 UDP4 TCP6 UDP6 counts, control then managed:',hits.join(','))
hits.forEach((v,i)=>assert(i>=4&&process.argv[3]==='restricted'?v===0:v>0))
'@ | & C:\ProxinaLab\Tools\node.exe - "$file.pcapng" $name
        if($LASTEXITCODE){throw 'NIC evidence incomplete or unexpected packet'}
        Write-Output "PASS $name NIC capture"
    }finally{
        foreach($ip in $created){
            Remove-NetNeighbor -InterfaceIndex $index -IPAddress $ip -LinkLayerAddress $mac -PolicyStore ActiveStore -Confirm:$false
        }
    }
}
function Invoke-ClientProbe($Client,$Family,$Port,$Mode,$Expected) {
    $psi=[Diagnostics.ProcessStartInfo]::new("$root\$Client.exe","$Family $Port $Mode")
    $psi.UseShellExecute=$false
    $psi.CreateNoWindow=$true
    $proc=[Diagnostics.Process]::Start($psi)
    try{
        if(!$proc.WaitForExit(6000)){$proc.Kill();throw 'Probe timeout'}
        # A local UDP send can complete before WFP drops the packet.
        # Require separate evidence from the receiver or NIC for UDP.
        if($proc.ExitCode -notin $Expected){throw "$Client IPv$Family $Mode port $Port expected $Expected got $($proc.ExitCode)"}
        Write-Output "$Client IPv$Family $Mode port $Port code $($proc.ExitCode)"
    }finally{$proc.Dispose()}
}
function Confirm-DatagramBlock {
    $addr=[Net.IPEndPoint]::new([Net.IPAddress]::Loopback,38113)
    $receiver=[Net.Sockets.UdpClient]::new($addr)
    try{
        $peer=[Net.IPEndPoint]::new([Net.IPAddress]::Any,0)
        $receiver.Client.ReceiveTimeout=2500
        Invoke-ClientProbe Control 4 38113 datagram 0
        $payload=$receiver.Receive([ref]$peer)
        if($payload.Length -ne 1 -or $payload[0] -ne 42){throw 'UDP control missing'}
        Invoke-ClientProbe Managed 4 38113 datagram @(0,10013)
        if($receiver.Client.Poll(1000000,[Net.Sockets.SelectMode]::SelectRead)){
            throw 'Unexpected UDP delivery to the local proxy port'
        }
        Write-Output 'PASS UDP control received, managed datagram absent'
    }finally{$receiver.Dispose()}
}
function Confirm-Listener($Process) {
    $bound=@(Get-NetTCPConnection -State Listen -LocalAddress 127.0.0.1 -LocalPort 38113)
    if($Process.HasExited -or $bound.Count -ne 1 -or $bound[0].OwningProcess -ne $Process.Id -or
       $Process.MainModule.FileName -ne "$root\Store.exe"){throw 'Unexpected listener owner'}
}
function Read-ProxyState($Process,$Expected) {
    for($i=0;$i -lt 4;$i++){
        $line=$Process.StandardOutput.ReadLineAsync()
        if(!$line.Wait(12000)){throw "Timeout waiting for $Expected"}
        if($line.Result -eq $Expected){return}
        if($null -eq $line.Result -and $Process.WaitForExit(2000)){
            throw "Expected $Expected, proxy exited: $($Process.StandardError.ReadToEnd())"
        }
        if($line.Result -notlike 'Verified *'){throw "Expected $Expected got $($line.Result)"}
    }
    throw "Missing $Expected"
}
function Send-ProxyCommand($Process,$Command) {
    $bytes=[Text.Encoding]::ASCII.GetBytes("$Command`n")
    $Process.StandardInput.BaseStream.Write($bytes,0,$bytes.Length)
    $Process.StandardInput.BaseStream.Flush()
}
function Confirm-LaunchReceiverEmpty($Proxy,$Sink) {
    if($Sink.Pending()){throw 'Unexpected delivery to the launch receiver'}
    if($Proxy -and (Get-NetTCPConnection -OwningProcess $Proxy.Id -ErrorAction Stop |
        Where-Object { $_.LocalPort -eq 38113 -and $_.State -in 'SynReceived','Established','CloseWait' })){
        throw 'Unexpected first connection to the relay'
    }
}
function Invoke-ControlledLaunch($Proxy,$Sink,[string]$Scenario) {
    $mode=if($Scenario -eq 'JobFailure'){'reject-job'}else{'run'}
    $psi=[Diagnostics.ProcessStartInfo]::new("$root\Launcher.exe",$mode)
    $psi.UseShellExecute=$false
    $psi.CreateNoWindow=$true
    $psi.RedirectStandardInput=$true
    $psi.RedirectStandardOutput=$true
    $psi.RedirectStandardError=$true
    $child=$null
    $controller=[Diagnostics.Process]::Start($psi)
    try {
        if($Scenario -eq 'UnknownReady'){
            Send-ProxyCommand $controller 'Unknown'
        }else{
            if($Proxy){Confirm-Listener $Proxy}
            Send-ProxyCommand $controller "Ready $Run"
        }
        if($Scenario -in 'UnknownReady','UnknownCoverage','JobFailure'){
            if(!$controller.WaitForExit(9000) -or $controller.ExitCode -ne 1){
                throw "Expected blocked launch for $Scenario"
            }
            $expected=switch($Scenario){
                UnknownReady {'Missing Ready'}
                UnknownCoverage {'Coverage verification failed'}
                JobFailure {'Create suspended process in the job'}
            }
            if($controller.StandardOutput.ReadToEnd() -or
                $controller.StandardError.ReadToEnd() -notlike "*$expected*"){
                throw "Unexpected blocker for $Scenario"
            }
        }else{
            $line=$controller.StandardOutput.ReadLineAsync()
            if(!$line.Wait(9000) -or $line.Result -notmatch '^SUSPENDED (\d+)$'){
                throw 'Expected a job-owned suspended process'
            }
            $child=[Diagnostics.Process]::GetProcessById([int]$Matches[1])
            # The launcher supplies the fixed image path to CreateProcess.
            # Keep the exact process handle open across controller exit.
            if(!$child.Handle -or $child.HasExited){throw 'Suspended client already exited'}
            Confirm-LaunchReceiverEmpty $Proxy $Sink
            if($Scenario -eq 'Crash'){
                $controller.Kill()
                if(!$controller.WaitForExit(5000) -or !$child.WaitForExit(5000)){
                    throw 'Closing the job did not stop the suspended client'
                }
                Confirm-Listener $Proxy
            }else{
                Confirm-Listener $Proxy
                Send-ProxyCommand $controller "Resume $Run"
                if(!$controller.WaitForExit(15000)){throw 'Controlled launch timed out after admission'}
                if($controller.ExitCode -ne 0){
                    $detail=$controller.StandardError.ReadToEnd().Trim()
                    throw "Controlled launch exited $($controller.ExitCode) after admission. $detail"
                }
                Send-ProxyCommand $Proxy relay
                Read-ProxyState $Proxy RELAYED
                if(!$Sink.Pending()){throw 'Missing first request through the relay'}
                $peer=$Sink.AcceptTcpClient()
                try {
                    $peer.ReceiveTimeout=2000
                    if($peer.GetStream().ReadByte() -ne 42){throw 'Controlled launch payload mismatch'}
                }finally{$peer.Dispose()}
            }
        }
        Confirm-LaunchReceiverEmpty $Proxy $Sink
        if(Get-CimInstance Win32_Process -Filter "Name='Managed.exe'" |
            Where-Object ExecutablePath -eq "$root\Managed.exe"){
            throw "Surviving managed process after $Scenario"
        }
        Write-Output "PASS controlled launch $Scenario"
    }finally{
        if(!$controller.HasExited){$controller.Kill(); $controller.WaitForExit(5000)|Out-Null}
        $controller.Dispose()
        if($child){$child.Dispose()}
    }
}
function Confirm-Substitute {
    $other=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,38113)
    $other.ExclusiveAddressUse=$true
    try{
        $other.Start()
        Invoke-ClientProbe Managed 4 38113 local 10013
        if($other.Pending()){throw 'Substitute received a connection'}
        Invoke-ClientProbe Control 4 38113 local 0
        if(!$other.Pending()){throw 'Substitute control missing'}
        $peer=$other.AcceptTcpClient()
        try{$peer.ReceiveTimeout=2000;if($peer.GetStream().ReadByte() -ne 42){throw 'Missing control payload'}}finally{$peer.Dispose()}
        Write-Output 'PASS replacement listener received only control'
    }finally{$other.Stop()}
}
function Invoke-LeaseScenario([string]$Scenario) {
    $psi=[Diagnostics.ProcessStartInfo]::new("$root\Store.exe",'serve')
    $psi.UseShellExecute=$false
    $psi.CreateNoWindow=$true
    $psi.RedirectStandardInput=$true
    $psi.RedirectStandardOutput=$true
    $psi.RedirectStandardError=$true
    $proxy=[Diagnostics.Process]::Start($psi)
    try{
        Read-ProxyState $proxy BOUND
        Confirm-Listener $proxy
        Invoke-ClientProbe Managed 4 38113 local 10013
        if($Scenario -eq 'Failure'){
            Send-ProxyCommand $proxy fail
            Read-ProxyState $proxy ABORTED
            Invoke-ClientProbe Managed 4 38113 local 10013
        }else{
            Send-ProxyCommand $proxy grant
            Read-ProxyState $proxy READY
            Confirm-Listener $proxy
            $sink=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,38114)
            $sink.ExclusiveAddressUse=$true
            try{
                $sink.Start()
                Invoke-ClientProbe Managed 4 38114 local 10013
                Invoke-ClientProbe Managed 4 38113 alias 10013
                Confirm-DatagramBlock
                Invoke-ClientProbe Managed 6 38113 local 10013
                if($sink.Pending()){throw 'Direct connection to sink'}
                Invoke-ClientProbe Managed 4 38113 local 0
                Send-ProxyCommand $proxy relay
                Read-ProxyState $proxy RELAYED
                if(!$sink.Pending()){throw 'No relay delivery'}
                $peer=$sink.AcceptTcpClient()
                try{$peer.ReceiveTimeout=2000;if($peer.GetStream().ReadByte() -ne 42){throw 'Relay payload mismatch'}}finally{$peer.Dispose()}
                Write-Output "PASS $Scenario exclusive TCP relay and direct sink denial"
                if($Scenario -eq 'Normal'){
                    Invoke-NicEvidence $true
                    foreach($launch in 'UnknownReady','JobFailure','Crash','Resume'){
                        Invoke-ControlledLaunch $proxy $sink $launch
                    }
                }
            }finally{$sink.Stop()}
        }
        if($Scenario -eq 'Crash'){$proxy.Kill()}else{Send-ProxyCommand $proxy stop}
        if(!$proxy.WaitForExit(5000)){throw 'Lease owner failed to exit'}
        if($Scenario -ne 'Crash' -and $proxy.ExitCode -ne 0){throw 'Lease shutdown failed'}
    }finally{
        if(!$proxy.HasExited){$proxy.Kill();$proxy.WaitForExit()}
        $proxy.Dispose()
    }
    Confirm-Substitute
    Invoke-LabWriter verify
    Write-Output "PASS $Scenario fail-closed"
}
function Invoke-RouteScenario([string]$Scenario) {
    $start=[Diagnostics.ProcessStartInfo]::new("$root\Launcher.exe",'route')
    $start.UseShellExecute=$false
    $start.CreateNoWindow=$true
    $start.RedirectStandardInput=$true
    $start.RedirectStandardOutput=$true
    $start.RedirectStandardError=$true
    $sink=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,38114)
    $sink.ExclusiveAddressUse=$true
    $controller=$null
    $child=$null
    $peer=$null
    try {
        $sink.Start()
        $accept=$sink.AcceptTcpClientAsync()
        $controller=[Diagnostics.Process]::Start($start)
        Send-ProxyCommand $controller "Ready $Run"
        $line=$controller.StandardOutput.ReadLineAsync()
        if(!$line.Wait(9000) -or $line.Result -notmatch '^SUSPENDED (\d+)$'){
            throw 'Route client was not created suspended'
        }
        $child=[Diagnostics.Process]::GetProcessById([int]$Matches[1])
        if(!$child.Handle -or $child.HasExited){throw 'Route client already exited'}
        $bound=$false
        for($i=0;$i -lt 4;$i++){
            $line=$controller.StandardOutput.ReadLineAsync()
            if(!$line.Wait(9000)){break}
            if($line.Result -eq 'ROUTE-BOUND'){$bound=$true;break}
            if($line.Result -notlike 'Verified *'){break}
        }
        if(!$bound -or $accept.IsCompleted){throw 'Expected empty receiver before route admission'}
        $sample=[Diagnostics.Stopwatch]::GetTimestamp()
        if($Scenario -eq 'Stale'){
            Send-ProxyCommand $controller "sample synthetic-exit $($sample-[Diagnostics.Stopwatch]::Frequency)"
            if(!$controller.WaitForExit(7000) -or $controller.ExitCode -ne 1 -or
                $controller.StandardError.ReadToEnd().Trim() -ne 'Route admission rejected: invalid-sample' -or
                !$child.WaitForExit(1000) -or $accept.IsCompleted){
                throw 'Stale sample failed to block launch before first request'
            }
            Confirm-Substitute
            Invoke-LabWriter verify
            Write-Output 'PASS stale route rejected before first request and suspended job removed'
            return
        }
        Send-ProxyCommand $controller "sample synthetic-exit $sample"
        if(!$accept.Wait(2000)){throw 'Missing first route connection'}
        $peer=$accept.Result
        $peer.ReceiveTimeout=2500
        $stream=$peer.GetStream()
        if($stream.ReadByte() -ne 0 -or $stream.ReadByte() -ne 1){throw 'Missing ordered stream baseline'}
        $trigger=[Diagnostics.Stopwatch]::GetTimestamp()
        $expected=switch($Scenario){
            Network { Send-ProxyCommand $controller network-change; 'network-changed' }
            Listener { Send-ProxyCommand $controller listener-loss; 'listener-lost' }
            Exit { Send-ProxyCommand $controller "sample other-exit $trigger"; 'exit-changed' }
            Failure { Send-ProxyCommand $controller failed; 'check-failed' }
            Race { Send-ProxyCommand $controller race; 'network-changed','listener-lost','exit-changed','check-failed' }
            Expiry { $trigger=$sample+[long]([Diagnostics.Stopwatch]::Frequency); 'sample-expired' }
        }
        $sequence=2
        $lastDelivery=$trigger
        while(($value=$stream.ReadByte()) -ne -1){
            if($value -ne $sequence++){throw 'Unexpected stream sequence'}
            $lastDelivery=[Diagnostics.Stopwatch]::GetTimestamp()
        }
        $eof=[Diagnostics.Stopwatch]::GetTimestamp()
        if(!$controller.WaitForExit(7000) -or $controller.ExitCode -ne 0 -or !$child.WaitForExit(1000)){
            throw 'Route revocation did not complete'
        }
        $result=$controller.StandardOutput.ReadToEnd().Trim()
        if($result -notmatch '^REVOKED (\S+) (\d+) (\d+)$' -or $Matches[1] -notin $expected){
            throw "Unexpected revocation result for $Scenario ($result)"
        }
        $detected=[long]$Matches[2]
        $stopped=[long]$Matches[3]
        if($detected -lt $trigger -or $stopped -lt $detected -or $lastDelivery -gt $stopped){
            throw 'Delivery continued after teardown or timing evidence was invalid'
        }
        # A receiver sees any bytes already queued to its TCP connection. The
        # measured sampling gap is not a bound for unobserved, transient changes.
        $ms=1000.0/[Diagnostics.Stopwatch]::Frequency
        Write-Output ('TIMING {0} detection {1:F2} ms, job stopped {2:F2} ms, receiver EOF {3:F2} ms from trigger' -f
            $Scenario,(($detected-$trigger)*$ms),(($stopped-$trigger)*$ms),(($eof-$trigger)*$ms))
        Start-Sleep -Milliseconds 250
        if($sink.Pending() -or (Get-CimInstance Win32_Process -Filter "Name='Managed.exe'" |
            Where-Object ExecutablePath -eq "$root\Managed.exe")){
            throw 'Unexpected route relaunch or receiver connection'
        }
    } finally {
        if($controller){
            if(!$controller.HasExited){$controller.Kill();$controller.WaitForExit(5000)|Out-Null}
            $controller.Dispose()
        }
        if($child){$child.Dispose()}
        if($peer){$peer.Dispose()}
        $sink.Stop()
    }
    Confirm-Substitute
    Invoke-LabWriter verify
    Write-Output "PASS route $Scenario persistent denial, stream closed and no relaunch"
}
switch($Phase){
    BrowserAdmission {
        $null | & "$root\BrowserAdmission.exe"
        if($LASTEXITCODE){throw 'Browser admission decision fixtures failed'}
    }
    Monitor {
        $env:PX_LEASE=([guid]$pins.Lease).ToString()
        $null | & "$root\Launcher.exe" test-route-monitor
        if($LASTEXITCODE){throw 'Route monitor self-test failed'}
        Invoke-LabWriter verify
        Confirm-Substitute
        $control=Start-Process -FilePath "$PSHOME\powershell.exe" -ArgumentList '-NoProfile -Command Start-Sleep -Seconds 180' -WindowStyle Hidden -PassThru
        try {
            foreach($case in 'Stale','Network','Listener','Exit','Failure','Expiry','Race'){
                Invoke-RouteScenario $case
                if($control.HasExited){throw 'Unrelated control process exited'}
            }
            Write-Output 'PASS route unrelated process survived all revocations'
            Write-Output 'Sampling configuration: 1000 ms sample lifetime, 25 ms polling, 100 ms coverage recheck target'
        } finally {
            if(!$control.HasExited){$control.Kill();$control.WaitForExit()}
            $control.Dispose()
        }
        Confirm-Delivery $true
    }
    Capture {
        Invoke-LabWriter absent
        Invoke-NicEvidence $false
    }
    Lease {
        $env:PX_LEASE=([guid]$pins.Lease).ToString()
        Invoke-LabWriter verify
        Confirm-Substitute
        foreach($case in 'Failure','Normal','Crash'){Invoke-LeaseScenario $case}
        Confirm-Delivery $true
    }
    Baseline {
        Invoke-LabWriter absent
        Confirm-Delivery $false
        $listener=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,38113)
        try {
            $listener.ExclusiveAddressUse=$true
            $listener.Start()
            Invoke-ClientProbe Control 4 38113 local 0
            $peer=$listener.AcceptTcpClient()
            $peer.Dispose()
            Invoke-ControlledLaunch $null $listener UnknownCoverage
        }finally{$listener.Stop()}
    }
    Apply {
        Invoke-LabWriter absent
        Confirm-Delivery $false
        Invoke-LabWriter abort
        Invoke-LabWriter absent
        Confirm-Delivery $false
        Invoke-LabWriter apply
        Invoke-LabWriter verify
        Invoke-LabWriter apply
        Confirm-Delivery $true
    }
    Verify {
        Invoke-LabWriter verify
        Confirm-Delivery $true
    }
    Rollback {
        Invoke-LabWriter remove
        Invoke-LabWriter absent
        Confirm-Delivery $false
    }
}
