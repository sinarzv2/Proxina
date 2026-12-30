# PowerShell Direct only. Host inventory and keys must be archived before this file runs.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Run,
    [ValidateSet('Guard','Baseline','Apply','Verify','Rollback','Lease','Capture')][string]$Phase='Guard'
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
                if($Scenario -eq 'Normal'){Invoke-NicEvidence $true}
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
switch($Phase){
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
