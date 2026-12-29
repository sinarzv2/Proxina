# PowerShell Direct only. Host inventory and keys must be archived before this file runs.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Run,
    [ValidateSet('Guard','Baseline','Apply','Verify','Rollback')][string]$Phase='Guard'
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
switch($Phase){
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
