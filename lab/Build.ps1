# Execute only through PowerShell Direct inside the designated disposable guest.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Run)
$ErrorActionPreference='Stop'
. "$PSScriptRoot\Test.ps1" -Run $Run -Phase Guard
$root="C:\ProxinaLab\Runs\$Run"
if(Test-Path $root){throw 'Use a fresh run ID. Keep old writers for rollback.'}
New-Item -ItemType Directory -Path $root|Out-Null
$compiler="$env:windir\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
$common=@('/nologo','/platform:x64','/target:exe','/optimize+')
foreach($client in 'Managed','Control'){
    $result=& $compiler @common /define:LAB /define:CLIENT "/out:$root\$client.exe" "$PSScriptRoot\WfpStore.cs"
    if($LASTEXITCODE){throw "Client build failed $result"}
}
$hash=(Get-FileHash "$root\Managed.exe").Hash
$uuid=(Get-CimInstance Win32_ComputerSystemProduct).UUID
$mac=(Get-NetAdapter).MacAddress.Replace('-','')
if($uuid -notmatch '^[a-f0-9-]{36}$' -or $mac -notmatch '^[a-f0-9]{12}$'){throw 'Invalid guest pins'}
@"
static class Pins {
    public const string Run="$Run",Uuid="$uuid",Mac="$mac",Hash="$hash";
    public const string Provider="$($pins.Provider)",Sub="$($pins.Sub)",V4="$($pins.V4)",V6="$($pins.V6)";
}
"@ | Set-Content "$root\Pins.cs" -Encoding ASCII
$result=& $compiler @common /define:LAB /r:System.Management.dll "/out:$root\Store.exe" "$PSScriptRoot\WfpStore.cs" "$root\Pins.cs" "$PSScriptRoot\..\FilterPlan.cs" "$PSScriptRoot\..\FilterTransaction.cs"
if($LASTEXITCODE){throw "Writer build failed $result"}
Get-FileHash "$root\Store.exe","$root\Managed.exe","$root\Control.exe"|Select-Object Path,Hash
