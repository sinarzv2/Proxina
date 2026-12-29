param([switch]$Lab)
$ErrorActionPreference="Stop"
Set-Location $PSScriptRoot
New-Item -ItemType Directory -Force build | Out-Null
$compiler="$env:windir\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
$options=@('/nologo','/target:winexe','/platform:x64','/optimize+','/r:System.Web.Extensions.dll','/r:System.Windows.Forms.dll','/r:System.Drawing.dll','/r:Microsoft.CSharp.dll')
$sources=@('Proxina.cs','Setup.cs')
if($Lab){
    $options+=@('/define:LAB','/out:build\Lab.exe')
    $sources+=@('FilterPlan.cs','FilterTransaction.cs')
}else{
    $options+='/out:build\Proxina-Setup.exe'
}
& $compiler @options @sources
if($LASTEXITCODE -ne 0){throw 'Build failed'}
