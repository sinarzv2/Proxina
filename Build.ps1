param([switch]$Lab)
$ErrorActionPreference="Stop"
Set-Location $PSScriptRoot
New-Item -ItemType Directory -Force build | Out-Null
$compiler="$env:windir\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
$options=@('/nologo','/target:winexe','/platform:x64','/optimize+','/r:System.Web.Extensions.dll','/r:System.Windows.Forms.dll','/r:System.Drawing.dll','/r:Microsoft.CSharp.dll')
if($Lab){$options+='/define:LAB';$options+='/out:build\Lab.exe'}else{$options+='/out:build\Proxina-Setup.exe'}
& $compiler @options Proxina.cs Setup.cs
if($LASTEXITCODE -ne 0){throw 'Build failed'}
