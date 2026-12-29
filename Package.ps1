$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
try {
    & .\Build.ps1
    $stage = Join-Path $PSScriptRoot ('dist\' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path "$stage\prompts" -Force | Out-Null
    Copy-Item build\Proxina-Setup.exe,Install-EN.html,Install-FA.html,README.md,ROADMAP.md,BUILD.md $stage
    Copy-Item prompts\[0-9][0-9].md "$stage\prompts"
    New-Item -ItemType Directory -Path "$stage\docs" | Out-Null
    Copy-Item docs\wfp-review.md "$stage\docs"
    Compress-Archive -LiteralPath Proxina.cs,Setup.cs,FilterPlan.cs,FilterTransaction.cs,Build.ps1,Package.ps1,BUILD.md,test.cjs,README.md,ROADMAP.md,Install-EN.html,Install-FA.html,"$stage\prompts","$stage\docs" -DestinationPath "$stage\Proxina-Source.zip"
    Get-ChildItem -LiteralPath $stage -File -Recurse | Sort-Object FullName | ForEach-Object {
        (Get-FileHash -LiteralPath $_.FullName).Hash + '  ' + $_.FullName.Substring($stage.Length+1).Replace('\','/')
    } | Set-Content "$stage\SHA256.txt" -Encoding ascii
    Compress-Archive -Path "$stage\*" -DestinationPath dist\Proxina-2-Windows-x64.zip -Force
    Write-Output (Resolve-Path dist\Proxina-2-Windows-x64.zip).Path
} finally { Pop-Location }
