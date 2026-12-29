# Proxina 2.0 build and regression checks

Use a disposable Windows x64 test account or VM with .NET Framework 4.8, WSH, Windows PowerShell, Node 24 and a trusted v2rayN test distribution. Close any running Proxina watcher first. Do not copy real profiles. Only the core binaries in DIR are needed. Check for bin\xray\xray.exe, bin\sing_box\sing-box.exe and bin\mihomo\mihomo.exe.

Run from the extracted source directory, replacing the example path.

    $env:DIR = 'C:\Lab\v2rayN'
    .\Build.ps1
    .\Build.ps1 -Lab
    node .\test.cjs

Expect six PASS lines and exit 0. Trials use generated SQLite data and leave a trial directory for local inspection. LAB installation redirects the app and shortcut to this directory. The test copies the release executable into the trial for sync and watcher checks. It does not exercise real sign-in, UI clicks or the subscription timer. Never ship Lab.exe or trial data. Package only build\Proxina-Setup.exe for end users.

Build.ps1 lists each C# input explicitly. Keep extra laboratory tools out of the release target. Run one step at a time and preserve a known-good copy before each change.

## Package locally

Run .\Package.ps1 in a clean source checkout. It writes the distribution ZIP and a staging directory under dist. Publish the distribution ZIP and its matching release installer with SHA-256 checksums. Inspect the file list and compare the included SHA256.txt against the extracted files before sharing.
