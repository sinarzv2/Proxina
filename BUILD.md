# Proxina 2.0 build and regression checks

Use a disposable Windows x64 test account or VM with .NET Framework 4.8, WSH, Windows PowerShell, Node 24 and a trusted v2rayN test distribution. Close any running Proxina watcher first. Do not copy real profiles. Only the core binaries in DIR are needed. Check for bin\xray\xray.exe, bin\sing_box\sing-box.exe and bin\mihomo\mihomo.exe.

Run all tests inside the isolated disposable Windows VM. Never run lab code or change networking on the host. Run from the extracted source directory, replacing the example path.

    $env:DIR = 'C:\Lab\v2rayN'
    .\Build.ps1
    .\Build.ps1 -Lab
    node .\test.cjs

Expect fourteen PASS lines and exit 0. Trials use generated SQLite data and leave a trial directory for local inspection. LAB installation redirects the app and shortcut to this directory. The test copies the release executable into the trial for sync and watcher checks. It does not exercise real sign-in, UI clicks or the subscription timer. Never ship Lab.exe or trial data. Package only build\Proxina-Setup.exe for end users.

Build.ps1 lists each C# input explicitly. Keep extra laboratory tools out of the release target. Run one step at a time and preserve a known-good copy before each change.

## Package locally

Run .\Package.ps1 in a clean source checkout. It writes the distribution ZIP and a staging directory under dist. Publish the distribution ZIP and its matching release installer with SHA-256 checksums. Inspect the file list and compare the included SHA256.txt against the extracted files before sharing.

## Routing checks on main

The following checks apply to builds from main after v2.0.

- Omit Port for an unrestricted rule. An explicit empty, null or malformed Port causes the entire rule to be skipped.
- Run the release executable with `--preview "<path to guiConfigs>"` in a writable test directory. Wait for the process to exit and use preview.log beside the executable only after exit code 0. A failed run can leave an older report in place. If an open SQLite WAL database prevents read-only access, close the application holding it and retry. Leave database sidecar files intact.
- The LAB suite checks reload diagnostics against simulated core IDs and deadlines. A served request alone does not establish a core change. These tests do not trigger a real reload.

## Protection model checks on main

The LAB suite tests state transitions, exit decisions and HTTPS sampling through a local proxy. Allow loopback connections for the temporary test processes. The tests use a short-lived self-signed certificate for a synthetic endpoint and do not install it in the Windows trust store. The suite also checks that the release executable rejects these test commands. Passing these checks does not establish traffic enforcement for applications or browsers.

FilterPlan.cs and FilterTransaction.cs are LAB-only inputs. Tests simulate IPv4 and IPv6 decisions and transaction failure, retry and scoped removal in memory. They install no filters. See the [WFP review](docs/wfp-review.md) for the VM-only preflight and evidence requirements.
