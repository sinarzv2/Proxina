# Proxina

**Windows x64 · v2.0 · v2rayN routing synchronizer**

Proxina combines *proxy* and *Sina*. Manage compatible routing rules in one place, even when subscriptions replace your custom configurations.

[Build and test](BUILD.md) · [Roadmap](ROADMAP.md) · [English offline guide](Install-EN.html) · [Persian offline guide](Install-FA.html)

## Get started

[Download Proxina 2.0 for Windows x64](https://github.com/sinarzv2/Proxina/releases/download/v2.0/Proxina-2-Windows-x64.zip) · [Standalone installer](https://github.com/sinarzv2/Proxina/releases/download/v2.0/Proxina-Setup.exe) · [Release notes and checksums](https://github.com/sinarzv2/Proxina/releases/tag/v2.0)

The full ZIP includes both installation guides. For the standalone installer, use the SHA256SUMS.txt file on the release page.

If you cloned this repository, run `.\Package.ps1` from Windows PowerShell at the repository root. Open `dist\Proxina-2-Windows-x64.zip` and extract it before installation. If you already have this ZIP, skip the build. Open the HTML guides locally after downloading them.

**Protection status** — Claude Code, desktop and browser safeguards are [planned](ROADMAP.md#protection-contract). This version cannot prevent an application from using an Iranian exit IP.

## What this release does

Proxina follows the single active v2rayN routing profile and copies compatible rules into supported custom files, including newly imported or replaced files. It supplies no account, server, domain list or routing preset. Standard profiles stay under v2rayN control. Existing provider routes can still allow direct traffic.

> **Important**  This build does not enable System Proxy or TUN, block leaks, enforce an exit country or include a kill switch. A successful delay test does not establish traffic coverage.

## Before installation

1. Use Windows 10 or 11 x64 with .NET Framework 4.8, Windows Script Host for shortcuts and a writable local v2rayN installation. Reference layout: v2rayN 7.25.6. Other versions may differ. Standalone cores lack the required v2rayN database.

2. Launch v2rayN once. Import your own trusted configuration. Select and save exactly one active profile under Settings → Routing settings. Test the connection and record the result.

3. Stop any previous rule synchronizer, disable its startup shortcut and restore its original files or reimport clean profiles. Older managed rules can otherwise remain active. Close v2rayN and back up the entire v2rayN folder to a private location. Reopen v2rayN.

4. Extract the full ZIP to a local folder. In PowerShell there, run `Get-FileHash .\Proxina-Setup.exe -Algorithm SHA256` and compare with `SHA256.txt`. A mismatch means stop. The installer is unsigned. Verify its origin separately and respect Windows security policy.

## Install for the current user

1. Open `Proxina-Setup.exe` as your usual Windows user. No system service is installed. Check the detected folder, especially when several v2rayN copies exist.

2. Use Browse to choose the folder containing `guiConfigs` or that directory itself. It must contain `guiNDB.db` and `guiNConfig.json`. Avoid the bin and binConfigs folders.

3. Review the three switches below. Click Install / Apply, wait a few seconds and open Status log. Close the window after saving. The background worker continues. Use Start → Proxina to reopen the manager.

## Choose the switches

**Start with Windows for this user** —
Launches the worker at sign-in. If disabled, Apply still starts it now. After signing in again, use Apply to restart it.

**Convert legacy VLESS / Trojan** —
For Xray 26.12.22, flattens eligible single-server settings with one VLESS user. Disable before applying if your core requires the old syntax. Disabling later leaves converted files in place.

**Local reload fallback** —
After a supported rule change, waits about six seconds for a core restart. If needed, creates a temporary loopback subscription in the database, then attempts cleanup. Allow about two minutes. Disable for native reload only. A server file replacement alone does not guarantee a restart.

## Check a change safely

1. Use a disposable custom test profile. Add an enabled direct domain rule for `full:probe.invalid` to the active routing profile and save. This reserved name is only for checking files. No live request is needed.

2. Open Status log. Check EligibleRules and updated. Inspect the matching custom file locally for `probe.invalid`. A later unchanged pass can show updated=0. Remove the test rule, save and confirm the entry disappears. Switch active profiles to verify the same behavior.

3. Check `reload.log` for a changed core process ID. A scheduled or served request alone does not confirm reload. If needed click Reload in v2rayN and repeat its delay test. Check actual app traffic separately in the core log.

## Supported mappings

**Xray JSON** —
Direct, block and proxy for compatible domain or IP rules. Proxy requires a suitable outbound tagged proxy. Supports selected port, network, protocol and inbound constraints. Legacy conversion is specific to Xray.

**sing-box JSON** —
Simple direct domain or IP rules. Leading DNS and sniff actions are preserved.

**Mihomo YAML** —
Simple direct and block rules in a standard multiline rules list in rule mode.

Use domain: for a suffix, full: for an exact name and keyword: for a substring. Literal IPs and CIDR are supported. Avoid combining different constraints on unsupported cores. Process, geo, regex and catch-all rules are outside the supported subset. Managed rules can take priority over existing rules. Review ordering after changes.

## Troubleshooting

**No log or wrong folder** —
Check `%LOCALAPPDATA%\Proxina` and write access. Open v2rayN once, check the selected profile, then Browse again. If shortcuts are blocked, consult the device administrator.

**custom profiles=0** —
Standard profiles or unsupported filenames may be present. The worker looks for database-linked UUID-style JSON or YAML files. Do not rename them manually.

**filtered / skippedMappings** —
Rules excluded at input or incompatible with a destination. Counts can span multiple files. Unsupported counts skipped files. For errors or repeated Retry, wait for updates to finish, check permissions and review `status.log`.

**Delay shows -1** —
Reload, check the selected core and its startup log, then compare with a clean copy. Check server availability and test URL. Do not share full profiles, subscription links or backups.

## Update, remove and recover

1. For a compatible update, back up first, close the manager, run the new installer against the same directory and Apply. To switch directories, Remove the previous link first. Wait for any local refresh to finish.

2. Start → Proxina → Remove. Yes stops sync, removes shortcuts and restores matching unchanged managed files. No stops sync and keeps current files. Cancel aborts. Modified or missing files are skipped. Compare the restored count and Reload v2rayN.

3. Backups and logs remain under `%LOCALAPPDATA%\Proxina`. Backups may contain credentials. Retain them privately until verified. For full rollback close both apps and restore your independent copy. Remove leftover app files only after confirming recovery.

## Package contents

`Proxina-Source.zip` contains source, build instructions and synthetic tests. `ROADMAP.md` tracks future work and `prompts` contains one task per file. Planned protections are not included in this release.
