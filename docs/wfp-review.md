# WFP review gate

**Scope — isolated VM only.** Step 12 uses evidence-based technical checks. Host filtering, deployment and release remain out of scope. Native precedence, persistence and recovery from actual filter failure still need measured evidence.

## VM-only preflight

1. On the host, read Hyper-V metadata only for validation. Match the lab inventory to the exact VM ID, its powered-off clean checkpoint ID, disk chain, and the sole adapter on a private switch with no other peers. Verify a successful offline recovery rehearsal. Preserve a host recovery path independent of guest networking.
2. Use PowerShell Direct bound to that VM ID for guest work. Check the guest name, Hyper-V identity, OS, BFE, interfaces and absence of IPv4 and IPv6 default routes. Record a fresh per-run guest identity from the verified session. Fail closed on missing or inconsistent evidence, including after a checkpoint restore. Never rely on a computer name or environment variable alone.
3. Build and run every test inside the guest. Never execute experimental binaries on the host. Before native writes, verify the expected guest inside both the entry point and writer. Use only a local guest engine. Limit the transaction to one synthetic executable with an exact AppId. Require successful receiver and unrelated control baselines on both families for the actual test paths. Loopback alone cannot establish off-machine behavior.
4. Save the proposed provider, sublayer and filter keys and rollback instructions outside the VM before applying. Stop on identity drift, lost isolation, unobservable traffic, an unavailable checkpoint, unclear ownership or effects on unrelated applications. Recover the guest from the host without changing host networking. Do not remove foreign policy.
5. Record each result. A missing runtime check blocks the native write. Tests for persistence and denial are step 12 outcomes, not prerequisites for writing the lab code.

The [build guide](../BUILD.md) and [roadmap](../ROADMAP.md) define the current release scope. [Step 09](../prompts/09.md) models allow and deny decisions in memory. [Step 10](../prompts/10.md), committed as `a14ab67`, passed the synthetic regression suite, including a failed second add, rollback, retry and removal by ownership. Steps 09 and 10 exercise no WFP classification or filter lifetimes. The native filter tests below are planned. Record lab-specific preflight evidence separately.

## Design and negative tests

Run the planned tests only in an authorized Windows x64 VM on a private test network. Use synthetic executables, a local proxy double, and synthetic receiving endpoints with no route to real services. For each negative, first prove the receiver and capture path work with a positive control on the same address family. Test the managed executable and a registered helper, and compare an unrelated process with its own baseline. Any unexpected delivery, ambiguous attribution, or missing observation keeps the gate blocked.

### Application identity and endpoint scope

Derive the application ID blob from each existing, fully qualified executable path with `FwpmGetAppIdFromFileName0`. Match the blob with `FWPM_CONDITION_ALE_APP_ID` on both `FWPM_LAYER_ALE_AUTH_CONNECT_V4` and `FWPM_LAYER_ALE_AUTH_CONNECT_V6`. Treat identity lookup failure or an unreviewed path change as an admission failure. For matching images, permit only TCP to the designated loopback address and port in its address family. Apply the scoped default deny on both layers. An AppId derived from a path supplies an image match. The launch design must establish which managed session owns that image and verify the identity of the listener separately. [App ID API](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmgetappidfromfilename0), [filter conditions](https://learn.microsoft.com/en-us/windows/win32/fwp/populating-filter-conditions), [ALE layers](https://learn.microsoft.com/en-us/windows/win32/fwp/ale-layers), [exclusive socket binding](https://learn.microsoft.com/en-us/windows/win32/winsock/using-so-reuseaddr-and-so-exclusiveaddruse).

**Negative test.** Attempt a direct connection from both registered images using IPv4, IPv6 and mapped IPv4 on a dual-stack socket. Also try UDP, a LAN address and a different loopback port. Require no delivery. Start a same-name control image in a different directory and verify its baseline connectivity. Point the managed launcher at a moved image with an unreviewed AppId and require refusal before dispatch. End the approved proxy and substitute a synthetic listener on the same tuple. Require admission to close and verify the substitute receives no managed application payload.

### Filter weights and precedence

Use a dedicated Proxina sublayer with distinct, explicit filter weights. Within each family, a matching loopback TCP exception ranks above the AppId-scoped fallback block in that same sublayer. Keep the exception overridable so that other policy can still deny it. WFP orders sublayers separately from filters and selects the first terminating match within a sublayer. The final decision also depends on arbitration across sublayers and enforcement at other layers. Treat configured weights as design inputs and verify effective weights and decisions on the target build. [Filter weight assignment](https://learn.microsoft.com/en-us/windows/win32/fwp/filter-weight-assignment), [filter arbitration](https://learn.microsoft.com/en-us/windows/win32/fwp/filter-arbitration), [filter structure and effective weight](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_filter0).

**Negative test.** Invert the exception and fallback weights on each family in a VM test variant. The approved tuple must be denied and the admission check must fail. Restore the intended ordering, confirm the approved tuple works, and repeat the off-tuple negatives. Save the configured and effective weights, matched filters and outcomes.

### Conflicts with other providers

Inspect overlapping filters in other sublayers and layers, including Windows Firewall, IPsec and installed VPN or security providers from the target configuration. Decline admission when required visibility is missing or the observed result disagrees with the policy. Keep foreign policy in place. Record the provider, sublayer and effective filter IDs for unexpected decisions. [Filter arbitration](https://learn.microsoft.com/en-us/windows/win32/fwp/filter-arbitration), [BFE access and enumeration](https://learn.microsoft.com/en-us/windows/win32/fwp/access-control), [WFP diagnostics](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-wfp).

**Negative test.** Introduce foreign permits for prohibited destinations above and below the candidate sublayer, including a non-overridable permit variant where supported. The receiver must see no protected traffic for every configuration declared supported. Introduce a foreign block on the approved tuple and require admission to fail without changing foreign entries. A permit conflict that delivers protected traffic blocks support for that configuration.

### Persistent denial and ownership

Use an explicitly persistent deny policy in a non-dynamic session for any design that claims denial after controller exit. Match the lifetime of the provider, sublayer and referenced objects to the filter lifetime. Verify that BFE reloads persistent objects under the proposed provider and service configuration. Microsoft documents an auto-start requirement when the persistent object has an associated provider with a Windows service name. Store the intended filter GUIDs and their provider and sublayer before applying the complete plan in a single transaction. Abort on any failed operation and reconcile by those keys after an ambiguous commit result. [Object management](https://learn.microsoft.com/en-us/windows/win32/fwp/object-management), [transaction abort](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmtransactionabort0), [filter structure](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_filter0).

**Negative test.** Fail the second native add and verify the previous filter set and denial remain intact. Retry and confirm one complete owned set. Close the controller and restart BFE in the VM, then verify the persistent set loads and direct probes stay blocked. Include a provider configuration that does not meet the documented load conditions and require the admission check to fail when the persistent set is absent. Capture delivery attempts throughout the restart as well as after it.

### Boot and service-readiness gaps

Keep dispatch locked until BFE is available and the effective policy, required identities and proxy have been verified. Boot-time and persistent filters are distinct. Microsoft describes an atomic boot-to-persistent handoff when both are in place, but the availability and effect of this AppId policy before BFE must be measured on each supported build. Require an independently enforced network boundary if protected dispatch can occur while local policy is unavailable. [WFP startup and handoff](https://learn.microsoft.com/en-us/windows/win32/fwp/basic-operation), [filter lifetime flags](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_filter0).

**Negative test.** Cold boot with an early synthetic launch request, delay BFE and force a BFE initialization failure in separate trials. Observe from VM start through readiness with receiver-side capture. Require the managed executable to stay locked until verification and no protected traffic to leave during the gap. If a design claims pre-BFE filtering, require an early probe that actually reaches the network authorization path during that interval and confirm the deny independently of the launcher. An unobservable interval leaves the claim blocked.

### Privileges

Keep the UI and managed processes unprivileged. Give a dedicated policy writer only the BFE rights required for the reviewed operations, including write transactions, adding filters, linking to referenced objects and deleting owned filters. Restrict its inputs to the approved plan. Use a reviewer identity with enough read access to observe overlapping policy. BFE enumeration can omit objects the caller cannot read. [BFE access control and required rights](https://learn.microsoft.com/en-us/windows/win32/fwp/access-control).

**Negative test.** Run with a standard token and with each required writer permission removed in turn. Try to create, replace or remove the plan. Require an error, the previous committed state and no protected dispatch with unverified policy. Confirm that the UI and protected process cannot mutate the store and that incomplete enumeration cannot satisfy the review.

### Shared DNS

Windows applications can ask the DNS Client service to resolve a name. The shared resolver path requires separate evidence because an AppId rule at the application's connect layer only matches traffic classified under that identity. Require name resolution through the approved proxy path with no system resolver fallback for managed traffic. Preserve resolver access for unrelated processes. [Windows DNS resolution](https://learn.microsoft.com/en-us/windows-server/networking/dns/queries-lookups), [ALE layers](https://learn.microsoft.com/en-us/windows/win32/fwp/ale-layers).

**Negative test.** Use unique uncached names under a synthetic zone. Disable the proxy and have the managed fixture request resolution through the Windows resolver and try direct UDP/TCP DNS and DoH. The test resolver must receive zero managed queries, including those delegated to the shared service, and an unrelated control lookup must still work. Any delegated query blocks the DNS containment claim.

### Unknown children and brokers

Resolve and register every helper image before managed launch. Use process containment to manage only the session's tree. Windows job objects normally include children created via `CreateProcess`, with documented exceptions for breakaway and other creation paths. Require proof that unexpected images and requests delegated to an already-running broker cannot send a first packet before containment. Refuse admission while coverage is incomplete. [Job objects and child processes](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects), [process creation flags](https://learn.microsoft.com/en-us/windows/win32/procthread/process-creation-flags).

**Negative test.** Have a synthetic parent attempt to dispatch an unregistered child, a breakaway child and a pre-existing broker, each with a request scheduled immediately on dispatch. Require no first packet at the receiver and no termination of the unrelated control session. A child discovered only after it sends traffic fails the gate.

### Crash behavior and existing flows

Keep the last verified deny policy when the controller exits. Gate restart on policy and proxy verification, revoke access on proxy or supervisor loss, and close managed streams and sessions. WFP documents reauthorization on the next packet after a relevant policy change. Measure the effect on active TCP streams and retries. In-memory ownership from step 10 cannot support crash recovery, so verify recovery against the durable key inventory and actual store after restart. [WFP object lifetimes](https://learn.microsoft.com/en-us/windows/win32/fwp/object-management), [ALE reauthorization](https://learn.microsoft.com/en-us/windows/win32/fwp/ale-re-authorization), [exclusive socket binding](https://learn.microsoft.com/en-us/windows/win32/winsock/using-so-reuseaddr-and-so-exclusiveaddruse).

**Negative test.** Terminate the controller before commit and immediately after commit but before client acknowledgement. Compare the native store to the last complete generation, retry and check for duplicates. With an active managed stream, kill the supervisor and proxy separately while sending numbered synthetic messages and reconnect attempts. Require zero delivery after revocation, no direct retry, and no restart before revalidation. Record the failure and last delivery times from independent observations.

### Offline recovery

Before any authorized VM run, create a verified pre-change checkpoint with the foreign control policy in place. Confirm the host console works without guest networking. Keep a copy of the owned provider, sublayer and filter GUID inventory outside the guest. If BFE is reachable from the console, close managed dispatch and remove only verified owned keys, then confirm the unrelated baseline. If BFE or guest access is unavailable, restore the pre-change checkpoint from the host with guest networking isolated. Recheck the foreign control policy, connectivity and absence of owned filters before normal VM use. [Delete a filter by key](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmfilterdeletebykey0), [Hyper-V VM console](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/virtual-machine-connection), [Hyper-V checkpoint recovery](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/checkpoints).

**Negative test.** Simulate guest network lockout and loss of the controller's local state. With console access, rehearse scoped deletion using the external inventory and prove that foreign rules remain. In a separate trial make BFE unavailable and restore the checkpoint from the host without guest networking or a remote guest session. Confirm the pre-change state and unrelated control connectivity. An inaccessible or unverified recovery path keeps the gate blocked.

## Evidence required for release

For each trial, retain the exact Windows build and VM baseline, the design revision, the provider and filter keys and runtime IDs, synthetic probes and receiver captures, and timestamps for boot, commit, crash and recovery events where relevant. Collect WFP state and boot policy from the VM and correlate observed drops to WFP events and the receiving endpoint. Record a separate result and evidence location for each negative and its positive control. A missing, skipped or failed test cannot satisfy the gate. [WFP diagnostics](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-wfp), [filter origin and runtime IDs](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/filter-origin-documentation).

| Required gate | Status | Evidence needed |
| --- | --- | --- |
| Precedence | **Blocked** | Both ALE families, endpoint exception, scoped default deny and conflicting providers on each supported configuration |
| Persistent denial | **Blocked** | Observed boot and BFE handoff, restart, transaction failure and crash tests with continuous receiver evidence |
| Offline recovery | **Blocked** | Successful scoped removal and host checkpoint recovery with the foreign control policy verified |
| VM isolation | **Per run** | Record preflight results for the exact guest, checkpoint and test scope before native changes. A passed lab run does not authorize host filtering. |
