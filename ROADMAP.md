# Proxina roadmap

Checked tasks have met their implementation or documentation criteria. Unchecked tasks are planned. Version 2.0 ships routing synchronization only.

## Protection contract

The target for Claude desktop, Claude Code and Claude in a browser is the same. With Iran (IR) denied, no protected request may reach its destination over an Iranian exit. Deny missing, conflicting, stale or changed evidence. The policy must cover the first request, existing streams and retries. The user selects the protected applications and policy. Never bundle provider accounts or personal routing rules.

Before launch, require verified network containment and a dedicated gateway with enforced, approved egress and no direct fallback. Revoke admission and existing flows on failure, then terminate only the managed session. Recheck before any restart. Periodic IP checks can miss a change between samples. A local filter cannot independently verify a remote gateway's outgoing route or a service's country classification.

A managed browser session must contain all helpers and background traffic. Ordinary browser navigation, including an already running instance, requires independent enforcement before dispatch. If any entry point remains open, mark coverage incomplete and block release of that claim. Never close unrelated sessions. No anonymity guarantee.

## Using the prompts

Start with [the build guide](BUILD.md). Work in a disposable checkout. Give the model one linked file at a time with the repository and the previous reviewed changes. Keep each passing step as a separate checkpoint. Mark a task complete only after reviewing the diff, negative tests and rollback. Treat missing evidence as pending.


## Routing reliability

- [x] [01 · Provider independence](prompts/01.md)
- [x] [02 · Rule lifecycle](prompts/02.md)
- [x] [03 · Port validation](prompts/03.md)
- [x] [04 · Read-only preview](prompts/04.md)
- [x] [05 · Reload evidence](prompts/05.md)

## Protection model and review

- [x] [06 · Protection state machine](prompts/06.md)
- [x] [07 · Exit decision](prompts/07.md)
- [x] [08 · Proxy health sample](prompts/08.md)
- [x] [09 · Filter plan model](prompts/09.md)
- [x] [10 · Atomic filter plan](prompts/10.md)
- [x] [11 · WFP review gate](prompts/11.md)

**Step 12 may begin in the isolated lab after technical preflight.** Follow the [VM-only checklist](docs/wfp-review.md#vm-only-preflight) before each run. Keep host networking untouched. Native enforcement and release readiness remain unproven.

## Isolated Windows lab

- [ ] [12 · VM filter transaction](prompts/12.md)
- [ ] [13 · Local proxy exception](prompts/13.md)
- [ ] [14 · Controlled launch](prompts/14.md)
- [ ] [15 · Route changes](prompts/15.md)
- [ ] [16 · Desktop and CLI release gates](prompts/16.md)

## Browser coverage

- [ ] [17 · Browser isolation contract](prompts/17.md)
- [ ] [18 · Shared browser admission](prompts/18.md)
- [ ] [19 · Managed browser session](prompts/19.md)
- [ ] [20 · Gateway enforcement](prompts/20.md)
- [ ] [21 · Ordinary browser coverage](prompts/21.md)
- [ ] [22 · Browser release gate](prompts/22.md)
