# VM Threat Hunter

A desktop threat-hunting dashboard for lab virtual machines. It connects to each VM, collects host evidence, runs a detection rule pack plus baseline deviation checks, maps what it finds to MITRE ATT&CK, and produces a report you can export as an ATT&CK Navigator layer.

Built with Python and Tkinter. No SIEM licence and no agent on the targets: it pulls evidence over SSH and reasons about it locally.

> **Status: work in progress.** The pipeline (collection -> normalization -> rules -> baseline -> findings -> ATT&CK enrichment -> Navigator export) passes its test suite, but a full live run is still blocked by two issues documented in [END_TO_END_VALIDATION.md](END_TO_END_VALIDATION.md): the current MITRE STIX bundle no longer carries `kill_chain_phases`, which the parser expects, and `fabric` was not installed in the development environment, so real SSH collection was exercised through an injected transport instead.

## What it does

1. **Reads the target list** from `vms.json` (name, host, port, user, OS).
2. **Collects host evidence** over SSH: processes, services, scheduled tasks, startup commands, users, listening ports, and on Linux the authentication and operational logs (auth, audit, cron, syslog, package, shell history, web access and error).
3. **Runs the detection rules** over the normalized evidence: regex, threshold, time-window, sequence correlation and baseline comparison.
4. **Compares against a known-good baseline** in `baseline.json`, which has separate Windows and Linux profiles.
5. **Enriches findings with MITRE ATT&CK**, syncing the live Enterprise STIX bundle with a cache and a static fallback catalog, then exporting a Navigator layer.
6. **Shows the result** in a report panel, with an assistant panel that answers questions about the current report (summary, top findings, or a technique ID such as `T1059.001`).

## Layout

| Path | What is in it |
|---|---|
| `main.py` | Entry point, launches the Tkinter app |
| `gui/` | Main window, VM cards, report panel, assistant panel |
| `hunting/engine.py` | Orchestration: collect, run rules, compare to baseline |
| `hunting/checks.py` | Evidence collection commands (PowerShell/WMI on Windows, shell on Linux) and baseline checks |
| `hunting/rule_engine.py` | Rule pack loader, validator and evaluator |
| `hunting/rules.json` | Native rule pack |
| `hunting/navigator.py` | ATT&CK Navigator layer export |
| `mitre/attack.py` | Live STIX sync, caching and change detection |
| `ai/` | Assistant: local answers, optional remote model |
| `transport/ssh.py` | SSH transport |
| `log collection/` | Log collection and an additional rule pack (contributed by a teammate on the project) |
| `tests/` | Unit and integration tests, plus sample log sets for a clean host and a compromised CentOS host |

## Running it

Requirements: Python 3.11+, Tkinter, and `fabric` for real SSH collection.

```bash
pip install -r requirements.txt
python main.py
```

### Credentials

The values checked in to `vms.json` are placeholders, not working credentials. Put the real username and password for your own lab VMs in your local copy of `vms.json`, and keep that edit out of your commits. The addresses assume a VirtualBox host-only network, so adjust them to match your own setup.

## Tests

```bash
python -m pytest -q
```

49 tests pass, covering rule evaluation, baseline checks, MITRE parsing, Navigator export, collection and the GUI harness.

## Notes

- Windows evidence is gathered through PowerShell, WMI and `net` commands; Linux through standard shell tooling and the log files listed above.
- The assistant answers locally without any API key. Set `AI_API_KEY` to let it answer free-form questions with a remote model.
- `PROJECT_DOCUMENTATION.md` records how the app was built and the commands used during validation; `END_TO_END_VALIDATION.md` records the end-to-end run, including what failed and why.
