<p align="center">
  <img src="docs/assets/social-preview.png" alt="ThreatLens: see what your Windows PC is really doing. Local-first security monitor, 17 detection rules, no telemetry, no admin rights needed." width="100%">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-0.2.0-1d1d1b" alt="Version 0.2.0">
  <img src="https://img.shields.io/badge/Windows-10%20%7C%2011-1d1d1b" alt="Windows 10 and 11">
  <img src="https://img.shields.io/badge/Python-3.12%2B-1d1d1b" alt="Python 3.12 or later">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-1d1d1b" alt="MIT license"></a>
</p>

<p align="center">
  <a href="#download">Download</a> ·
  <a href="#see-it-in-action">See it in action</a> ·
  <a href="#detection">Detection</a> ·
  <a href="#commands">Commands</a> ·
  <a href="#safe-by-default">Safety</a> ·
  <a href="#documentation">Documentation</a>
</p>

# ThreatLens

**ThreatLens is a security monitor for Windows that runs in your terminal.** It shows every process
and network connection it can see, flags the ones that behave suspiciously, and explains why.
What happens next is always your decision.

* **Evidence, not guesses.** Every detection comes with the facts behind it, and every rule is
  mapped to MITRE ATT&CK.
* **Private.** Everything stays on your PC. No telemetry, no account, no cloud.
* **Safe.** It never acts on its own, and it refuses to stop critical Windows processes by default.
* **Easy to run.** One file, no installation, no administrator rights.

ThreatLens works alongside your antivirus. It does not replace it.

## Download

1. Get `ThreatLens.exe` from the
   [Releases page](https://github.com/Cheekurthi-Vamsi/ThreatLens/releases).
2. Open a terminal in the folder you saved it to.
3. Start the dashboard:

   ```powershell
   .\ThreatLens.exe
   ```

You need 64-bit Windows 10 (1709 or later) or Windows 11. You do not need Python.

> [!NOTE]
> The executable is not code-signed, so Windows SmartScreen may warn you the first time. To check
> your download, run `Get-FileHash .\ThreatLens.exe -Algorithm SHA256` and compare the result with
> the SHA256 in the release notes.

Prefer to run it from source? See [Install from source](#install-from-source).

## See it in action

**Find the risk.** Press `R` to put flagged processes on top.

![The ThreatLens dashboard sorted by risk, with two flagged processes at the top](docs/assets/screenshots/dashboard.png)

**Understand it.** Press `Enter` to see who started the process, whether it is signed, and the
evidence behind its score.

![Inspecting invoice.pdf.exe: identity, signature, a risk score of 54 out of 100 and the evidence](docs/assets/screenshots/inspect.png)

**Decide.** Press `T` to stop it. ThreatLens shows exactly what will be stopped and waits for you
to confirm.

![The confirmation panel, showing the PID, name, path and user before anything is stopped](docs/assets/screenshots/stop-confirmation.png)

<sub>Real output. The two flagged processes are harmless copies of `ping.exe` from the
[test lab](scripts/lab/README.md). The user name and remote addresses are masked.</sub>

### Keyboard controls

| Key | Action |
|-----|--------|
| `↑` `↓` `PgUp` `PgDn` `Home` `End` | Select a process. The selection stays on it when the list re-sorts |
| `Enter` | Inspect the selected process |
| `/` | Filter by name, PID or user as you type. `Enter` keeps the filter, `Esc` clears it |
| `R` `P` `M` `N` | Sort by risk, CPU, memory or name |
| `T` or `Delete` | Stop the selected process, after you confirm |
| `C` | Clear RAM, after you confirm ([what this does](#clear-ram)) |
| `Space` | Pause the lists |
| `L` | Show or hide loopback connections |
| `Q` or `Esc` | Quit. `Esc` first closes an open panel, then clears the filter |

## What it does

| Area | What you get |
|---|---|
| **See** | Processes and their parents, network connections and the program behind each one, autostart entries, and file activity in sensitive folders |
| **Detect** | 17 rules covering deceptive names, unusual locations, bad signatures, suspicious PowerShell, network behaviour and new autostart entries |
| **Prioritise** | One risk score per process, built from all of its evidence |
| **Respond** | Suspend, resume or stop a process, or block an address in Windows Firewall |
| **Compare** | Save a baseline of your PC, then see what has changed since |
| **Record** | Events, alerts and actions in a local database, with JSON output for scripts |

## Detection

All 17 rules are mapped to [MITRE ATT&CK](https://attack.mitre.org/).

| Looks for | Rules | ATT&CK techniques |
|-----------|-------|-------------------|
| Names that imitate documents or Windows files | PROC-005, PROC-008 | T1036.002, T1036.005, T1036.007 |
| Programs running from temporary folders | PROC-001 | T1204.002 |
| Unsigned programs and invalid signatures | PROC-002, SIG-001 | T1036.001, T1204.002, T1553.002 |
| Unusual parent and child processes | PROC-003, TREE-001 | T1059, T1204.002 |
| Obfuscated PowerShell and misused Windows tools | PROC-006, PROC-007 | T1027.010, T1059.001, T1218 |
| Unusual connections and new listening ports | NET-001 to NET-004, PROC-004 | T1046, T1071, T1105, T1571 |
| New autostart entries, tasks, services and dropped files | PERSIST-001, PERSIST-002, FILE-001 | T1053.005, T1105, T1543.003, T1547.001 |

Every rule, its false positives and how to tune it: [Detection rules](docs/detection-rules.md).

### How the score works

Take the `invoice.pdf.exe` example above:

| Evidence | Points |
|----------|--------|
| PROC-008: the name hides `.exe` behind a document extension | 40, high confidence |
| PROC-001: it runs from a temporary folder | 20, medium confidence, so it counts as 15 |
| Combined, so that each extra signal adds a little less | 49 |
| Two independent kinds of evidence agree | +5 |
| **Risk score** | **54, MEDIUM** |

A score of 40 or more raises an alert, and no single rule can reach HIGH on its own. To keep
ordinary software quiet, the network rules skip programs in trusted locations such as
`Program Files`, and most of them also skip programs with a valid signature.

A detection is **a reason to investigate, not a verdict**. Unusual software is not always malicious.

## Commands

The dashboard is the quickest way in, but everything also works as a command. These examples use
`threatlens`; with the download, type `.\ThreatLens.exe` instead.

| Command | What it does |
|---------|--------------|
| `threatlens monitor` | Open the live dashboard |
| `threatlens processes --sort memory` | List processes, largest memory use first |
| `threatlens inspect <PID>` | Explain why a process looks suspicious |
| `threatlens tree --pid <PID>` | Show what a process has started |
| `threatlens connections --external` | Show which programs are connected to the internet |
| `threatlens persistence` | List what starts with Windows |
| `threatlens baseline create` | Save the current state, to check later with `baseline compare` |
| `threatlens alerts` | Review the alerts raised so far |
| `threatlens suspend <PID>` | Freeze a process while you investigate. `resume` undoes it |
| `threatlens status` | Check that ThreatLens itself is healthy |

Add `--json` to any command for machine-readable output. For everything else, run
`threatlens --help` or `threatlens <command> --help`.

<details>
<summary><b>More examples</b></summary>

```powershell
# Investigate
threatlens processes --name svchost --verify      # add SHA256 and signature
threatlens network --listening                    # listening sockets, with process and service
threatlens events --type PROCESS_STARTED --since 2h

# Monitor without the dashboard
threatlens monitor --stream
threatlens monitor --json --duration 300 | Out-File -Encoding ascii events.jsonl

# Triage alerts
threatlens alerts show <ID>
threatlens alerts set-status <ID> resolved
threatlens allow sha256 <HASH> --reason "internal tool"

# Respond
threatlens terminate <PID>                        # cannot be undone
threatlens firewall block-ip 203.0.113.10         # needs administrator rights
threatlens firewall list
threatlens firewall unblock "ThreatLens:ip:203.0.113.10"

# Rules, settings and database
threatlens rules show PROC-006
threatlens config init
threatlens db info
```

In Command Prompt, replace `| Out-File -Encoding ascii events.jsonl` with `> events.jsonl`.

</details>

## Safe by default

ThreatLens only acts when you tell it to. Detection code cannot suspend, stop or block anything.
Every action you take, including cancelled and refused ones, is recorded in the audit log.

### Protected processes

Critical Windows processes are protected by default. ThreatLens refuses to stop or suspend:

* core Windows processes such as `lsass.exe`, `csrss.exe`, `wininit.exe`, `winlogon.exe` and
  `services.exe`;
* every name in `protected_processes` in the `[response]` section of the configuration, which
  starts with entries such as `svchost.exe`, `dwm.exe` and `MsMpEng.exe`;
* processes it can see running at SYSTEM integrity, and ThreatLens itself.

The dashboard has no way around this.

> [!WARNING]
> **Advanced override.** On the command line, `suspend` and `terminate` accept
> `--force-protected`. ThreatLens still asks you to confirm, unless you also pass `--yes` or have
> turned off `require_confirmation` in the configuration. Forcing a critical process to stop can
> crash Windows or sign you out.

### Clear RAM

Clear RAM asks Windows to move idle memory pages out of physical memory. Nothing is closed or
deleted, but programs may be briefly slower when they next need that memory. Windows already manages
RAM well, so this helps before you start something memory-hungry, not as a routine speed-up.

## Privacy and permissions

* **Your data stays local.** The configuration, database and log are in `%LOCALAPPDATA%\ThreatLens`.
  By default, events are kept for 7 days and alerts for 90. The audit log is kept indefinitely.
* **Secrets are redacted by default.** Passwords and tokens that ThreatLens recognises in command
  lines are hidden before anything is stored or shown.
* **No administrator rights needed to monitor.** As a standard user you see all processes and connections.
  Running as administrator adds details about processes that belong to SYSTEM and other users.
  Anything Windows withholds is marked, for example `<access denied>`.

More detail: [Security policy](SECURITY.md) and
[privilege matrix](docs/architecture.md#4-privilege-matrix).

## How it works

```mermaid
flowchart LR
    W[Windows APIs] --> M[Collectors and monitors]
    M --> B[Event bus]
    B --> D[Detection engine]
    D --> S[Risk score and alerts]
    S --> U[Dashboard and commands]
    B --> DB[(Local database)]
    S --> DB
    U --> Y{You confirm}
    Y --> R[Response]
    R --> DB
```

ThreatLens takes regular snapshots of processes and connections and turns the differences into
events. It matches each connection to its process by PID **and** start time, so a reused PID is never
mistaken for the old process. If one monitor fails, the others keep running.

## Install from source

You need Python 3.12 or later.

```powershell
git clone https://github.com/Cheekurthi-Vamsi/ThreatLens.git
cd ThreatLens
py -3.12 -m venv .venv
.venv\Scripts\activate
pip install -e .
threatlens monitor
```

<details>
<summary><b>If PowerShell blocks the activation script</b></summary>

Allow scripts in the current window only, then activate again:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

</details>

<details>
<summary><b>Use <code>threatlens</code> in every terminal</b></summary>

Install it into your regular Python, from the repository folder and with no virtual environment
active:

```powershell
py -m pip install -e .
```

Open a new terminal, and `threatlens` works in both PowerShell and Command Prompt. If the command is
not found, add the folder printed by this command to your user `PATH`:

```powershell
py -c "import sysconfig; print(sysconfig.get_path('scripts'))"
```

To remove it, run `py -m pip uninstall threatlens`.

</details>

<details>
<summary><b>Build ThreatLens.exe yourself</b></summary>

```powershell
pip install -e ".[dev]"
pyinstaller ThreatLens.spec --noconfirm
```

The result is `dist\ThreatLens.exe`, about 17 MB.

</details>

## Limitations

* Processes and connections that start and end between two snapshots can be missed.
* A process can fake its parent PID or rewrite its own command line.
* Scheduled tasks are only visible when you run ThreatLens as administrator.
* Signature checks do not look up revoked certificates, because that needs the internet.
* Location checks assume the default Windows folder permissions.
* File events do not show which process wrote the file.
* Windows event logs and DNS lookups per process are not covered yet.
* `threatlens firewall list` only understands English versions of Windows.

## Documentation

| Read this | For |
|-----------|-----|
| [Changelog](CHANGELOG.md) | What is new in 0.2.0 |
| [Detection rules](docs/detection-rules.md) | Every rule, with false positives and tuning |
| [Troubleshooting](docs/troubleshooting.md) | Access denied, missing data and other common questions |
| [Test lab](scripts/lab/README.md) | Harmless scenarios that trigger real detections |
| [Architecture](docs/architecture.md) | Design, data model and roadmap |
| [Windows internals](docs/windows-internals.md) | The Windows APIs used, and why |
| [Security policy](SECURITY.md) | What ThreatLens will never do, and how to report a vulnerability |

## Contributing

Contributions are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) first, then check your
change with:

```powershell
pip install -e ".[dev]"
ruff format --check src tests
ruff check src tests
mypy
pytest
```

The tests only observe harmless processes they start themselves, and none of them use the internet.

## License

[MIT](LICENSE)
