# System Security Inspector (SSI)

System Security Inspector (SSI) is a **local, read-only security inspection tool** for Windows workstations and, experimentally, Linux systems. Its purpose is to help an operator understand what is running on a machine, which TCP ports are listening, which UDP endpoints are bound, and which supported operating-system security controls deserve review.

SSI collects fresh evidence from the computer where it is running, applies a set of explicit checks, and presents the results as either a JSON report or a local web dashboard. On Windows, this includes service configuration, service executable and directory ACL evidence, and Windows Defender Firewall configuration. The dashboard starts a local HTTP server and performs repeated inspections in the background.

SSI is an evidence-gathering and review tool: it does **not** change firewall rules, permissions, services or network settings; it does not scan other computers; and it is not an endpoint detection platform, packet capture tool, or real-time firewall event monitor. Findings are indicators for investigation, not automatic proof of vulnerability or exploitability.

## Current checks

| ID | Check | What it reports |
|---|---|---|
| SSI-001 | Wildcard network binding | TCP listeners bound to 0.0.0.0 or ::, grouped by process and port |
| SSI-002 | Windows service path quoting and candidate assessment | Unquoted executable paths containing spaces, candidate-path existence, and candidate/parent ACL evidence |
| SSI-003 | Service directory permissions | Potentially relevant write-related ACEs on directories containing service executables |
| SSI-004 | Service executable permissions | Potentially relevant write-related ACEs on service executable files |

Findings are evidence for review, not proof of exploitability. A wildcard listener is not necessarily externally reachable. ACL entries do not establish effective access for a user or process. SSI-002 candidate assessment is heuristic evidence only; a potential write ACE is not proof of effective access or exploitability.

The report also inventories UDP-bound endpoints separately from TCP listeners. UDP does not have a TCP-like LISTEN state, and a bound UDP socket is not proof that the process accepts remote datagrams or is reachable.

On Windows, SSI records the firewall profiles, active network categories and enabled inbound Allow rules from the ActiveStore. This is configuration evidence only: SSI does not claim that a particular port is reachable or blocked until all applicable rule conditions and network paths have been evaluated.

## Platform support and maturity

| Platform | Status | Available inspection |
|---|---|---|
| **Windows 11** | **Supported and operational** | Local host and process inventory, TCP listeners, UDP-bound endpoints, Windows services, SSI-001 to SSI-004, NTFS ACL evidence and Windows Defender Firewall configuration |
| **Windows 10** | **Supported and operational** | The same Windows inspection components, subject to the permissions and information exposed by the local system |
| **Linux** | **Experimental — still under testing** | Current limited path: hostname/OS, visible processes, TCP listeners, UDP-bound endpoints and SSI-001. Linux support is not yet considered production-ready |

Windows 10 and Windows 11 are the current supported platforms. The Windows collectors run against the local machine. Collection may be partial when the current account cannot access a process, service, ACL or other system source; SSI reports skipped, partial, error or inconclusive results instead of silently treating missing evidence as an empty inventory.

Linux support remains experimental. The Linux collection path is being tested and is intentionally limited: Windows services, SSI-002, SSI-003, SSI-004, NTFS ACL collection and Windows Defender Firewall collection are Windows-only and are reported as unsupported on Linux. Automated tests run on Ubuntu in CI, but this should not be confused with completed validation across real Linux distributions and configurations.

Each computer must run its own SSI instance. The dashboard binds to loopback (127.0.0.1), inspects the host on which it is running, and does not provide remote scanning of another computer. Similar findings on two computers can occur when their configurations are similar, but reports are collected independently from each host.

## Requirements

### Windows 10 / Windows 11

- Windows 10 or Windows 11.
- Python 3.13 or newer.
- PowerShell. SSI prefers `pwsh.exe` and falls back to Windows PowerShell `powershell.exe`.
- The current user must be able to read the relevant system information and ACLs. Some results may be inconclusive when access is denied.

### Linux (experimental)

- A Linux distribution with Python 3.13 or newer.
- The current user must have permission to inspect the desired processes and network sockets. Restricted visibility can produce partial or inconclusive collection results.
- Linux support is provided for evaluation and testing while platform validation continues; Windows-specific checks are unavailable.

## Installation

Run the commands from the repository directory.

### Windows 10 / Windows 11

Open PowerShell:

    py -3.13 -m venv .venv
    .\.venv\Scripts\python.exe -m pip install --upgrade pip
    .\.venv\Scripts\python.exe -m pip install -e ".[dev]"

### Linux (experimental)

Open a terminal:

    python3.13 -m venv .venv
    source .venv/bin/activate
    python -m pip install --upgrade pip
    python -m pip install -e ".[dev]"

The editable installation exposes the `ssi` command and includes the dashboard assets. The `.[dev]` extra also installs the test and lint tools.

## Usage

### Start the local dashboard service

The dashboard command starts SSI's local HTTP server and its background inspection worker.

**Windows PowerShell:**

    .\.venv\Scripts\ssi.exe dashboard --port 8765 --interval 60

**Linux (experimental):**

    source .venv/bin/activate
    ssi dashboard --port 8765 --interval 60

Then open:

    http://127.0.0.1:8765

Keep the terminal open while using the dashboard. The process runs in that terminal; press **Ctrl+C** to stop it. SSI does not currently install itself as a Windows Service or a systemd unit.

Dashboard behaviour:

- A fresh local inspection starts automatically when the dashboard launches. The page shows a loading state until the first successful inspection completes.
- The browser refreshes dashboard state every 3 seconds. This is the UI polling interval, not the inspection interval.
- The `--interval` value is the wait time **after each completed scan** before the next automatic scan. It defaults to 60 seconds and must be at least 15 seconds; scan duration is additional.
- The **Run scan** button requests an immediate inspection.
- Only one inspection can be queued or running at a time. Duplicate manual requests are rejected.
- The most recent successful report remains visible if a later scan fails.
- The dashboard calls the live collector directly. It does not read or reuse `reports/security-report.json` or another saved scan.
- Each dashboard process begins with an empty in-memory report state and collects data from its own host. It does not display preloaded data from another computer.
- Individual collection sources report success, error, skipped or unsupported status. An empty fallback list is not treated as proof that no objects exist.

The full inspection can take longer than the browser refresh interval, especially when many service directories and executable ACLs must be queried. SSI batches filesystem ACL requests through PowerShell instead of starting one PowerShell process for every service path. Each batch is bounded by the number and serialized size of its paths; an error for one object does not discard successful results for other objects.

The server binds exclusively to loopback (127.0.0.1 or localhost). It is not accessible from other computers on the local network. The dashboard reads report data from memory and does not create a new JSON file on every refresh.

### Run a one-time scan and save a JSON report

After installation, run:

**Windows PowerShell:**

    .\.venv\Scripts\ssi.exe scan

**Linux (experimental):**

    source .venv/bin/activate
    ssi scan

The default output is `reports/security-report.json`. To choose another location:

    ssi scan --output reports/host-review.json

The one-time CLI scan is separate from the dashboard process and writes a JSON report when explicitly invoked.

## Report sections

The JSON report contains:

- Host and Python environment information.
- Running processes, TCP listening sockets and UDP-bound endpoints visible to the current user.
- Windows Firewall profiles, active network profiles and enabled inbound Allow rules, when available.
- Windows service configuration, when running on Windows.
- Service executable directory ACL analysis (SSI-003).
- Service executable file ACL analysis (SSI-004).
- Findings generated by SSI-001 and SSI-002.
- SSI-002 candidate-path assessment, including candidate existence, nearest existing parent directories and file/directory ACL evidence.
- Platform support information for Windows-specific checks.
- Per-component collection status, including successful, failed, skipped and unsupported sources.
- Process and service inventories report skipped/inaccessible items explicitly. A source may remain successful while carrying `partial: true`, a `skipped_items` count and an explanatory message; the dashboard and CLI distinguish this from a complete inventory. Analyses that depend on a partial service inventory inherit the partial marker, so SSI-002, SSI-003 and SSI-004 do not imply complete service coverage.

## Interpretation and limitations

### ACL analysis

SSI classifies selected Allow and Deny ACEs using file- and directory-specific rights masks. It identifies known privileged SIDs and keeps unresolved identities visible as evidence.

SSI does not currently:
- Calculate effective access for a specific user or service token.
- Resolve nested group membership or the complete Windows authorization decision.
- Prove that a non-privileged principal can modify a service executable or directory.
- Treat a potential write ACE as a confirmed vulnerability.

### Service executable paths

The path parser is deliberately conservative. Ambiguous, relative, environment-variable and malformed paths are not treated as verified executable paths. Only local drive-rooted executable paths are accepted; UNC and Windows device-namespace paths are rejected. The ACL collector also checks the drive type and refuses mapped network drives before calling Get-Acl. Network paths therefore remain uninspected/inconclusive rather than causing SSI to contact a remote SMB share during a local scan.

SSI-002 uses a conservative path heuristic; it is not a complete Windows command-line parser. For supported unquoted local paths, it enumerates whitespace-truncated executable candidates without launching them, checks whether candidate files exist, and inspects candidate-file and nearest-existing-parent ACLs. When a candidate file is missing, the parent directory is assessed specifically for the ability to create a file or change its security: FILE_ADD_FILE (0x2), WRITE_DAC, WRITE_OWNER, GENERIC_WRITE and GENERIC_ALL are retained as relevant evidence. FILE_ADD_SUBDIRECTORY (0x4) only grants creation of a subdirectory, not a file, and is shown separately as a non-applicable directory right. The general SSI-003 directory ACL inventory remains broader and unchanged. Reparse-point components and mapped network drives are not followed. Results distinguish potential permissions, permissions not observed, and inconclusive evidence; they do not calculate effective access or confirm exploitability. See [Microsoft File and Directory Access Rights Constants](https://learn.microsoft.com/en-us/windows/win32/wmisdk/file-and-directory-access-rights-constants).

### Network and firewall inspection

SSI-001 reports TCP sockets in the listening state. UDP-bound endpoints are inventoried separately because UDP has no TCP-like listening state. A UDP endpoint is not, by itself, evidence that remote datagrams are accepted.

On Windows, SSI collects firewall profile defaults, active network categories and enabled inbound Allow rules from the ActiveStore. The current report does not yet calculate effective reachability for each socket. Rule matching may depend on profile, protocol, port ranges, local and remote addresses, application, service, interface, IPsec policy and other Windows Filtering Platform conditions. Therefore, a wildcard binding plus a firewall default action must not be presented as a confirmed exposure or confirmed block.

SSI does not capture packets, monitor bandwidth, enumerate every established connection, or subscribe to Windows Filtering Platform events.

### Dashboard

The dashboard displays the latest completed inspection and its metadata. Its SSI-002 section shows each affected service, the original binary path, the configured executable, each whitespace-truncated candidate, candidate existence, nearest existing parent and the ACL evidence grouped by relevant, privileged, denied, unresolved and non-file-creation rights. It explicitly distinguishes FILE_ADD_FILE from FILE_ADD_SUBDIRECTORY and does not present an ACE as proof of effective access. The dashboard does not provide sub-second event monitoring. The scan interval is configurable and should be increased on systems where ACL collection takes longer.

## Tests

Install the development dependencies (included in the .[dev] extra) and run:

    python -m pytest -v

GitHub Actions runs the test suite on Windows and Ubuntu with Python 3.13.

## Security model

- Inspection is read-only. SSI does not start, stop, reconfigure or delete services.
- SSI does not modify filesystem permissions, firewall rules or network settings.
- The dashboard is local-only and has no external JavaScript, CSS or font dependencies.
- JSON reports may contain hostnames, usernames, process names and filesystem paths. Keep generated reports private.
- Access-denied and ambiguous evidence should remain inconclusive rather than being converted into a positive or negative security claim.
- A failed collector is marked explicitly in collection_status; an empty fallback list must not be interpreted as proof that no objects exist.
- ACL collection uses bounded PowerShell batches. A per-object access error remains attached to that object and does not invalidate other successful results in the same batch.
