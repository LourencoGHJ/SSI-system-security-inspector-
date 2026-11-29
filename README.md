# System Security Inspector (SSI)

SSI is a local, read-only system security inspection tool written in Python. It collects fresh host evidence, applies explicit checks supported by the current operating system, and produces a JSON report or a local web dashboard. Process and network inventory are cross-platform; Windows service, Windows Firewall and NTFS ACL checks are Windows-only.

The dashboard is an overview of completed inspections. It is not a packet capture tool, a firewall event monitor, or an endpoint detection platform.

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

## Platform support

On Linux, SSI still collects the local hostname/OS, visible processes, TCP listeners and UDP-bound endpoints, and runs SSI-001 against the current socket inventory. Windows services, SSI-002, SSI-003, SSI-004, NTFS ACL collection and Windows Defender Firewall are explicitly marked unsupported; they are not populated with data from another machine or a previous report. On Windows 10/11, the Windows-specific collectors run against the local host.

Each host must run its own SSI dashboard locally. The dashboard binds to loopback (127.0.0.1) and does not provide remote scanning of another computer. Collection completeness depends on the current user's permissions; inaccessible items or sources are reported as skipped, partial, errors or inconclusive rather than being presented as a complete inventory.

## Requirements

- Windows 10 or Windows 11 for the Windows service and ACL checks.
- Python 3.13 or newer.
- PowerShell. SSI prefers pwsh.exe and falls back to Windows PowerShell powershell.exe.
- The current user must be able to read the relevant system information and ACLs. Some results may be inconclusive when access is denied.

## Installation

Open PowerShell in the project directory:

    py -3.13 -m venv .venv
    ./.venv/Scripts/python.exe -m pip install --upgrade pip
    ./.venv/Scripts/python.exe -m pip install -e ".[dev]"

The editable install exposes the ssi command and includes the dashboard assets.

## Usage

### Generate a JSON report

    ssi scan

The default output is reports/security-report.json. To choose another location:

    ssi scan --output reports/host-review.json

### Start the local dashboard

    ssi dashboard --port 8765 --interval 60

Open http://127.0.0.1:8765.

- The browser refreshes dashboard state every 3 seconds.
- Every dashboard process starts with an empty in-memory report state and shows the loading panel until its first successful local inspection completes.
- The dashboard calls the live collector directly; it does not read or reuse reports/security-report.json or another saved scan. The CLI ssi scan command is separate and writes a JSON report only when explicitly invoked.
- A full system inspection starts at launch. After each scan completes, the next automatic scan is scheduled after the configured wait (60 seconds by default); scan duration is additional.
- The Run scan button requests an immediate inspection.
- Only one inspection can be queued or running at a time. Duplicate manual requests are rejected.
- The most recent successful report remains visible if a later scan fails.
- Individual collection sources report success, error, skipped or unsupported status; an empty fallback list is not treated as proof that no objects exist.

The full inspection can take longer than the browser refresh interval, especially when many service directories and executable ACLs must be queried. The browser refresh interval is not the scan interval.

SSI batches filesystem ACL requests through PowerShell instead of starting one PowerShell process for every service path. Each batch is bounded by the number and serialized size of its paths. Results and errors remain separate per directory or executable, so one inaccessible object does not discard successful results for other objects.

The server binds exclusively to loopback (127.0.0.1 or localhost). It does not expose host information to the local network. The dashboard reads report data from memory; it does not create a new JSON file on every refresh.

### Run without the installed command

    $env:PYTHONPATH = "src"
    python -m system_inspector dashboard --port 8765 --interval 60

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
