# Sandbox

## Product summary

Sandbox is a launcher and policy manager for running native applications with restricted access to files, networks, devices, and system resources. It runs the application as a normal host process. It does not boot a guest operating system or emulate a machine.

The first release targets Linux. A shared policy format can support additional operating systems later, but each operating system needs a native enforcement backend. Sandbox must report unsupported policy features and refuse to launch when a requested restriction cannot be enforced.

## Goals

- Make it easy to run an untrusted or over-privileged application with less host access.
- Deny filesystem, network, device, and process capabilities by default.
- Keep applications as ordinary executables and preserve their stdout, stderr, exit status, and signals.
- Apply resource limits and reliably terminate the application’s child processes.
- Provide inspectable policy and audit information without collecting application payloads.
- Use a small, event-driven supervisor that consumes negligible CPU while the application is idle.

## Non-goals

- Replacing the operating system’s security boundary or guaranteeing protection from kernel vulnerabilities.
- Running a complete guest operating system or providing a general-purpose virtual machine.
- Antivirus, malware removal, or behavior-based verdicts.
- Silently weakening a requested policy to make an application start.
- Supporting every operating system in the first release.

## Users and use cases

- Developers running build tools, test suites, plugins, or third-party command-line utilities.
- Operators limiting the filesystem and network access of a service.
- Users opening an application with a temporary writable directory and no access to personal files.

## User experience

The initial interface is a command-line tool:

```text
sandbox check policy.toml
sandbox run --policy policy.toml -- ./untrusted-app --input sample.dat
sandbox inspect <run-id>
```

`check` validates policy and reports what the active platform can enforce. `run` prepares the sandbox before starting the application. `inspect` reports the effective restrictions, resource usage, exit status, and policy events for a run.

If setup fails, `run` must not start the application. When the supervisor exits or receives a stop request, it terminates the entire process tree and cleans up resources it created.

## Policy model

Policies are declarative, versioned, and root-owned when used by a system service. Unknown fields and unsupported values are errors. Paths, address ranges, and numeric limits are validated before host changes are made.

Example policy:

```toml
version = 1

[filesystem]
read_only = ["/usr", "/opt/example"]
read_write = ["${SANDBOX_TMP}"]
deny_home = true
deny_credentials = true

[network]
mode = "none"
listen = false

[process]
allow_child_processes = true
max_children = 16
max_open_files = 128

[resources]
memory_bytes = 536870912
cpu_quota_percent = 100
wall_time_seconds = 300
temporary_storage_bytes = 268435456
```

Policy capabilities:

- **Filesystem:** read-only paths, writable scratch paths, hidden paths, and temporary storage quota.
- **Network:** disabled by default; optional outbound rules by destination and port; inbound listeners disabled by default.
- **Devices:** no device access by default; explicit device grants require an administrator-owned policy.
- **Processes:** child process policy, process-count limits, and restricted environment variables.
- **Resources:** memory, CPU, file descriptor, temporary storage, and wall-clock limits.
- **Audit:** record policy decisions and resource events without recording file contents or network payloads.

Environment variables are allowlisted. Credentials, SSH agents, desktop sockets, and host service sockets are not inherited unless explicitly granted.

## Architecture

```mermaid
flowchart LR
    CLI["sandbox CLI"] --> VALIDATE["Policy validation and capability check"]
    VALIDATE --> SUPERVISOR["Run supervisor"]
    SUPERVISOR --> BACKEND["Native OS enforcement backend"]
    BACKEND --> APP["Restricted native application"]
    APP --> EVENTS["Bounded audit and resource events"]
```

### CLI and policy engine

The CLI parses policy, normalizes paths, checks limits, and asks the selected backend to report supported enforcement features. It displays the effective policy before launch when requested. The policy engine does not infer extra access from the application’s behavior.

### Run supervisor

The supervisor creates the restricted environment, launches the target only after setup succeeds, forwards standard input/output and termination signals, enforces deadlines, tracks the full process tree, and cleans up on exit. It uses bounded queues and waits on operating-system events rather than spinning.

### Platform backends

The policy vocabulary is shared, while enforcement uses native features. The backend returns a capability report for each requested control. Unsupported mandatory controls fail closed.

Linux is the first backend. It should prefer unprivileged user namespaces and use mount, PID, and network namespaces where available; seccomp for syscall restrictions; Landlock for filesystem restrictions; and cgroups v2 for resource limits. The implementation must verify the effective restrictions before starting the application and must document kernel prerequisites.

Windows and macOS support are separate milestones with their own enforcement and compatibility reviews. A policy that works on one operating system is not automatically considered equivalent on another.

## Security defaults

- No network access unless a policy grants it.
- No host home-directory or credential access unless explicitly granted.
- Read-only application and runtime files; writable scratch space is isolated and size-limited.
- No device access, privileged capabilities, or host service sockets by default.
- No privilege elevation or set-user-ID execution inside the sandbox.
- Child processes inherit the restrictions.
- Unrecognized policy settings, failed setup, and unavailable mandatory kernel features prevent launch.
- Audit logs contain bounded metadata only and have configurable retention.

## Threat model

Sandbox assumes the application may be hostile and attempt to read or modify unauthorized files, open network connections, inspect other processes, use inherited credentials, spawn children, or exhaust system resources. The trusted components are the host kernel, the Sandbox binary and its policy, and the administrator who installs system policies.

Sandbox reduces an application’s access; it is not a defense against a compromised host kernel, hardware attacks, or bugs in the enforcement backend. Stronger isolation using a VM can be considered as an optional future backend for workloads that need a separate kernel. It is not part of the default execution model.

## Failure and cleanup behavior

- Validate policy before changing host state.
- Prepare all restrictions before executing the application.
- Do not continue if a mandatory restriction fails.
- Apply resource and filesystem cleanup on normal exit, timeout, signal, and supervisor failure.
- Record cleanup failures and provide an explicit recovery command for stale Sandbox-owned resources.
- Never remove host resources that Sandbox cannot prove it created.

## Testing and acceptance

The Linux release is ready when automated tests show that:

1. The application can access only explicitly granted paths; path traversal, symlink escapes, and inherited descriptors do not bypass policy.
2. Network-disabled applications cannot connect or listen; allowlisted outbound access works without permitting unsolicited inbound connections.
3. Child processes inherit the policy and are terminated with the sandbox run.
4. Memory, CPU, process-count, file, storage, and wall-time limits are enforced.
5. Invalid configuration and unavailable mandatory kernel features fail before the target starts.
6. Normal exit, timeout, cancellation, and supervisor failure clean up the process tree and temporary state.
7. Audit output stays bounded and contains no file or network payloads.
8. Builds are reproducible and the binary has no unexpected runtime imports.

Tests should use disposable fixtures and small helper programs that attempt specific denied operations. Platform-specific tests must verify effective restrictions, not only that the launcher reports success.

## Release plan

### 0.1 — Linux command sandbox

Implement versioned policies, Linux backend, filesystem and network isolation, process supervision, resource limits, audit metadata, QEMU-independent native-process tests, and clear kernel prerequisite reporting.

### 0.2 — Usability and profiles

Add reviewed profiles for common tasks such as offline builds, document conversion, and local service execution. Profiles remain transparent policy files users can inspect and modify.

### 0.3 — Additional platform backend

Add Windows or macOS only after mapping every policy feature to supported native controls and providing platform-specific security tests. Clearly report differences in effective policy.

### Later — Optional stronger isolation

Consider an optional VM-backed mode for applications that require a separate kernel. Keep it a separately selected backend; the normal Sandbox launch remains a restricted native process.
