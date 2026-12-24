# Security Policy

## Scope and threat model

`runleash` limits resource usage of local developer commands and removes verified regenerable workspace artifacts. It is **not** a sandbox and does not contain hostile or untrusted code.

Security-sensitive surfaces include:

- Descriptor-based filesystem operations in `runleash-prune` and `runleash-sys` (symlink traversal, mount-boundary crossing, TOCTOU races, and git safety checks).
- Process identity verification before sending signals in `runleash-governor`.
- State directory and receipt file permissions.

## Reporting a vulnerability

Please report suspected vulnerabilities privately using GitHub Security Advisories for `AryanRG/runleash` rather than opening a public issue. Include reproduction steps, OS/version details, and the affected command or invariant.
