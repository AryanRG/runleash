# Prune Safety Model

`runleash prune` scans project directories for regenerable build artifacts and finished Git linked worktrees. It performs a **dry run by default** and refuses by default whenever a safety check fails or is ambiguous, reporting a stable machine-readable reason code for every refusal.

## Safety invariants (P1 to P5)

| ID | Invariant |
| --- | --- |
| P1 | A dry run takes no `prune.lock` and performs no recovery or deletion. Its only explicit file output is the new plan file requested with `--save-plan FILE`. |
| P2 | Nothing outside the requested roots is deleted, regardless of path swaps, symlinks, or mounts appearing during the run. The final `git worktree remove` is the single documented exception (see [Worktree removal and rescue refs](#worktree-removal-and-rescue-refs)). |
| P3 | No artifact containing Git-tracked files is deleted, no worktree with unsaved or unpushed work is deleted, and commits reachable only from a worktree's own reflog or per-worktree refs are preserved with a rescue ref before removal. |
| P4 | Any incomplete, timed-out, unreadable, or ambiguous check causes a refusal (`CHECK_FAILED` or a specific code). |
| P5 | A saved `--plan` file can only narrow what `--apply` deletes, never authorize or widen a deletion. |

### Forbidden scan roots and execution guards

- `runleash prune` refuses exact top-level roots (`/`, `/var`, `/private`, `/private/var`, `/tmp`, `/private/tmp`, `/home`, `/Users`, `/Volumes`, `/opt`, `/srv`, `/snap`) and the resolved home directory itself, while allowing subdirectories beneath them (such as `~/code`). It refuses full system directory subtrees (`/bin`, `/sbin`, `/usr`, `/lib`, `/lib64`, `/etc`, `/private/etc`, `/proc`, `/sys`, `/dev`, `/boot`, `/root`, `/run`, `/System`, `/Library`, `/Applications`, `/cores`), rejecting both the directory itself and any path inside it.
- With terminal input, `--apply` asks for confirmation before deleting newly selected items unless you pass `--yes`. With nonterminal input, `--yes` is required. Recovery runs before the scan and prompt.
- `runleash prune --apply` refuses to run as `root` (and `runleash` refuses to run setuid or setgid).
- `runleash prune --apply` acquires an exclusive lock on `<state>/prune.lock` for the full duration of recovery and deletion; a concurrent `--apply` exits with `1` without touching anything.

## Artifact signatures

A directory name alone never qualifies an artifact. Generic directories such as `build`, `dist`, and `out` are never matched by name alone. All marker and config files are read through `SafeFs::read_regular_file_capped` (regular files only, `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, capped at 1 MiB) so a symlink to `/dev/zero`, a FIFO, or a huge file cannot hang or OOM the scanner.

| Kind | Required signature | Extra signature refusals |
| --- | --- | --- |
| `venv` | Regular `pyvenv.cfg` containing a `home` key, plus `bin/python`. | Any top-level entry outside the known Python environment layout (`pyvenv.cfg`, `bin`, `include`, `lib`, `lib64`, `share`, `etc`, `local`, `man`, `src`, `CACHEDIR.TAG`, `.gitignore`, `.lock`, `.project`), or a non-empty `src` directory (which may hold editable checkouts). |
| `node-modules` | Directory named `node_modules` with a sibling `package.json`, plus a lockfile beside it or in the enclosing workspace root. | Manifest with no lockfile (versions could not be reproduced), or a non-empty `.pnpm_patches` directory (unsaved patch edits). |
| `cargo-target` | Regular `CACHEDIR.TAG` with the standard signature header, plus `.rustc_info.json`. | Any unexpected top-level entry outside Cargo's marker files, `doc`, `package`, `tmp`, `criterion`, `nextest`, `cargo-timings`, `flycheck*`, `rust-analyzer`, profile directories (identified by `.fingerprint`), and target-triple directories (containing a profile directory). |
| `cache` | `.pytest_cache`, `.mypy_cache`, or `.ruff_cache` with its tool marker, or `__pycache__` containing only `.pyc` files. | Any unexpected top-level entry or non-`.pyc` file inside `__pycache__`. |

Notes:

- **Workspace `node_modules` grouping**: all `node_modules` directories belonging to a single workspace lockfile form **one atomic item**. If any existing member directory lies outside the requested scan roots, the entire item is refused with `UNSAFE_PATH`, and the message names the enclosing workspace root to scan instead.
- **Files saved deep inside Cargo targets**: `cargo-target` validates top-level layout, not arbitrary nested build output. A file that a user manually saved deep inside `target/release` cannot be distinguished from compiler output.
- **Rebuild metadata.** Plans and receipts can record the Python interpreter version and installed distributions with versions and direct URLs for a `venv`, or a tool and optional lockfile for other artifacts. Worktree items have `rebuild: null`.

## Artifact safety checks and refusal codes

All checks must pass during the fresh scan. Immediately before deleting an artifact, `runleash` repeats the safety checks using the age decision from that scan.

| Check | Refusal code |
| --- | --- |
| Real directory strictly inside a requested root with no symlink component below the root | `UNSAFE_PATH` |
| Same filesystem as its parent, and contains no mount point (including same-device Linux bind mounts) | `MOUNT_BOUNDARY` |
| Owned by the current effective user | `NOT_OWNER` |
| Strict kind signature matches | `SIGNATURE` |
| Not protected by `--keep` or `[prune] keep` (protects the path, everything below it, and every ancestor above it) | `KEPT` |
| Older than `--older-than` (default `7d`) | `RECENT` |
| Contains no `.git` file or directory | `NESTED_REPO` |
| Enclosing Git repository tracks no file inside it | `TRACKED_FILES` |
| No process holds an open file descriptor, memory mapping, executable, or working directory inside it | `IN_USE` |
| No process has a working directory inside the owning project/worktree, and no live `runleash` run or waiter uses the owning project | `PROJECT_IN_USE` |
| No external consumer depends on it in the dependency graph | `EXTERNAL_DEPENDENCY` |
| Every required check completed without error or timeout | `CHECK_FAILED` |

### Key check semantics

- **Caller ancestor exemption**: `runleash` itself and its ancestor processes (your shell, terminal, or calling agent) are exempt from the project-level `PROJECT_IN_USE` check so you can run `runleash prune` from inside a project. This exemption does **not** apply to `IN_USE` (handles inside the artifact itself) and does **not** apply to worktree removal.
- **Component and `FileId` path matching**: paths are never compared by raw string prefix. Both sides are resolved (`realpath`, plus `fcntl(F_GETPATH)` on macOS for on-disk case) and paired with the full ancestor `FileId` (device and inode) chain. On macOS, components are also compared case-insensitively. Protection checks (`KEPT`, `IN_USE`, `PROJECT_IN_USE`, `EXTERNAL_DEPENDENCY`) refuse if **either** components or `FileId` match; deletion permission (inside a requested root) requires **both** to agree.
- **Last activity**: computed from the newest `mtime` of the artifact root, its signature files, the project manifest and lockfile, and the owning worktree's `HEAD`, index, and `HEAD` reflog. Access times (`atime`) are never used.

## 7-edge external dependency graph

During scanning, `runleash prune` constructs directed edges from **consumer** to **target** across the requested roots, all worktrees registered by repositories found there, and `prune.consumer_roots` from global config. If any consumer outside a candidate points to a target inside the candidate, the candidate is refused with `EXTERNAL_DEPENDENCY`:

| # | Edge (Consumer -> Target) | Source inspected |
| --- | --- | --- |
| 1 | Linked worktree -> administrative Git directory | `.git` file, `worktrees/*/gitdir`, `commondir` |
| 2 | Repository -> borrowed object store | `objects/info/alternates` (resolved relative to `objects`, followed recursively) |
| 3 | Python environment -> base interpreter / base venv | `home`, `executable`, `base-executable`, `base-prefix`, `base-exec-prefix` in `pyvenv.cfg`, and `bin/python*` symlinks |
| 4 | Python environment -> editable source trees | Absolute paths in `*.pth` and `file:` URLs in `direct_url.json` |
| 5 | Project -> shared dependency directory | Symlinks named `.venv`, `venv`, `node_modules`, or `target` |
| 6 | `node_modules` item -> linked packages | Symlinks at top level of each `node_modules` and one level down inside `@scope` directories |
| 7 | Cargo project -> shared target directory | `build.target-dir` in `.cargo/config.toml` or legacy `.cargo/config` |

An edge inside one item, or from a project to its own artifact (such as a Cargo project naming its own `target` directory), is not external. If two candidates depend on each other, both are refused. Consumers outside the scanned roots and `prune.consumer_roots` cannot be detected; the dry run always prints this limitation.

## Bidirectional Git identity verification and hardened Git calls

Because a scanned directory may belong to an untrusted repository whose `.git/config` or `.git` file could redirect Git commands or execute hooks/filters, `runleash prune` verifies repository identity via `SafeFs` **before** running Git inspection commands:

1. Walk upward from the candidate with `SafeFs` to find the nearest `.git` entry. A `.git` symlink is refused (`CHECK_FAILED`).
2. If `.git` is a directory, it must be owned by the current user.
3. If `.git` is a regular file, only a linked worktree `gitdir:` pointer is accepted:
   - `gitdir:` must resolve (with no symlink below the common directory) to `<common>/worktrees/<name>`.
   - `<common>/worktrees/<name>/gitdir` must resolve back to `<worktree>/.git`, and `<common>/worktrees/<name>/commondir` must resolve to `<common>`.
   - Both `<common>` and `<common>/worktrees/<name>` must be directories owned by the current user.
4. Inspect scoped Git config (`git config --list --includes -z`): any `core.worktree` setting at any level is refused, and any repository/worktree `filter.*.clean` or `filter.*.process` not identically defined in the user's global config is refused.
5. Verify `git rev-parse --show-toplevel` and `git rev-parse --absolute-git-dir` match the `SafeFs`-verified paths by both resolved path and `FileId`.

Every Git command invocation is hardened:

- Requires **Git 2.36+** (`git worktree list --porcelain -z`), and **Git 2.45+** for partial clones (`extensions.partialclone` or `remote.*.promisor`, where `GIT_NO_LAZY_FETCH=1` is honored).
- Invokes Git directly without a shell using `--no-pager -c protocol.allow=never -c core.fsmonitor=false -c core.hooksPath=/dev/null -c status.showUntrackedFiles=all`. Commands that return NUL-delimited records, including `status`, `ls-files`, and `worktree list`, use `-z`.
- Clears all inherited `GIT_*` variables and sets `GIT_ALLOW_PROTOCOL=""`, `GIT_OPTIONAL_LOCKS=0`, `GIT_NO_LAZY_FETCH=1`, `GIT_TERMINAL_PROMPT=0`, and `LC_ALL=C`.
- Keeps `safe.directory` checks active and applies a 30-second timeout to read-only Git calls. Before running `git status`, the inspector checks gitlinks with `git ls-files -s -z`. If any submodule is initialized, status uses `--ignore-submodules=all` to avoid entering it, and the worktree is ineligible for removal. Otherwise status uses `--ignore-submodules=dirty`.

Note: filters defined identically in the user's own global Git config (such as Git LFS) may still run during `git status`.

## 10-step `SafeFs` rename-recheck-delete procedure

When `runleash prune --apply` deletes an artifact item (every directory in a multi-directory workspace completes steps 1 to 6 before step 7):

1. Repeat the safety checks, retaining the age decision from the fresh scan.
2. Open the parent directory by walking down from the scan root descriptor using `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`.
3. Append a `RENAMING` record (original path, `.runleash-trash-<id>` path, device, inode) to `<state>/prune/journal/<apply_id>.jsonl` and `fsync` it.
4. Atomically rename the artifact to `.runleash-trash-<id>` inside the same parent using `rename_exclusive` (`renameat2(..., RENAME_NOREPLACE)` on Linux, `renameatx_np(..., RENAME_EXCL)` on macOS). If rename fails (for example on a `0555` parent), restore any already-moved sibling directories, append a final record, and refuse.
5. Open the renamed trash directory without following symlinks and verify its `FileId` matches the plan. On Linux, re-read `/proc/self/mountinfo` to confirm no mount point exists at or below the trash path.
6. Scan open handles again. If identity changed, a mount appeared, or any process holds a handle inside it, restore the directory with `rename_exclusive` and refuse. If the original path was recreated in the meantime, keep **both** directories, never overwrite either, and record `RESTORE_BLOCKED`.
7. `fsync` parent directories, then append one `DELETING` record listing all directories in the item and `fsync` it. Nothing is unlinked before `DELETING` is durable.
8. Delete each directory tree via `SafeFs::remove_tree`: descriptor-relative traversal (`O_NOFOLLOW`), per-subdirectory `FileId` and device checks, Linux per-fd mount ID verification (`statx(STATX_MNT_ID)` / `/proc/self/fdinfo/<fd>` + `STATX_ATTR_MOUNT_ROOT`), symlinks unlinked directly without following, and safe owner-only permission repair (`(mode & 0o7777) | 0o700`) for `0555`/`0000` directories.
9. Compare `git status` of the owning worktree with step 1; if any tracked file went missing, record `FAILED` and halt all further deletions in that repository.
10. Append the final journal record (`DONE`) and record the result in `<state>/prune/receipts/<apply_id>.json`.

## Journal records and crash recovery

Every item started in the append-only JSONL journal ends with exactly one final record:

| Record | Final | Meaning | Receipt `result` |
| --- | --- | --- | --- |
| `RENAMING`, `DELETING`, `WORKTREE` | No | Operation in progress | (interrupted) |
| `DONE` | Yes | All directories in the item were removed | `removed` |
| `ABORTED` | Yes | Stopped before any directory moved | `refused` |
| `RESTORED` | Yes | All moved directories were restored to their original paths | `restored` |
| `RESTORE_BLOCKED` | Yes | Original path was recreated or could not be restored; both paths kept and reported | `failed` |
| `FAILED` | Yes | Deletion error, identity mismatch, or missing tracked file; remaining trash paths reported | `failed` |

Only `prune --apply` performs recovery (before scanning). A dry run only reports interrupted items as warnings. Recovery operates on whole items only when **all** directories of the item fall under the roots of the current `--apply` invocation; otherwise it leaves the item untouched and prints the command containing all required roots.

| Last record | State on disk | Recovery action | Final record |
| --- | --- | --- | --- |
| `RENAMING` | No directory moved | None | `ABORTED` |
| `RENAMING` | Trash exists (matching `FileId`), original path absent | Restore with `rename_exclusive` | `RESTORED` |
| `RENAMING` | Trash exists (matching `FileId`), original path recreated | Keep both and report both paths | `RESTORE_BLOCKED` |
| `DELETING` | Any listed trash directory remains (matching `FileId` and owner) | Finish deleting remaining trash trees | `DONE` (or `FAILED` on error) |
| `DELETING` | No listed trash directory remains | None | `DONE` |
| Any | Directory missing under both names (except `DELETING`), or `FileId` mismatch | Touch nothing and report | `FAILED` |
| `WORKTREE` | Directory and administrative entry both gone, and branch still exists | Confirm completion (never retries or uses `--force`) | `DONE` (else `FAILED`) |

For multi-directory items in mixed `RENAMING` states, all possible restores run first and the most severe final record applies: `FAILED` > `RESTORE_BLOCKED` > `RESTORED` > `ABORTED`. Trash directories left by `RESTORE_BLOCKED` or `FAILED` are never automatically retried; subsequent scans surface them as warnings naming both the trash path and the original path.

## `--plan` narrowing (Invariant P5)

Save a dry run to a new file and review it before applying.

```sh
runleash prune ~/code --save-plan plan.json
runleash prune ~/code --apply --plan plan.json
```

`--apply --plan` always runs a fresh scan and narrows its results using the saved plan.

- Each fresh item is matched by ID, falling back to its primary path. Both decisions must be `REMOVE`. The kind, primary path (including `path_b64` when present), and full set of directory records must agree. Each record includes the path, optional `path_b64`, device, inode, and `mtime_ns`.
- A newly eligible item absent from the plan, a saved `KEEP`, or an identity mismatch yields `CHANGED_SINCE_PLAN`. A saved `REMOVE` missing from the new scan is also refused. If the fresh scan already decided `KEEP`, the item retains its specific reasons, such as `IN_USE`.
- The comparison does not authenticate descriptive metadata. Treat the plan as a filter on the fresh scan and protect the saved file from edits.

## Worktree removal and rescue refs

Linked worktrees are excluded from default scans and require `--kind worktree`. In addition to all artifact path, age, handle, and dependency checks (without the caller ancestor exemption), a worktree must pass every worktree rule:

| Rule | Refusal code |
| --- | --- |
| Linked worktree (main worktree is never eligible) | `MAIN_WORKTREE` |
| Not locked via `git worktree lock` | `WORKTREE_LOCKED` |
| No merge, rebase, cherry-pick, revert, or bisect in progress | `OPERATION_IN_PROGRESS` |
| No staged, modified, conflicted, or untracked files | `DIRTY` |
| No `assume-unchanged` index entries, and no `skip-worktree` entries (except sparse-checkout missing entries; a `skip-worktree` file present on disk is always refused) | `HIDDEN_CHANGES` |
| Every ignored file belongs to an artifact that passes all of its own rules (regardless of `--kind` and `--min-size`) | `IGNORED_FILES` |
| No initialized submodules | `SUBMODULES` |
| `HEAD` is reachable from at least one local remote-tracking ref (offline check; squash-merged branches are refused when no local remote-tracking ref contains `HEAD`) | `UNPUSHED_COMMITS` |
| `HEAD` exists and resolves | `UNBORN_HEAD` |
| Bidirectional repository identity verified | `CHECK_FAILED` |

### 8-step worktree removal sequence

1. Repeat every worktree rule, including open-handle and working-directory scans.
2. Record `HEAD`, `HEAD` reflog tips, and per-worktree refs.
3. Remove eligible regenerable artifacts inside the worktree using the 10-step artifact procedure (each gets its own journal record).
4. Re-run status and ignored-file checks: the worktree must now contain only tracked, unmodified files and empty directories.
5. Create rescue refs under `refs/runleash/rescue/<apply_id>/` for every commit tip reachable only from the worktree's `HEAD` reflog or per-worktree refs (and unreachable from branches, tags, or remote-tracking refs). Re-verify repository identity, worktree root `FileId`, open handles, `HEAD`, reflog tips, per-worktree refs, lock state, and operations in progress against step 2.
6. Append `WORKTREE` to the journal and `fsync` it.
7. Run `git worktree remove` **without** `--force` (Git repeats its own cleanliness check).
8. Confirm the worktree directory and its administrative entry are gone and that the branch still exists, then append `DONE` (or `FAILED`).

The Git branch itself is never deleted.

### Inspecting and cleaning up rescue refs

`runleash` lists created rescue refs in the apply receipt. To inspect or remove them later in the main repository:

```sh
git for-each-ref refs/runleash/rescue/
git log --oneline refs/runleash/rescue/<apply_id>/<name>
git update-ref -d refs/runleash/rescue/<apply_id>/<name>
```

## Documented edge cases

- **Worktree artifact removal before final recheck (section 3.5.8)**: because step 3 removes regenerable artifacts before step 5 rechecks Git state, if a concurrent commit or edit happens during step 3, the worktree itself is kept while its regenerable artifacts may already have been deleted. Dry runs and confirmation prompts warn about this whenever `--kind worktree` is selected.
- **Step 5 to step 7 `git worktree remove` window (section 3.5.8)**: `git worktree remove` is the one path-based deletion in `runleash`. Between step 5's recheck and step 7's `git worktree remove`, a new untracked file causes Git to refuse, whereas a newly written ignored file or a brand-new commit on a detached `HEAD` during that brief window would not be caught by Git. Open-handle and working-directory checks minimize this window.
- **Filesystem race defenses (section 5.7)**: parent symlink swaps, directory swaps during deletion, symlinks inside artifacts, same-device Linux bind mounts, and `0000` directory swaps during permission repair are all defended by descriptor-relative `SafeFs` operations. On macOS, where `O_PATH` is unavailable, `0000` directory permission repair checks `fstatat(..., AT_SYMLINK_NOFOLLOW)` then calls `fchmodat(parent_fd, "<name>/", mode, AT_SYMLINK_NOFOLLOW_ANY)` and re-verifies `FileId` after opening; another directory of the same user swapped in between check and `fchmodat` could gain owner permissions, but the subsequent `FileId` check prevents any deletion inside it.
- **Open-handle visibility limits (section 5.8)**: processes owned by other users (including `root`) cannot be inspected without elevated privileges. Unreadable processes owned by the current user (such as password agents or hardened macOS apps) trigger a refusal only when their executable or truncated process name matches a configured agent, interpreter, shell, compiler, build tool, test runner, or editor; others are listed as warnings. An idle tool holding neither an open handle nor a working directory in the project relies on the `--older-than` threshold.
