"""Config files and their precedence (managed over user over project), allowlists by salted
fingerprint, path excludes and inline suppressions. Owned by WS1.6.

Files (TOML, ``schema_version = 1`` required):

- **managed:** ``/Library/Application Support/GuardTrellis/config.toml`` (macOS),
  ``/etc/guardtrellis/config.toml`` (Linux), ``%ProgramData%\\GuardTrellis\\config.toml``
  (Windows);
- **user:** ``~/.config/guardtrellis/config.toml`` or ``%APPDATA%\\GuardTrellis\\config.toml``;
- **project:** ``.guardtrellis.toml`` at the repository root.

Example::

    schema_version = 1

    [policy]
    name = "agent-default"            # a decision-table policy
    [policy.classes]                  # on every event kind where the class applies
    secret_weak = "block"
    [policy.events.tool_args]         # on one event kind
    pii = "block"

    [audit]
    enabled = true
    [allowlist]
    fingerprints = ["gt1:<64 hex digits>"]
    [excludes]                        # user or managed config only
    paths = ["tests/fixtures/**"]
    [suppressions]
    inline = false                    # user or managed config only

    [managed]                         # managed config only
    lock = ["policy", "excludes"]     # also audit, allowlist, suppressions, policy.<class>
    allowlist_classes = ["secret_weak", "pii"]
    never_exclude = ["src/**"]
    unprotect = ["**/.env.example"]
    excludes_cover_secrets = false    # true: excluded reads skip credentials too
    suppressions_on_hooks = false     # true: markers in files an agent reads count
    secret_suppressions_on_hooks = false  # true (with the above): even for credentials

**Precedence.** Actions are ranked as the decision table ranks them (block, redact, warn,
log, allow). For each event kind and class: the policy a person named (``--policy``, else
the user config's ``policy.name``) or, failing that, the managed and then the built-in one
gives the starting action; the project can raise it; the user config's own per-class
actions replace it; then the managed config's action is a floor nothing goes below, or
the exact action when it locks it. ``over_cap`` and ``scan_error`` follow named policies
only. Audit and inline suppressions work the same way with their stricter value (audit on,
suppressions off). Fingerprints add up across layers, and excludes across the user and
managed layers, unless managed locks them. A file that is present but unusable (including
one too deeply nested to parse) fails closed: every action becomes block and nothing is
excluded, allowlisted or suppressed (``EffectiveConfig.failed_closed``). A managed file
that someone other than an administrator could have written (owner and write permission
of the file and every directory above it) only tightens: its actions are floors, and its
policy choice, locks, excludes, fingerprints and switches are ignored.

**Threats this design answers.**

- *A repository weakening its reader's protection.* A cloned repository (or an agent
  that writes one file) controls its ``.guardtrellis.toml`` and every file an agent reads.
  So a project config can only raise actions and turn audit on or suppressions off; its
  excludes are ignored; its fingerprints match nothing without this install's salt, which
  it cannot know. A project file another user owns is ignored, and the project root is
  only found through a ``.git`` or ``.guardtrellis.toml`` of the current user's, never
  above the home directory, across filesystems or in a directory anyone can write to.
- *Excludes hiding credentials.* Even the user's and managed excludes only skip the
  ``pii``, ``invisible`` and ``sensitive_path`` checks: an excluded read is still scanned
  for ``secret`` and ``secret_weak`` unless the managed config sets
  ``excludes_cover_secrets``. Excludes never cover GuardTrellis's own config, hook files
  or credential files, and a path that is missing, linked or swapped is scanned.
- *A suppression planted next to a secret.* An attacker who can write into a file (a
  template, a dependency, a prompt-injected agent, a fetched page, the agent's own
  command) could put ``guardtrellis: ignore[secret_github_classic]`` beside a real secret.
  Inline suppressions are therefore off unless the user or managed config turns them on
  (a project cannot), the managed config can forbid them, and a marker names each finding
  code it covers on its own line (no blanket ignore). On agent hook events they are not
  honoured at all unless the managed config sets ``suppressions_on_hooks``; even then only
  in the content of a file being read, never for invisible characters, and for
  ``secret`` and ``secret_weak`` only with ``secret_suppressions_on_hooks`` too. Scans a
  person asked for (editor, CLI) honour them for every suppressible class.
- *Redirected or planted config.* Locations come from the account database and the OS
  known-folder API, not from environment variables a host's project settings could set
  for hooks; without an account entry there is no user config. A managed location any
  user can write to (``C:\\ProgramData`` lets users create folders) cannot loosen.
- *Values leaking through config.* Allowlists hold HMAC-SHA256 fingerprints, never values;
  error messages name files and keys, never values; doctor counts fingerprints.
- *Path tricks.* Exclude matching resolves ``..`` and symlinks, refuses hard-linked files
  and checks protection on the path as written and as resolved, ignoring case and
  Windows name quirks (see ``_paths``).

**Accepted by design.**

- An excluded read skips the ``pii``, ``invisible`` and ``sensitive_path`` checks. So
  hidden-character checks do not run on excluded third-party directories such as
  ``vendor/**``; only credentials are always scanned.
- ``excludes_cover_secrets = true`` reopens the path race that excludes otherwise close:
  the path is checked after the host read the file, so a link swapped back to a plain file
  in between can pass a credential file's content unscanned. The managed config opts into
  that explicitly, and doctor says so.

**Known limits, for the Wave 3 security review.**

- The managed-file trust check reads POSIX mode bits, not ACLs: a Linux ``setfacl`` entry
  granting a named user write while the owning group is root's, or a macOS ``chmod +a``
  entry, is not seen. Only an administrator can create either.
- On Windows only plain access-allowed entries (type 0) are read: object and callback
  entries are skipped, and inherit-only entries are ignored. Neither the parsing nor the
  default DACLs of ``C:\\`` and ``C:\\ProgramData`` have been tested on a real machine.
  The world-writable stop and the owner checks for project roots and project files are
  POSIX-only, so on Windows another user can plant a project in a shared folder (which,
  after the project rules above, can only raise actions or fail to parse).
- macOS default permissions are unverified: were ``/Library/Application Support``
  group-writable by ``admin``, every managed config there would be untrusted (it would
  only tighten).
- Running as root, no symbolic link to a config directory is followed for the salt, since
  ownership cannot tell root's own config from the system's.

Nothing here is read when no file exists: ``load_effective`` then returns the built-in
policy unchanged, and the engine behaves exactly as without a config.
"""

from ._effective import (
    ALLOWLIST_CLASSES,
    CONFIGURABLE_CLASSES,
    EXCLUDED_CLASSES,
    LOCKABLE,
    SCHEMA_VERSION,
    ConfigError,
    ConfigSource,
    EffectiveConfig,
    Exclusion,
    Explained,
    load_effective,
)
from ._locations import PROJECT_FILE, find_project_root, managed_config_file, user_config_dir
from ._paths import PROTECTED, protected_path
from .fingerprints import FINGERPRINT_PREFIX, FingerprintError, fingerprint, read_value

__all__ = [
    "ALLOWLIST_CLASSES",
    "CONFIGURABLE_CLASSES",
    "EXCLUDED_CLASSES",
    "FINGERPRINT_PREFIX",
    "LOCKABLE",
    "PROJECT_FILE",
    "PROTECTED",
    "SCHEMA_VERSION",
    "ConfigError",
    "ConfigSource",
    "EffectiveConfig",
    "Exclusion",
    "Explained",
    "FingerprintError",
    "find_project_root",
    "fingerprint",
    "load_effective",
    "managed_config_file",
    "protected_path",
    "read_value",
    "user_config_dir",
]
