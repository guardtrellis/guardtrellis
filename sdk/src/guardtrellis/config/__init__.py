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
    [excludes]
    paths = ["tests/fixtures/**"]
    [suppressions]
    inline = false                    # user or managed config only

    [managed]                         # managed config only
    lock = ["policy", "excludes"]     # also audit, allowlist, suppressions, policy.<class>
    allowlist_classes = ["secret_weak", "pii"]
    never_exclude = ["src/**"]
    unprotect = ["**/.env.example"]
    secret_suppressions_on_hooks = false

**Precedence.** Actions are ranked as the decision table ranks them (block, redact, warn,
log, allow). For each event kind and class: the policy a person named (``--policy``, else
the user config's ``policy.name``) or, failing that, the managed and then the built-in one
gives the starting action; the project can raise it; the user config's own per-class
actions replace it; then the managed config's action is a floor nothing goes below, or
the exact action when it locks it. ``over_cap`` and ``scan_error`` follow named policies
only. Audit and inline suppressions work the same way with their stricter value (audit on,
suppressions off). Excludes and fingerprints add up across layers unless managed locks
them. A file that is present but unusable fails closed: every action becomes block and
nothing is excluded, allowlisted or suppressed (``EffectiveConfig.failed_closed``).

**Threats this design answers.**

- *A repository weakening its reader's protection.* A cloned repository controls its
  ``.guardtrellis.toml`` and every file an agent reads. So a project config can only raise
  actions and turn audit on or suppressions off; its excludes never cover GuardTrellis's
  own config, hook files or credential files; its fingerprints match nothing without this
  install's salt, which it cannot know.
- *A suppression planted next to a secret.* An attacker who can write into a file (a
  template, a dependency, a prompt-injected agent) could put
  ``guardtrellis: ignore[secret_github_classic]`` beside the line where a real secret will
  sit. Inline suppressions are therefore off unless the user or managed config turns them
  on (a project cannot), the managed config can forbid them, a marker must name each
  finding code (no blanket ignore), and on agent hook events they never apply to the
  credential classes (``secret`` and ``secret_weak``) unless the managed config explicitly
  allows it: only scans a person asked for (editor, CLI) honour them for credentials.
- *Redirected config.* Locations come from the account database and the OS known-folder
  API, not from environment variables a host's project settings could set for hooks.
- *Values leaking through config.* Allowlists hold HMAC-SHA256 fingerprints, never values;
  error messages name files and keys, never values; doctor counts fingerprints.
- *Path tricks.* Exclude matching resolves ``..`` and symlinks, refuses hard-linked files
  and checks protection on the path as written and as resolved, ignoring case and
  Windows name quirks (see ``_paths``).

Nothing here is read when no file exists: ``load_effective`` then returns the built-in
policy unchanged, and the engine behaves exactly as without a config.
"""

from ._effective import (
    ALLOWLIST_CLASSES,
    CONFIGURABLE_CLASSES,
    LOCKABLE,
    SCHEMA_VERSION,
    ConfigError,
    ConfigSource,
    EffectiveConfig,
    Explained,
    load_effective,
)
from ._locations import PROJECT_FILE, find_project_root, managed_config_file, user_config_dir
from ._paths import PROTECTED, protected_path
from .fingerprints import FINGERPRINT_PREFIX, FingerprintError, fingerprint, read_value

__all__ = [
    "ALLOWLIST_CLASSES",
    "CONFIGURABLE_CLASSES",
    "FINGERPRINT_PREFIX",
    "LOCKABLE",
    "PROJECT_FILE",
    "PROTECTED",
    "SCHEMA_VERSION",
    "ConfigError",
    "ConfigSource",
    "EffectiveConfig",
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
