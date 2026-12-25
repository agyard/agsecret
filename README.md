# AG-Secret

[![CI](https://github.com/agyard/agsecret/actions/workflows/ci.yml/badge.svg)](https://github.com/agyard/agsecret/actions/workflows/ci.yml)
[![Go 1.26+](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/dl/)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue)](LICENSE)

AG-Secret manages passwords, TOTP seeds and visible plain fields for AI agents. Use an encrypted local vault, mount remote vaults, or serve selected fields through API keys. Agents refer to fields by ID; `agsecret exec` fills in their values and filters sensitive output.

## Install & Update

Linux / macOS:

```sh
curl -fsSL https://raw.githubusercontent.com/agyard/agsecret/main/scripts/install.sh | sh
```

Windows (PowerShell):

```powershell
irm https://raw.githubusercontent.com/agyard/agsecret/main/scripts/install.ps1 | iex
```

Once installed, you can also run `agsecret update` to upgrade in place (supports `--check`, `--version`, `--force` and `--json`; restart `agsecret serve` afterward if running as a service).

You can also download an archive from [GitHub releases](https://github.com/agyard/agsecret/releases), or build from source with Go 1.26 or later (no C compiler needed):

```sh
CGO_ENABLED=0 go install github.com/agyard/agsecret/cmd/agsecret@latest
```

`agsecret send` also needs tmux, on Linux, macOS or BSD.

## Quick start

Create a vault and store a token:

```sh
agsecret init
agsecret put api              # masked token input
```

`put` prints the secret's ID; `agsecret ls` shows it again later. Prefer `exec -c` with the ID in an environment variable and a fixed, single-quoted script (POSIX shell):

```sh
TOKEN=ags_0123456789abcdef agsecret exec -c 'curl -H "Authorization: Bearer $TOKEN" https://api.example.com/'
```

curl receives the real token. If the token appears in the output, it is replaced with `[REDACTED:ags_0123456789abcdef]`.

In scripts, pipe the value through stdin:

```sh
printf '%s' "$API_TOKEN" | agsecret put api --stdin
```

## Using it with an agent

Start with `agsecret --help` for the agent workflow and examples. Each command's `--help` has the details.

Key workflow:

- Agents use passwords through `exec`, or `send` for a password prompt in tmux. `get` prints plain values and TOTP codes; passwords require a human override.
- Prefer `TOKEN=ID agsecret exec -c 'program "$TOKEN"'`: the script stays fixed while IDs are resolved in environment values. `exec` redacts matching passwords and TOTP seeds from stdout/stderr.
- `exec -- COMMAND [ARG...]` replaces IDs in arguments. Callers must account for command injection when an interpreter treats an argument as code.
- TOTP IDs expand to the current code, which remains visible in output. Stored seeds are redacted. A code matching a stored password is subject to that password's redaction rule.
- If an agent sees a password in plain text, it should run `agsecret report ID` and tell you. You decide whether to change access or replace the secret.
- Changes to a secret's value or type assign a new ID. Look up current IDs with `agsecret ls --json`.
- Metadata and credential commands accept `--json`. Errors and notes go to standard error.
- Exit codes: `0` success, `1` error, `2` usage error. `exec` returns the command's own exit code, or `125`, `126` or `127` if agsecret fails or the command cannot be run.

### Reading a password yourself

To send a password to a trusted destination, use the human override:

```sh
agsecret get github --dangerously-skip-check | pbcopy
```

Options starting with `--dangerously` are for human use. Agents running as your user have the same access, so review their commands.

### Choosing an exec mode

**Prefer `exec -c` with environment variables.** It uses `/bin/sh` (`cmd.exe` on Windows) and rejects IDs in its script text. In POSIX shells, keep the script single-quoted and quote variable expansions so the value stays data:

```sh
TOKEN=ags_0123456789abcdef agsecret exec -c 'curl -H "Authorization: Bearer $TOKEN" URL'
```

`exec --` runs a program directly, replacing IDs and preserving argument boundaries:

```sh
agsecret exec -- agent-browser fill e1 ags_0123456789abcdef
```

**Command injection risk:** `agsecret exec -- bash -c 'echo ID'` replaces the ID inside shell code. Quotes, substitutions and operators in the value can execute commands. The same risk applies to interpreter inputs such as `node -e` and `python -c`. Output redaction filters emitted bytes after execution. `node ID` uses the expanded value as a script filename.

Keep credential values out of `eval`, nested interpreter code and command names, including with `exec -c`. Its script check covers direct ID substitution. The examples above use POSIX quoting; Windows cmd.exe has different expansion rules. Executable names must be literal. Use `send` for tmux prompts.

## Credentials and plain fields

A credential is a group of fields named `CREDENTIAL:FIELD`. Both parts are user-defined names without `:`; nesting is not supported. A group appears with its first field and disappears when its last field is moved or deleted. URL, username and note are ordinary field names, with no special behavior.

```sh
agsecret put example:url https://example.com --type plain
agsecret put example:username alice --type plain
agsecret put example:password
agsecret put example:otp --type totp
agsecret credential view example --json
```

`plain` values are shown by `ls`, `view` and `get`, expanded by `exec`, and accepted at visible tmux prompts. They are unrestricted and excluded from redaction rules and leak reports. Protection options apply to password and TOTP fields. A plain value matching a stored password is still subject to that password's redaction rule.

`put NAME VALUE` accepts every type. For passwords and TOTP seeds, remove the command from shell history when prompted. Use `--stdin` for piped input or omit VALUE for a terminal prompt. The prompt shows the type. Plain input is visible; password and TOTP input is masked. This also applies to `--stdin` from a terminal. New fields default to password; existing fields keep their type unless `--type` is given. Changing a sensitive field to plain requires its value and resets its ID and protection options.

```sh
agsecret rename existing-password example:password
agsecret rename example:password another:password
agsecret rename another:password standalone-password
agsecret credential rename example work
```

Renames preserve field IDs, values, counters, expiry and leak history. The destination name must be available. Each record belongs to at most one group. Storing a duplicate password produces a warning; reporting it adds a leak record to every matching password in that vault.

`agsecret ls` shows standalone fields first, then credential headings; groups and their fields are sorted lexically. `ls --json` returns the same ordered records as a flat array with full names. `credential ls --json` returns `{name, fields}` summaries (field counts); `credential view --json` returns `{name, fields}` with a record array. Plain records include `value` and omit protection fields.

## Remote vaults

On the server, create an API key and start serving the local vault:

```sh
agsecret key create laptop --rule 'pku_*:*' --rule '!pku_*:otp'
agsecret serve --listen :8765 --tls-cert server.crt --tls-key server.key
```

Key creation prints the key once. The server stores its digest. `agsecret key ls` shows names and rules; `agsecret key delete laptop` revokes the key.

`agsecret serve` defaults to HTTP on `127.0.0.1:8765`. Use HTTPS or HTTP over an encrypted private network. For a private network, bind its interface explicitly, such as `agsecret serve --listen 192.168.0.1:8765`, and mount `http://192.168.0.1:8765`. HTTPS clients verify certificates. A server exposes its local fields; mounted vaults stay private to its client commands.

On the client, initialize its vault and enter the API key at the masked prompt:

```sh
agsecret init
agsecret remote add 00_work https://secrets.example.com:8765
agsecret ls
```

Use `remote add NAME URL --key-stdin` for piped key input. Mount addresses and keys are stored in the client's encrypted vault. `remote ls` shows names and URLs; `remote delete NAME` removes a mount.

Rules are shell-style patterns matched against complete field names, case-sensitively. `*` matches any string, including `:` and `/`; `?` matches one character, and `[]` matches a character class. Access starts denied. Ordinary rules allow, a leading `!` excludes, and the last matching rule wins. Rules apply dynamically to added and renamed fields, including requests by ID. The example allows `pku_*` credential fields except those named `otp`; `--rule '*'` allows every field. Quote rules to preserve them for AG-Secret.

Local fields take precedence, followed by remote names in lexical order, such as `00_work`, then `10_home`. Matching full field names override one another individually, so a credential can combine sources. Results identify their `source` in JSON and show a source column when remote fields are present. IDs continue to address their original records, even when a local field covers their names.

Changes to existing fields (`put`, `rename`, `delete`) and `report ID` go to the owning source. `put` of a new name defaults to the local vault. Select a target with `--source local` or `--source REMOTE`; this also works with `ls`, `view`, `get`, `exec`, `send`, `report` and credential commands. Explicit selection contacts only that source. Use `--source local` to create a local field that covers a remote name. Removing a local field reveals any remote field with the same name. Unavailable higher-priority sources block name resolution; local matches work independently. Merged read-only listings (`ls`, `credential ls` and `credential view` without `--source`) warn on standard error and skip unreachable remotes, returning exit code `0` with records from healthy sources (explicit `--source` still fails, and `credential view` fails if no matching fields were found while a remote was skipped). Permission failures and connection errors never fall back to writing another vault.

### Client write permissions

Each client's API key starts with scoped read/use/report access. The server independently controls editing existing fields and creating new fields. Existing keys retain both permissions disabled after an upgrade. Grant only the capabilities the client needs:

```sh
# On the server: create an editor that can also add new fields
agsecret key create laptop --rule 'pku_*:*' --allow-edit --allow-create

# Change an existing key without replacing its token
agsecret key update laptop --allow-edit --allow-create
agsecret key update laptop --allow-create=false

# Replace its entire rule list; omitted permission flags stay unchanged
agsecret key update laptop --rule 'pku_*:*' --rule '!pku_*:otp'
agsecret key ls

# On the client: inspect effective server policy, then target the remote
agsecret remote info 00_work
agsecret put pku_work:username alice --type plain --source 00_work
agsecret credential rename pku_work pku_home --source 00_work
```

`key ls --json` includes `allow_edit` and `allow_create`; `remote info NAME --json` reports the mount and its authenticated key policy, without its token. Permission and scope updates take effect at the next server authorization. Client configuration cannot grant these permissions. Key administration, mounts, initialization and serving remain local operations.

| Operation within the field rules | Default key | Edit only | Create only | Edit + create |
| --- | --- | --- | --- | --- |
| `ls`, `view`, `credential ls/view` | Yes | Yes | Yes | Yes |
| `get`, `exec`, `send` | Field policy | Field policy | Field policy | Field policy |
| `report ID` | Yes | Yes | Yes | Yes |
| `put` an existing field (value, type or policy) | No | Yes | No | Yes |
| `put` a new field | No | No | Yes | Yes |
| Field `rename`, `delete` | No | Yes | No | Yes |
| `credential rename/delete` | No | Yes | No | Yes |
| `init`, `key`, `remote`, `serve` through the API | No | No | No | No |

All operations also check the key's current field-name rules; use continues to enforce access, expiry and counters. A rename requires both the original and destination names to be allowed. Renames preserve IDs and never transfer fields between vaults. A create-only key cannot overwrite an existing field, even with the same value. Write responses contain metadata and plain values; passwords and TOTP seeds stay hidden. Duplicate-password notes name only authorized fields. Remote policy changes retain the requirement to supply the value before loosening limits; `--dangerously-skip-check` is local only.

Credential rename/delete is atomic within one source and requires permission for every member. A credential assembled from multiple sources requires `--source`; partially authorized groups are refused rather than partially changed. Remote puts are pinned to the resolved ID (or require the name to remain absent), and group changes are pinned to the complete member-ID set. A concurrent rotation, creation or membership change yields a conflict to refresh before retrying.

Upgrade the server and client to use remote writes. New clients can still read/use/report against older servers; unsupported write or capability endpoints explicitly ask for a server upgrade. Older clients remain compatible with the new server's existing endpoints. Writes are never retried automatically; after an interrupted response, inspect the selected source before deciding whether to retry.

The owning server checks scope, access, expiry and use counts before returning a value. TOTP seeds stay on that server; clients receive the current code. Password access lets the API key holder obtain the password. `exec` runs locally and filters all eligible local values plus the remote passwords used by that invocation.

Each source authorizes a batch atomically. A failure across sources may leave some uses consumed, and mutations are never retried automatically. For remote `send`, a value rejected after retrieval, such as one containing a newline, has already consumed its use.

## tmux targets and sockets

`send tmux:PANE` accepts tmux's native target syntax, including `%3`, `work:1.0`, `{marked}` and exact-match targets. Quote targets when your shell interprets their punctuation. AG-Secret resolves the target to a pane ID before typing.

```sh
AGSECRET_TMUX_SOCKET=/tmp/work.sock agsecret send 'tmux:{marked}' example:password
agsecret send tmux:%3 example:username --no-enter
```

`AGSECRET_TMUX_SOCKET` supplies tmux's `-S` socket path for every operation. When unset, tmux uses `TMUX` and `TMUX_TMPDIR` as usual. Plain values can use visible prompts. All types reject terminal control characters such as newlines.

## Commands

| Command | Description |
| --- | --- |
| `init` | Create the vault, or check that an existing vault opens |
| `put NAME [VALUE]` | Add a secret, or change its value or options |
| `ls` | Show standalone fields, then credentials and their fields in lexical order |
| `view NAME\|ID` | Show metadata and plain values; hide passwords and TOTP seeds |
| `rename NAME\|ID NEW_NAME` | Rename a field or move it into or out of a credential, preserving its ID |
| `get NAME\|ID` | Print a plain value or TOTP code; passwords require an explicit human override |
| `exec -- COMMAND [ARG...]` / `exec -c SCRIPT` | Run a command with secrets filled in by ID |
| `send tmux:PANE NAME\|ID` | Type a plain value, or a password/TOTP code at a password prompt |
| `report ID` | Report that a password was exposed |
| `delete NAME\|ID` | Delete one field |
| `credential ls` | List credentials and their field counts |
| `credential view NAME` | Show a complete credential |
| `credential rename NAME NEW_NAME` | Rename a credential and all its fields atomically |
| `credential delete NAME` | Delete a credential and all its fields |
| `serve` | Serve local fields through API keys |
| `key create NAME --rule PATTERN [--rule PATTERN...]` | Create an API key with ordered field rules |
| `key update NAME [--rule PATTERN...] [--allow-edit[=false]] [--allow-create[=false]]` | Update a key's scope or independent write permissions |
| `key ls` / `key delete NAME` | Inspect or revoke API keys |
| `remote add NAME URL` | Mount a remote vault using an API key |
| `remote ls` / `remote delete NAME` | Inspect or remove mounts |
| `remote info NAME` | Query the server for this client's effective rules and write permissions |
| `update` | Check for or install an `agsecret` release in place from GitHub Releases |

## Configuration

By default the vault is `$XDG_DATA_HOME/agsecret/secrets.db` (`~/.local/share/agsecret/secrets.db` if that is unset). `init` puts a random passphrase in a pass file beside it, named `secrets.pass`. Anyone who can read the pass file can open the vault.

| Setting | Flag | Environment variable |
| --- | --- | --- |
| Vault | `--db` | `AGSECRET_DB` |
| Pass file | `--pass-file` | `AGSECRET_PASS_FILE` |
| Keyring mode (`auto` or `off`) | `--keyring` | `AGSECRET_KEYRING` |

Flags override environment variables. On Unix, the pass file must be private to you (`chmod 600`); on Windows, keep it in a private directory.

### System keyring and pass-file fallback

The default `--keyring auto` first tries the running user's Secret Service
keyring on Linux and BSD. An unavailable, locked, missing or stale entry falls
back to the configured private pass file, then the existing interactive prompt
when applicable. macOS and Windows currently use the same pass-file/prompt
fallback; native Keychain and Credential Manager backends are not implemented.

After a successful file or prompt unlock, AG-Secret attempts to cache that
vault's unlock passphrase in the unlocked default keyring collection. `init`
also does this for existing vaults; it does not replace their values, file
permissions or passphrases. There is no keyring unlock dialog or service
autostart, and each Secret Service operation has a two-second deadline. Keyring
errors do not expose provider output or prevent file fallback.

`init` retains its private pass file for recovery and unattended use. Keeping
that file means a copy of it plus the vault still permits decryption.
`--keyring off` or `AGSECRET_KEYRING=off` forces the original file/prompt behavior.
`agsecret init --json` reports `unlock_source` (`keyring`, `passfile` or `prompt`)
and `keyring_cached` without printing the passphrase.

The keyring stores only the vault unlock passphrase. Credential values remain
in the encrypted database with their existing policies. The non-secret keyring
account is a SHA-256 digest of the encrypted `.unlock` descriptor, so moving a
vault does not lose its keyring entry. A new descriptor selects a new entry.
No sidecar format or database migration is required. Keyring state is local to
the desktop session and is not a portable backup.

### aerc credential commands

A user may explicitly authorize aerc to receive a password through its private
credential-command pipe:

```ini
source-cred-cmd = /absolute/path/to/agsecret get example_mail:password --source local --dangerously-skip-check
outgoing-cred-cmd = /absolute/path/to/agsecret get example_mail:password --source local --dangerously-skip-check
```

Remove passwords from the `source` and `outgoing` URLs: aerc gives inline
passwords precedence. Use separate fields if receiving and sending have
different passwords. The human override still checks field read access, expiry
and use counters. Agents must not run these password-printing commands.

### Field policies

`put` sets options for passwords and TOTP fields:

- `--type totp` stores a TOTP seed (Base32 or an `otpauth://totp/` URI).
- `--ttl 7d` makes the secret expire after seven days. `90m`, `12h` and `2w` also work; `0` means never.
- `--uses 2` permits two total authorizations for the current ID across `get`, `exec`, and `send`. `0` means unlimited.
- `--access exec` lets agents use the secret only through `exec` and `send`. The other choices are `get,exec` (the default), `get` and `none`.

You can narrow access, bring the expiry closer or reduce the use limit without the value. Widening these limits needs the value (`put` asks for it in a terminal), or the explicit `--dangerously-skip-check` override.

For example, `agsecret put api --ttl 1h --uses 2` sets both limits by name. Counters are atomic across concurrent commands. Each distinct ID in one `exec` costs one use, even if it appears in multiple arguments or environment variables. Authorization consumes the use before output or execution; downstream failure does not refund it. Refusals before authorization and metadata operations (`ls`, `view`, `report`) consume nothing.

For sensitive fields, `ls` and `view` show used/allowed counts; JSON includes `max_uses` and `used_count`. Resubmitting the same value preserves the counter. Replacing its value or type gives it a new ID and resets the counter, preserving omitted limits unless changed to plain.

## Security

The vault is an SQLite database encrypted with Adiantum. Its key is encrypted with XChaCha20-Poly1305, under a key derived from the passphrase with Argon2id. Data is encrypted without tamper or rollback detection.

AG-Secret reduces accidental exposure. Use a stronger isolation system for highly sensitive credentials. `exec` hides exact copies of protected local values and the remote passwords it receives; Base64, custom encodings, files and network traffic can bypass it. Commands run detached from the terminal; use `send` for password prompts. Any program that can read the pass file or agsecret's memory can get the secrets. Expiry and use limits govern AG-Secret authorizations. Receiving programs can retain and reuse values.

`send` checks for terminal settings typical of a password prompt for password and TOTP fields to reduce accidental typing into a shell. These settings cannot prove which program is receiving the value.

[docs/architecture.md](docs/architecture.md) covers the storage format, locking and design decisions.

## Development

You need Go 1.26 or later and Make. The standard checks do not need a C compiler, Python or tmux.

```sh
make build        # build bin/agsecret
make test         # run unit and subprocess tests
make check        # check formatting and run go vet
make integration  # end-to-end tests with Python 3 (and tmux, if installed)
```

The checks run with memory, CPU and time limits (see `scripts/bounded-check.sh`). Issues and pull requests are welcome at [agyard/agsecret](https://github.com/agyard/agsecret). Please use made-up secrets in bug reports and run `make test check` before sending code.

To publish a release, wait until CI passes on `main`, then push an annotated tag:

```sh
git tag -a v0.1.0 -m 'Release v0.1.0'
git push origin v0.1.0
```

The release workflow builds archives for Linux, macOS and Windows on amd64 and arm64, with SHA-256 checksums. Tags such as `v0.2.0-rc.1` are published as prereleases. Never reuse a tag.

## License

[Apache License 2.0](LICENSE).
