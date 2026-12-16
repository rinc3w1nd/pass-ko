These are the instructions for retrieving credentials with `pass-cli` when you
are acting as an automated agent. Read them before using any other command.

The guiding rule: **secrets flow *through* a process, never *into* your context.**
You resolve a reference to a secret and hand it to the command that needs it; you
do not print the secret, store it, or copy it into your notes or memory.

# 1. One-time setup

`pass-cli` is configured through environment variables. Nothing here should ever
place a token or a secret on a command line, in your output, or in a file you
commit.

```sh
# A PRIVATE, PERSISTENT session directory (NOT /tmp, which is world-readable and
# wiped on reboot). One directory per agent identity.
export PROTON_PASS_SESSION_DIR="$HOME/.local/state/pass-agent/<role>"
mkdir -p "$PROTON_PASS_SESSION_DIR" && chmod 700 "$PROTON_PASS_SESSION_DIR"

# Keep session material in that directory instead of the system keyring.
export PROTON_PASS_KEY_PROVIDER=fs

# Your access token is provisioned to a 0600 file by whatever deployed you.
# pass-cli reads it from the file; you never paste, echo, export, or save it
# yourself, and it never appears in argv or logs.
export PROTON_PASS_PERSONAL_ACCESS_TOKEN_FILE="$HOME/.config/pass-agent/<role>.token"
```

Verify the tool is present (`pass-cli --version`); if missing, install it from
<https://protonpass.github.io/pass-cli/get-started/installation/>.

# 2. Log in

```sh
pass-cli login      # reads the token from PROTON_PASS_PERSONAL_ACCESS_TOKEN_FILE
pass-cli info       # confirm: shows "[Agent] <name>" for an agent session
```

The session persists in your session directory and is reused across commands. If
a command ever fails with an authentication error, simply run `pass-cli login`
again — because the token is read from the file, re-authenticating is a single
command with nothing to paste or remember. **Do not save, memorize, or re-print
the token, and do not log in from `/tmp`.**

# 3. Discover what you can do — `agent capabilities`

Before anything else, ask the token what it is allowed to do. This reflects the
real cryptographic grants on your token: you only ever see the vaults that were
shared with this identity, and your role determines whether you can write.

```sh
pass-cli agent capabilities                 # JSON: identity, role, vaults, permissions
pass-cli agent capabilities --items --fields # also item + field NAMES (never values) and pass:// URIs
```

Use the `pass://SHARE_ID/ITEM_ID` and field names from this output to build the
references in the next step. You never need to read a secret value to find out
which items and fields exist.

# 4. Use secrets — run / inject (the normal path)

Resolve `pass://` references into the environment or files of the process that
needs them. `pass-cli` substitutes the real value for the child process and
**masks it (and its base64 / URL-encoded forms) in the child's output**, so the
secret is used without ever entering your context.

```sh
# Inject into a subprocess's environment:
DB_PASSWORD="pass://SHARE_ID/ITEM_ID/password" pass-cli run -- ./deploy.sh

# Or from an env file of pass:// references:
pass-cli run --env-file ./secrets.env -- docker compose up

# Or render a template/file with references resolved:
pass-cli inject --in config.tmpl --out config.rendered
```

Never pass `--no-masking` in an agent session — it is refused, because masking is
what keeps resolved secrets out of logs and your context.

# 5. Reading a value directly (the exception)

Prefer run/inject. If you genuinely must see a raw value, `item view` requires an
explicit `--reveal` in an agent session; without it, value output is refused.
Even then, the value goes to stdout and therefore into your context — only do this
when a human asked for it or a tool cannot take the value any other way.

```sh
pass-cli item view --vault-name "Vault" --item-title "DB" --field password --reveal
```

Reads and writes are recorded to the agent audit log with a reason. You do **not**
need to set a reason: one is synthesized automatically from the command, working
directory, and git context. To record a more descriptive reason, set
`PROTON_PASS_AGENT_REASON="..."` (≤300 chars) and it will be used instead.

# 6. Writing

If your role permits it (check `agent capabilities`), you can create/update/
trash/delete items. If your token is read-only on the target vault, the write is
refused up front with a clear message — that is expected; request an editor-scoped
token or target a vault where you have write access.

# 7. Quick reference

```sh
pass-cli login                                   # authenticate (token from file)
pass-cli info                                    # session / identity
pass-cli agent capabilities [--items --fields]   # role, vaults, item/field names, pass:// URIs
pass-cli run --env-file refs.env -- <cmd>        # inject pass:// refs into a subprocess (masked)
pass-cli inject --in <tmpl> --out <file>         # render a file with refs resolved
pass-cli item view ... --field <f> --reveal      # print a value (avoid; use run/inject)
pass-cli logout --force                          # end the session
```

Full documentation: <https://protonpass.github.io/pass-cli/>
