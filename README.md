# sshnitch

Tiny SSH login alerts over [ntfy](https://ntfy.sh), wired straight into PAM.

`sshnitch` is a single static binary (musl, no runtime dependencies) that drops
onto any Debian, Ubuntu, or Alpine server. It hooks into `pam_exec.so`, and the
moment a session opens it pushes a notification to your phone:

```
SSH login: web-01
deploy logged in from 203.0.113.7
host: web-01 (sshd)
```

It forks before doing any work, so `sshd` never waits for DNS, TLS, or a slow
ntfy server. Logins stay fast even when the network does not.

## Why

- **No shared topic.** There is no default topic on purpose. You choose a long,
  random topic name, so you never receive somebody else's alerts and nobody
  receives yours.
- **No login delay.** `pam_exec.so` waits for its child, so `sshnitch` forks
  immediately: the parent returns in well under a millisecond and the detached
  child sends the alert.
- **No runtime dependencies.** One static binary, built with Zig 0.17 against
  musl. Copy it and go.
- **Boring where it matters.** Config is written `0600`, PAM edits are atomic
  with a backup, and notifications are dropped for `close_session`, ignored
  users, and ignored addresses.

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/tacherasasi/sshnitch/main/install.sh | sudo sh
```

Then configure it with your own topic:

```sh
sudo sshnitch init --topic 'my-server-alerts-9f3k2x'
sudo sshnitch test
```

`init` writes `/etc/sshnitch/config.json` and appends one line to
`/etc/pam.d/sshd`:

```
session optional pam_exec.so quiet /usr/local/bin/sshnitch
```

The next SSH login sends a notification. `optional` means a notification
failure can never block a login.

### From source

Requires Zig 0.17.1.

```sh
zig build test
zig build -Doptimize=small
sudo install -m755 zig-out/bin/sshnitch /usr/local/bin/sshnitch
```

Cross-compile static Linux binaries:

```sh
zig build -Dtarget=x86_64-linux-musl -Doptimize=small
zig build -Dtarget=aarch64-linux-musl -Doptimize=small
```

## Commands

```
sudo sshnitch init --topic <topic> [options]
sudo sshnitch test [--user <name>] [--ip <addr>] [--hostname <name>]
     sshnitch status
```

### init

| Option | Meaning |
| --- | --- |
| `--topic <name>` | ntfy topic (required, 1-64 chars of `A-Z a-z 0-9 - _`) |
| `--server <url>` | ntfy server base (default `https://ntfy.sh`) |
| `--token <token>` | bearer token for protected topics |
| `--attachment <url>` | image attached to alerts (default: project banner) |
| `--no-attachment` | text-only alerts |
| `--priority <1-5>` | ntfy priority (default: `4`, high) |
| `--mode <pam\|sshrc>` | hook style to install (default `pam`) |
| `--ignore <ip/cidr>` | repeatable; skip alerts from this address |
| `--binary <path>` | installed binary path (default `/usr/local/bin/sshnitch`) |
| `--config <path>` | config path (default `/etc/sshnitch/config.json`) |
| `--force` | overwrite an existing config |
| `--dry-run` | print the plan; write nothing |

`init` must run as root (it writes `/etc` and the PAM stack). `--dry-run` does
not.

### test

Sends a notification using the current config and exits non-zero on failure.
Useful for checking firewall rules and tokens.

```sh
sudo sshnitch test
sudo sshnitch test --user deploy --ip 0.0.0.0 --hostname web-01 --priority 4
```

### status

Shows the config (topic masked), whether the PAM and sshrc hooks are installed,
and the current privilege level.

## Configuration

`/etc/sshnitch/config.json`, mode `0600`:

```json
{
  "ntfy_url": "https://ntfy.sh/my-server-alerts-9f3k2x",
  "token": null,
  "attachment": "https://i.chzbgr.com/full/10644381184/h344590AF",
  "ignore_ips": ["127.0.0.1", "::1", "localhost", "10.0.0.0/8"],
  "ignore_users": [],
  "tags": "key,shield",
  "priority": 4,
  "timeout_seconds": 15
}
```

- `ntfy_url` is the full endpoint, server **and** topic.
- `attachment` is fetched server-side by ntfy via the `Attach` header. Set it
  to `null` for text-only alerts.
- `priority` is `1` (min) through `5` (max) and defaults to `4` (high).
  `3` is a normal notification; `5` is urgent and bypasses Android's Do Not
  Disturb, so it is a poor fit for every login. Use `"priority": null` to
  fall back to the server default.
- `ignore_ips` accepts exact addresses and CIDR blocks, IPv4 or IPv6.
- `timeout_seconds` arms a hard watchdog (`alarm(2)`) in the detached child so a
  wedged connection cannot leave a process behind.

The config path can be overridden for the hook with the `SSHNITCH_CONFIG`
environment variable, and for `test`/`status` with `--config`.

## PAM vs sshrc

PAM is the default and the recommended setup. `pam_exec.so` exports
`PAM_TYPE`, and `sshnitch` only alerts on `open_session` (logout events exit
silently and immediately).

If you cannot edit PAM, install the sshrc hook instead:

```sh
sudo sshnitch init --mode sshrc --topic ...
```

That appends `sshnitch hook >/dev/null 2>&1` to `/etc/ssh/sshrc`. The explicit
`hook` subcommand is deliberate: a bare `sshnitch` run inside an SSH shell must
not be mistaken for a login.

## Development

```sh
make            # list targets
make test
make fmt-check
make dist       # static x86_64 + aarch64 binaries and checksums in dist/
make install
```

Releases are cut from `main` with a clean tree:

```sh
make release            # bumps the patch, e.g. 0.1.0 -> 0.1.1
make release VERSION=0.2.0
```

That updates `build.zig.zon` and the `--version` string, runs the tests, commits
`chore(release): v0.1.1`, creates the annotated tag, and pushes both. Pushing
the tag is what starts the Release workflow; `make release-watch` follows it.
It refuses to run on a dirty tree, on another branch, or when the tag already
exists.

## Security notes

- The topic name is the secret. Use a long random one, and prefer a token for
  anything public-facing.
- Config is written atomically with mode `0600`.
- PAM files are replaced atomically, with a `*.sshnitch.bak` backup taken before
  the first change. A crash mid-write cannot leave a broken PAM stack.
- Header values are stripped of control characters before they reach HTTP, so a
  crafted username or hostname cannot inject headers.
- The hook always exits `0`; `session optional` then ignores it entirely.

## Uninstall

```sh
sudo sed -i '/sshnitch/d' /etc/pam.d/sshd
sudo rm -f /etc/sshnitch/config.json
sudo rm -f /usr/local/bin/sshnitch
```

Remove `/etc/ssh/sshrc`'s sshnitch line instead if you used sshrc mode.

## License

MIT. See [LICENSE](LICENSE).
