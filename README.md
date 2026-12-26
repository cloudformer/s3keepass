# s3keepass — your KeePass vaults on S3, opened in a web UI

> A password manager you own: every vault is a standard **KeePass file (`.kdbx`)** in **your S3 bucket**, opened
> in a **web UI** served by a Lambda Function URL. Decryption happens in your browser; the server only ever
> moves ciphertext. ≈ $0 when idle, and KeePassXC still opens the same file.

[中文](README.zh.md) · [security](SECURITY.md) · [local KeePass apps](https://cloudformer.github.io/s3keepass/compat.html) · [compatibility report](tests/compat/REPORT.md) · [tasks](tests/compat/TASKS.md) · [changelog](CHANGELOG.md)

![the console](docs/console.svg)

![architecture](docs/architecture.svg)

## The switch

| | Before | s3keepass |
|---|---|---|
| Open your passwords | start KeePassXC, find the file (Dropbox / iCloud / USB stick) | open one URL, in any browser |
| Where the file lives | a synced folder, or the vendor's cloud (1Password, Bitwarden, LastPass) | your S3 bucket: `keepass/<vault>.kdbx`, as many vaults as you like |
| File format | `.kdbx` (KeePass) / proprietary (hosted managers) | `.kdbx` KDBX 4 — KeePassXC and mobile KeePass apps open it as is |
| Who can decrypt | you (KeePass) / you, through the vendor's client | you: the master password never leaves the browser |
| Two devices save at once | sync conflict copies (`… (conflicted copy).kdbx`) | the second save is refused (S3 `If-Match`), nothing overwritten |
| History | whatever the sync service keeps | every save is an S3 version; restore one from the UI |
| Cost | $0 + a sync service / $3–8 per user per month | ≈ $0 when idle (Lambda + S3 requests, a few KB stored) |

The UI works like KeePassXC's window: the vault list is a folder → unlock with the master password → group tree
on the left, entries in the middle, the entry's details on the right. Copy user name / password (the clipboard
is cleared after 30 s), reveal, add / edit / delete entries and groups (deleted items go to the recycle bin),
password generator, change the master key (password + optional key file), create a vault, upload an existing `.kdbx`, download one, lock
(also after 5 minutes idle). Keyboard: ⌘F search, ⌘B copy user, ⌘C copy password, ⌘L lock, ↑/↓, Enter, Del.

## How it works

One Lambda behind a Function URL serves the page (`index.html`, no build step, no external request) and a small
API over one S3 prefix: list `keepass/*.kdbx`, get a file, save it **only if it is still the version you opened**
(`PUT` with `If-Match: <ETag>`; a new vault with `If-None-Match: *`), list and fetch older versions, delete.
The browser decrypts and encrypts with **kdbxweb** (KeeWeb's KDBX library) and **argon2-browser** (the Argon2
reference code as WASM), vendored and pinned in [client/s3keepass/server/vendor/](client/s3keepass/server/vendor/README.md) — no
hand-written crypto. New vaults are KDBX 4, AES-256, Argon2id 128 MiB × 2 (its passes tuned so one unlock takes about 2 s on the device that creates the vault). The master key is the password plus an
optional **key file**, as in KeePass: a KeePassXC `.keyx` / `.key`, one the UI generates, or any file — picked in
the browser for each unlock and never uploaded.

The bucket is private, TLS-only, versioned (the newest `keep_versions` old versions per vault are kept), and
encrypted at rest with SSE-KMS under the AWS-managed `aws/s3` key. The UI sits behind HTTP Basic (user /
password from your variable file); each vault then needs its own master password.

## Quick start

### 1. Deploy once

```bash
cp terraform/example.json terraform/real-s3keepass.json     # set aws_profile and http_auth (or cloudflare_auth)
terraform -chdir=terraform init
terraform -chdir=terraform apply -var-file=real-s3keepass.json
terraform -chdir=terraform output                      # console_url, bucket
```

`terraform/` calls the published module,
[`cloudformer/infra/aws//modules/s3keepass`](https://github.com/cloudformer/terraform-aws-infra/tree/main/modules/s3keepass)
on the Terraform Registry, which deploys a released `s3keepass` from PyPI; nothing is built from this repository,
and the module's README lists every variable (`custom_template`: the new-vault settings, field by field).

`terraform -chdir=terraform destroy -var-file=real-s3keepass.json` removes everything, but stops at a bucket that
still holds vaults: download what you want to keep, set `"force_destroy": true`, `apply` (the bucket takes the
setting from the state), then `destroy`.

### 2. Open the URL

Open `console_url`, sign in with the `http_auth` username / password (through Cloudflare Access: already signed in), create a vault (or upload a `.kdbx` from KeePassXC), and
bookmark the page. On a new device: the same URL, nothing to install. Offline or without the URL: download the
`.kdbx` and open it in KeePassXC.

## Compatibility

Which local KeePass apps (Windows, Mac, iPhone, Android) open a downloaded vault, and from which version:
[cloudformer.github.io/s3keepass/compat.html](https://cloudformer.github.io/s3keepass/compat.html) (EN / CN), read
from the "Local KeePass apps" section of [client/README.md](client/README.md), the page on PyPI.

[tests/compat/REPORT.md](tests/compat/REPORT.md) is regenerated by every test run. The reference is **KeePassXC's
`keepassxc-cli` in Docker**: every vault file s3keepass writes must open in keepassxc-cli with the same groups and
entries, and every file keepassxc-cli writes must open in s3keepass. The s3keepass side is the UI's own crypto
code (`index.html`'s `vault-core` block and the vendored libraries) run headless in Node; each file is read by
both sides and the readings must match.

| Status | Meaning |
|---|---|
| ✅ verified | identical to KeePassXC; safe to rely on |
| ❌ gap | known difference; the note names the task in [TASKS.md](tests/compat/TASKS.md) that closes it |
| ⚪ quirk | documented difference we deliberately keep |
| ⛔ unsupported | refused cleanly — never half-opened |

```bash
python3 -m pytest tests -q                 # leaves Docker alone: live if the keepassxc container runs, else those tests are skipped
python3 -m pytest tests -q --docker up     # builds/starts it, waits until healthy, tests; keeps it running
python3 -m pytest tests -q --docker run    # the same, then stops it if all passed (on a failure it keeps running)
python3 -m pytest tests -q --docker down   # the same, then stops it whatever the result
```

## Guarantees

| | How |
|---|---|
| **Confidentiality** | the master password and decrypted entries exist only in the browser tab; the Lambda and S3 see KDBX ciphertext (and S3 adds SSE-KMS). A strict Content-Security-Policy runs only this page's scripts, so text inside a vault can never run as code. Pinned by `test_server.py` and `tests/compat/`. One opt-in exception, off by default: with `hibp_audit` on, **Check breaches** sends the first 5 hex digits of each password's SHA-1 through the Lambda to Have I Been Pwned (k-anonymity; hundreds of leaked hashes share them) and matches in the browser (`test_breach_check_*`) |
| **No lost update** | a save is `PUT If-Match <the ETag this tab opened>`; if another tab or device saved first the save is refused (412), the UI says so and offers your copy as a download. Unconditional saves are refused (428). `test_stale_save_is_refused_never_overwritten` |
| **Durability** | a save returns only after S3 stored it (11 nines); every save is a new object version, so a bad save or a delete is undone from the Versions dialog |
| **Portability** | a vault is a standard KDBX 4 file; download it and KeePassXC opens it (`tests/compat/`) |
| **Availability** | Lambda and S3 are regional, multi-AZ services: no instance to fail, no maintenance window |

## Protection levels

What one guess at a vault's master password costs. Each vault has a level, chosen when it is created and changed
inside it (🛡 Protection); the file list shows a dot (the file against its level) and how long an unlock takes on the
device in use.

| Level | Key derivation | Unlock on an Apple M4 |
|---|---|---|
| `basic` | Argon2id · 128 MiB · 9 rounds | about 1.2 s |
| `standard` (default) | Argon2id · 128 MiB · 18 rounds | about 2.4 s |
| `high` | Argon2id · 128 MiB · 44 rounds | about 6 s |

The rounds are fixed, so a vault costs the same to guess whichever device made it; a slower device only takes
longer to unlock it. The times were measured once, in the page's own Argon2 (WebAssembly), on an M4; an attacker's
hardware is their own. A deployment changes the rounds or adds levels in Terraform:

```hcl
custom_template = { kdf_levels = { standard = { iterations = 24 }, paranoid = { iterations = 100 } } }
```

Vaults below their level then show amber and are brought up from 🛡 Protection: encrypted again with the same master
key, opened and compared, then uploaded.

## Who this is for

One person or a family who wants KeePass's model (your file, your password, no vendor) without carrying the file
around, and who already has an AWS account. Not for: teams that need sharing, per-user permissions or audit
(use a team password manager), hardware-key unlock (YubiKey challenge-response), or browser autofill (0.1.0
copies to the clipboard). Leaving is a download: see [MIGRATION.md](MIGRATION.md).

## Repository layout

```
client/           the pip package s3keepass (PyPI); the command line comes in 0.2.0
  s3keepass/server/   the service, deployed from PyPI: lambda_function.py (vault API), index.html (the UI),
                      vendor/ (kdbxweb, argon2), base_template.json (what a new vault starts with)
terraform/        deployment: calls the Registry module (S3 bucket, Lambda + Function URL, IAM)
tests/            regression suite (fake S3); tests/compat/ vs KeePassXC, REPORT.md, TASKS.md
```

## Releasing

The Lambda ships in the pip package (PyPI); the Terraform module that deploys it is
[`cloudformer/infra/aws//modules/s3keepass`](https://github.com/cloudformer/terraform-aws-infra/tree/main/modules/s3keepass)
(Registry). CI runs the whole suite on every push (with the keepassxc container). A release, in this order (each
step only after the one before succeeded):

1. **Test**: start Docker, then `python3 -m pytest tests -q --docker run` (expected: all passed, KeePassXC support
   100%); for a UI change, look at it in a browser too.
2. **Publish the package**: bump the version (`client/pyproject.toml`, `client/s3keepass/__init__.py`), CHANGELOG,
   commit, push, then `git tag vX.Y.Z && git push --tags`: CI tests, builds and publishes `s3keepass` X.Y.Z to
   PyPI (a few minutes; the tag must equal the version). Check https://pypi.org/simple/s3keepass/ — the JSON API
   behind `pip index versions` can lag behind it.
3. **Deploy it**: uncomment `s3keepass_version = "X.Y.Z"` in `terraform/main.tf`, then `terraform -chdir=terraform
   plan` (expected: only the Lambda's code changes) and `apply`.
4. **Make it the module's default** (when other deployments should get it without setting `s3keepass_version`): in
   [terraform-aws-infra](https://github.com/cloudformer/terraform-aws-infra) set the default `s3keepass_version` in
   `modules/s3keepass/variables.tf`, commit, push, `make test` (mock tests, no AWS), then
   `AWS_PROFILE=dev make release PROJECT=s3keepass VERSION=vA.B.C`
   (mock tests, a real deploy + smoke test + destroy, then the tag; the Registry publishes it). Back here:
   `version = "A.B.C"` in `terraform/main.tf`, comment out `s3keepass_version` again,
   `terraform -chdir=terraform init -upgrade`, then `plan` (expected: No changes).

---

Part of **[IdleFree](https://cloudformer.github.io/)** — AWS services and self-hosted apps rebuilt to cost ≈ $0 when
idle. MIT.
