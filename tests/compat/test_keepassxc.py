"""s3keepass vaults vs KeePassXC: the compatibility matrix (the reference is keepassxc-cli in Docker).

One test = one feature; docstring "Category | Feature | note". The list only grows. Every file one side writes
is read by both sides (keepassxc-cli export / the web UI's vault code in Node) and the readings must be equal.

    python3 -m pytest tests -q                 # Docker left alone: live if the keepassxc container runs, else skipped
    python3 -m pytest tests -q --docker up     # build/start it, wait until healthy, test, keep running
    python3 -m pytest tests -q --docker run    # ... stop if all passed
    python3 -m pytest tests -q --docker down   # ... always stop
"""
import base64
import json
import os
import time
import pytest

from kdbx_sides import Refused, _exec, expected

PW = "correct horse 电池 staple"
NEW_BIN = {"name": "Recycle Bin"}   # a vault s3keepass creates has an empty recycle bin from the start, as in KeePass

TREE = {
    "groups": [
        {"name": "工作", "groups": [
            {"name": "Cloud", "entries": [
                {"title": "aws", "username": "frank", "password": "p@ss 中文 ✓ \"quoted\" <xml>&", "url": "https://aws.amazon.com",
                 "notes": "line 1\nline 2\n\nline 4", "tags": ["cloud", "prod"],
                 "custom": [{"name": "MFA secret", "value": "JBSWY3DP" + "EHPK3PXP", "protected": True},
                            {"name": "account", "value": "123456789012", "protected": False}]}]}],
         "entries": [{"title": "github", "username": "fz", "password": "gh-xyz", "url": "https://github.com"}]},
        {"name": "库2 (家)", "entries": [{"title": "wifi", "password": "  spaces kept  "}]},
    ],
    "entries": [{"title": "root entry", "username": "me@example.com", "password": ""}],
}


def test_vault_created_in_s3keepass_opens_in_keepassxc(kx, ours, box):
    """Data | a vault s3keepass creates opens in KeePassXC with the same groups and entries | nested groups, Unicode, multi-line notes, tags, protected attributes"""
    f = box.box("库1.kdbx")
    ours.create(f, PW, TREE)
    assert kx.tree(f, PW) == ours.tree(f, PW) == expected(TREE, "库1", NEW_BIN)


def test_vault_created_in_keepassxc_opens_in_s3keepass(kx, ours, box):
    """Data | a vault KeePassXC creates opens in s3keepass | KeePassXC's defaults (Argon2d, 1 s key derivation)"""
    f = box.box("kx.kdbx")
    kx.create(f, PW)
    kx.mkdir(f, PW, "工作")
    kx.mkdir(f, PW, "工作/Cloud")
    kx.add(f, PW, "工作/Cloud/aws", username="frank", url="https://aws.amazon.com", notes="line 1\nline 2", entry_password="p@ss 中文 ✓")
    kx.add(f, PW, "root entry", username="me@example.com")
    theirs = kx.tree(f, PW)
    assert ours.tree(f, PW) == theirs
    aws = theirs["groups"][0]["groups"][0]["entries"][0]
    assert (aws["username"], aws["password"], aws["notes"]) == ("frank", "p@ss 中文 ✓", "line 1\nline 2")


def test_edits_in_s3keepass_are_seen_by_keepassxc(kx, ours, box):
    """Data | add / edit / delete / rename in s3keepass, read by KeePassXC | on a KeePassXC-made file; an edit keeps the previous version in the entry's history; delete = recycle bin"""
    f, out = box.box("kx.kdbx"), box.box("edited.kdbx")
    kx.create(f, PW, decryption_time=200)
    kx.mkdir(f, PW, "Old")
    kx.add(f, PW, "Old/mail", username="a", entry_password="1")
    kx.add(f, PW, "gone", username="b")
    ours.edit(f, PW, [
        ["addGroup", "新组"],
        ["addEntry", "新组", {"title": "n1", "username": "u", "password": "pw", "url": "https://n1.example", "notes": "", "tags": ["x"], "custom": []}],
        ["editEntry", "Old/mail", {"username": "a2", "password": "2"}],
        ["renameGroup", "Old", "Mail"],
        ["removeEntry", "gone"],
    ], out)
    theirs = kx.tree(out, PW)
    assert ours.tree(out, PW) == theirs
    mail = next(g for g in theirs["groups"] if g["name"] == "Mail")["entries"][0]
    assert (mail["username"], mail["password"], mail["history"]) == ("a2", "2", 1)
    assert [g["name"] for g in theirs["groups"]] == ["Mail", "新组"]
    assert [e["title"] for e in theirs["entries"]] == []
    assert [e["title"] for e in theirs["recycleBin"]["entries"]] == ["gone"]


def test_edits_in_keepassxc_are_seen_by_s3keepass(kx, ours, box):
    """Data | add / edit / delete in KeePassXC, read by s3keepass | on an s3keepass-made file"""
    f = box.box("库1.kdbx")
    ours.create(f, PW, TREE)
    kx.mkdir(f, PW, "From KeePassXC")
    kx.add(f, PW, "From KeePassXC/new", username="kx", entry_password="kx-pw")
    kx.edit(f, PW, "工作/github", "-u", "fz-renamed")
    kx.rm(f, PW, "root entry")
    mine = ours.tree(f, PW)
    assert mine == kx.tree(f, PW)
    assert mine["recycleBin"]["entries"][0]["title"] == "root entry"
    github = next(g for g in mine["groups"] if g["name"] == "工作")["entries"][0]
    assert github["username"] == "fz-renamed" and github["history"] == 1


def test_entries_moved_in_s3keepass(kx, ours, box):
    """Data | move entries to another group (several at once) in s3keepass | KeePassXC finds them there, nowhere else, unchanged"""
    f, out = box.box("库1.kdbx"), box.box("out.kdbx")
    ours.create(f, PW, TREE)
    ours.edit(f, PW, [["moveEntries", ["工作/github", "root entry"], "库2 (家)"]], out)
    theirs = kx.tree(out, PW)
    assert ours.tree(out, PW) == theirs
    home = next(g for g in theirs["groups"] if g["name"] == "库2 (家)")
    assert sorted(e["title"] for e in home["entries"]) == ["github", "root entry", "wifi"]
    assert theirs["entries"] == [] and next(g for g in theirs["groups"] if g["name"] == "工作")["entries"] == []
    assert next(e for e in home["entries"] if e["title"] == "github")["password"] == "gh-xyz"


def test_group_moved_in_s3keepass(kx, ours, box):
    """Data | move a whole group under another group in s3keepass | KeePassXC finds it there with its entries, gone from where it was"""
    f, out = box.box("库1.kdbx"), box.box("out.kdbx")
    ours.create(f, PW, TREE)
    ours.edit(f, PW, [["moveGroup", "工作", "库2 (家)"]], out)
    theirs = kx.tree(out, PW)
    assert ours.tree(out, PW) == theirs
    assert all(g["name"] != "工作" for g in theirs["groups"])
    home = next(g for g in theirs["groups"] if g["name"] == "库2 (家)")
    work = next(g for g in home["groups"] if g["name"] == "工作")
    assert next(e for e in work["entries"] if e["title"] == "github")["password"] == "gh-xyz"


def test_totp_codes_follow_rfc_6238(ours):
    """Data | TOTP codes follow RFC 6238 | the standard's test vectors: SHA-1, SHA-256, SHA-512, 8 digits"""
    def uri(seed, alg):
        secret = base64.b32encode(seed.encode()).decode().rstrip("=")
        return f"otpauth://totp/rfc:6238?secret={secret}&digits=8&algorithm={alg}"
    seeds = {"SHA1": "12345678901234567890", "SHA256": "12345678901234567890123456789012",
             "SHA512": "1234567890" * 6 + "1234"}
    vectors = {59: ("94287082", "46119246", "90693936"), 1111111109: ("07081804", "68084774", "25091201"),
               20000000000: ("65353130", "77737706", "47863826")}
    for t, codes in vectors.items():
        assert tuple(ours.node("code", uri(seeds[a], a), str(t))["code"] for a in seeds) == codes


def test_totp_set_in_s3keepass_matches_keepassxc(kx, ours, box):
    """Data | TOTP set in s3keepass (the secret key pasted): KeePassXC shows the same code | attribute otp, an otpauth://totp/ URI as KeePassXC writes it"""
    f = box.box("库1.kdbx")
    uri = ours.node("otpuri", "jbsw y3dp ehpk 3pxp", "aws", "frank")["uri"]
    assert uri.startswith("otpauth://totp/aws:frank?secret=" + "JBSWY3DP" + "EHPK3PXP&")
    ours.create(f, PW, {"entries": [{"title": "aws", "username": "frank", "password": "x",
                                     "custom": [{"name": "otp", "value": uri, "protected": True}]}]})
    while int(time.time()) % 30 > 24:   # not across a 30 s boundary between the two readings
        time.sleep(1)
    t = int(time.time())
    theirs = kx.cli("show", "-q", "-t", f, "aws", stdin=PW + "\n").strip()
    assert theirs == ours.node("totp", f, PW, "aws", str(t))["code"]


def test_clean_up_clears_history_and_the_recycle_bin(kx, ours, box):
    """Data | Clean up in s3keepass: every entry's history and the recycle bin emptied | KeePassXC finds no history, an empty bin, the rest unchanged"""
    f, out = box.box("库1.kdbx"), box.box("out.kdbx")
    ours.create(f, PW, TREE)
    ours.edit(f, PW, [["editEntry", "工作/github", {"password": "v2"}], ["editEntry", "工作/github", {"password": "v3"}],
                      ["removeEntry", "库2 (家)/wifi"], ["clearHistory"]], out)
    theirs = kx.tree(out, PW)
    assert ours.tree(out, PW) == theirs

    def entries(g):
        return g["entries"] + [e for x in g["groups"] for e in entries(x)]
    assert all(e["history"] == 0 for e in entries(theirs))
    assert not theirs["recycleBin"] or not entries(theirs["recycleBin"])
    github = next(e for e in entries(theirs) if e["title"] == "github")
    assert github["password"] == "v3"                                   # the current value is kept


def test_groups_deleted_in_s3keepass_go_to_the_recycle_bin(kx, ours, box):
    """Data | delete a group in s3keepass | KeePassXC finds it, with its entries, in the recycle bin"""
    f, out = box.box("库1.kdbx"), box.box("out.kdbx")
    ours.create(f, PW, TREE)
    ours.edit(f, PW, [["removeGroup", "库2 (家)"]], out)
    theirs = kx.tree(out, PW)
    assert ours.tree(out, PW) == theirs
    assert [g["name"] for g in theirs["recycleBin"]["groups"]] == ["库2 (家)"]
    assert theirs["recycleBin"]["groups"][0]["entries"][0]["password"] == "  spaces kept  "


def test_attachments_survive_an_edit_in_s3keepass(kx, ours, box):
    """Data | attachments added in KeePassXC survive an edit in s3keepass | the UI shows them, KeePassXC opens them"""
    f, out = box.box("kx.kdbx"), box.box("out.kdbx")
    kx.create(f, PW, decryption_time=200)
    kx.add(f, PW, "server", username="root")
    with open(box.host("key.pem"), "w", encoding="utf-8") as fh:
        fh.write("-----BEGIN KEY-----\nabc 中文\n-----END KEY-----\n")
    kx.attachment_import(f, PW, "server", "key.pem", box.box("key.pem"))
    ours.edit(f, PW, [["editEntry", "server", {"username": "admin"}]], out)
    assert kx.attachment_export(out, PW, "server", "key.pem") == "-----BEGIN KEY-----\nabc 中文\n-----END KEY-----\n"
    assert kx.tree(out, PW)["entries"][0]["username"] == "admin"


def test_master_password_change(kx, ours, box):
    """Data | change the master password in s3keepass | KeePassXC opens the file with the new one only"""
    f, out = box.box("库1.kdbx"), box.box("out.kdbx")
    ours.create(f, PW, TREE)
    ours.edit(f, PW, [["setMasterKey", "new 新 password", None]], out)
    assert kx.tree(out, "new 新 password") == expected(TREE, "库1", NEW_BIN)
    with pytest.raises(Refused):
        kx.tree(out, PW)


def test_wrong_master_password_is_refused(kx, ours, box):
    """Errors | a wrong master password opens nothing | on both sides, for files from either side"""
    mine, theirs = box.box("mine.kdbx"), box.box("theirs.kdbx")
    ours.create(mine, PW, TREE)
    kx.create(theirs, PW, decryption_time=200)
    for f in (mine, theirs):
        for side in (kx, ours):
            with pytest.raises(Refused):
                side.tree(f, PW + "x")


def test_new_vault_format(kx, ours, box):
    """Metadata | new vaults: KDBX 4, AES-256, Argon2id 128 MiB, passes tuned to >= 1.5 s | against brute force (Frank, 2026-11-11: was a fixed 64 MiB x 8)"""
    f = box.box("库1.kdbx")
    ours.create(f, PW, {})
    info = ours.info(f, PW)
    assert {k: info[k] for k in ("version", "cipher", "kdf", "memory")} == {
        "version": 4, "cipher": "Aes", "kdf": "Argon2id", "memory": 128 * 1024 * 1024}
    assert info["iterations"] >= 4
    t0 = time.monotonic()
    ours.info(f, PW)                                           # opening = one full Argon2id run, on the device that made it
    assert time.monotonic() - t0 >= 1.5, "opening a new vault must take at least 1.5 s"
    info = kx.info(f, PW)
    assert "Argon2id" in info and "AES" in info, info


def test_new_vault_from_the_template(kx, ours, box):
    """Metadata | a new vault follows the template (base_template.json) | groups, no entry history, no recycle bin, its KDF memory; KeePassXC reads it so"""
    with open(os.path.join(os.path.dirname(__file__), "..", "..", "client", "s3keepass", "server", "base_template.json"), encoding="utf-8") as fh:
        template = dict(json.load(fh), groups=["Email", "Finance"], fields=["PIN"])
    f, out = box.box("库1.kdbx"), box.box("out.kdbx")
    ours.create(f, PW, {}, template=template)
    assert kx.meta(f, PW) == {"history_max_items": 0, "recycle_bin": False}
    theirs = kx.tree(f, PW)
    assert [g["name"] for g in theirs["groups"]] == ["Email", "Finance"] and theirs["recycleBin"] is None
    assert ours.info(f, PW)["memory"] == template["kdf"]["memory_mib"] * 1024 * 1024
    ours.edit(f, PW, [["addEntry", "Email", {"title": "m", "username": "u", "password": "p", "url": "", "notes": "",
                                             "tags": [], "custom": []}],
                      ["editEntry", "Email/m", {"password": "p2"}], ["removeEntry", "Email/m"]], out)
    after = kx.tree(out, PW)                                   # no history kept, and a delete is final (no bin)
    assert after["recycleBin"] is None and all(not g["entries"] for g in after["groups"])


def test_key_file_vault_from_keepassxc_opens_in_s3keepass(kx, ours, box):
    """Data | password + key file: a KeePassXC vault opens in s3keepass | the .keyx KeePassXC generates; without it, refused"""
    f, key = box.box("kx.kdbx"), box.box("kx.keyx")
    kx.create(f, PW, key_file=key, decryption_time=200)
    kx.mkdir(f, PW, "工作", key)
    assert ours.tree(f, PW, key) == kx.tree(f, PW, key)
    with pytest.raises(Refused):
        ours.tree(f, PW)


def test_key_file_vault_from_s3keepass_opens_in_keepassxc(kx, ours, box):
    """Data | password + key file: an s3keepass vault opens in KeePassXC | the .keyx the UI's "New" button makes; without it, refused"""
    f, key = box.box("库1.kdbx"), box.box("库1.keyx")
    ours.new_key_file(key)
    ours.create(f, PW, TREE, key)
    assert kx.tree(f, PW, key) == ours.tree(f, PW, key) == expected(TREE, "库1", NEW_BIN)
    with pytest.raises(Refused):
        kx.tree(f, PW)


@pytest.mark.parametrize("name,content", [
    ("photo.jpg", bytes(range(256)) * 40),
    ("drawing.svg", '<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"><circle r="4"/></svg>'.encode()),
], ids=["photo", "svg"])
def test_any_file_as_key_file(kx, ours, box, name, content):
    """Data | any file as the key file (a photo, an .svg …) | counted by its SHA-256 on both sides, as KeePassXC does"""
    f, key = box.box("库1.kdbx"), box.box(name)
    with open(box.host(name), "wb") as fh:
        fh.write(content)
    ours.create(f, PW, TREE, key)
    assert kx.tree(f, PW, key) == expected(TREE, "库1", NEW_BIN)


def test_add_and_remove_key_file(kx, ours, box):
    """Data | change the master key: add a key file in s3keepass, remove it again; add one in KeePassXC | each change seen by the other side"""
    f, with_key, without = box.box("库1.kdbx"), box.box("with.kdbx"), box.box("without.kdbx")
    key = box.box("new.keyx")
    ours.new_key_file(key)
    ours.create(f, PW, TREE)
    ours.edit(f, PW, [["setMasterKey", PW, key]], with_key)
    assert kx.tree(with_key, PW, key) == expected(TREE, "库1", NEW_BIN)
    with pytest.raises(Refused):
        kx.tree(with_key, PW)
    ours.edit(with_key, PW, [["setMasterKey", PW, None]], without, key=key)
    assert kx.tree(without, PW) == expected(TREE, "库1", NEW_BIN)
    kx_key = box.box("kx.keyx")
    kx.add_key_file(without, PW, kx_key)
    assert ours.tree(without, PW, kx_key) == expected(TREE, "库1", NEW_BIN)
    with pytest.raises(Refused):
        ours.tree(without, PW)


# ---- the key derivation: a vault weaker than the template is brought to it ("Apply the template"), and stays a file
# KeePassXC opens with the same master key ----

HARDEN = {"kdf": {"memory_mib": 128, "parallelism": 2, "unlock_ms": 300}}   # the base template's memory; a short unlock keeps the tests quick


def header_kdf(kx, f):
    """What the server's file list reads: the key derivation in the file's first bytes, without the password.
    Read inside the container: keepassxc-cli writes its files for its own user only (a CI runner cannot open them)."""
    import lambda_function
    code, out, err = _exec(kx.container, ["sh", "-c", 'head -c 4096 "$1" | base64 -w0', "sh", f])
    assert code == 0, err
    return lambda_function._kdf(base64.b64decode(out))


def test_keepassxc_vault_brought_to_the_template(kx, ours, box):
    """Security | a KeePassXC vault with a lighter key derivation is brought to the template in s3keepass, and KeePassXC still opens it | same master password, same content; Argon2id at the template's memory; the server reads the change from the file's header"""
    f, out = box.box("kx.kdbx"), box.box("strong.kdbx")
    kx.create(f, PW, decryption_time=200)
    kx.mkdir(f, PW, "工作")
    kx.add(f, PW, "工作/aws", username="frank", url="https://aws.amazon.com", notes="line 1\nline 2", entry_password="p@ss 中文 ✓")
    before, was = kx.tree(f, PW), ours.info(f, PW)
    assert was["level"] != "good" and header_kdf(kx, box.box("kx.kdbx")) == was["kdf_info"]
    ours.edit(f, PW, [["hardenKdf", HARDEN]], out)
    assert kx.tree(out, PW) == ours.tree(out, PW) == before
    now = ours.info(out, PW)
    assert now["level"] == "good" and now["kdf"] == "Argon2id" and now["memory"] == 128 * 1024 * 1024 and now["iterations"] >= 4
    assert header_kdf(kx, box.box("strong.kdbx")) == now["kdf_info"]
    with pytest.raises(Refused):
        kx.tree(out, "not the password")


def test_key_file_vault_brought_to_the_template(kx, ours, box):
    """Security | the same with password + key file | the key file still opens it, and is still needed"""
    f, key, out = box.box("kx.kdbx"), box.box("kx.keyx"), box.box("strong.kdbx")
    kx.create(f, PW, key_file=key, decryption_time=200)
    kx.mkdir(f, PW, "工作", key)
    before = kx.tree(f, PW, key)
    ours.edit(f, PW, [["hardenKdf", HARDEN]], out, key=key)
    assert kx.tree(out, PW, key) == ours.tree(out, PW, key) == before
    assert header_kdf(kx, box.box("strong.kdbx"))["kind"] == "Argon2id" and header_kdf(kx, box.box("strong.kdbx"))["memory_mib"] == 128
    with pytest.raises(Refused):
        kx.tree(out, PW)


@pytest.mark.parametrize("weak,version", [("aesKdf", 4), ("kdbx3", 3)])
def test_weak_vault_brought_to_the_template(kx, ours, box, weak, version):
    """Security | a vault with AES-KDF, or in the old KDBX 3 format, is brought to the template | it becomes KDBX 4 with Argon2id; KeePassXC reads the same content before and after"""
    f, old, out = box.box("库1.kdbx"), box.box("weak.kdbx"), box.box("strong.kdbx")
    ours.create(f, PW, TREE)
    ours.edit(f, PW, [[weak]], old)
    before, was = kx.tree(old, PW), header_kdf(kx, box.box("weak.kdbx"))
    assert ours.info(old, PW)["level"] == "bad" and (was["kind"], was["version"]) == ("AES-KDF", version)
    ours.edit(old, PW, [["hardenKdf", HARDEN]], out)
    assert kx.tree(out, PW) == ours.tree(out, PW) == before
    now = ours.info(out, PW)
    assert now["level"] == "good" and now["version"] == 4 and now["kdf"] == "Argon2id"
    assert header_kdf(kx, box.box("strong.kdbx")) == now["kdf_info"]


def test_protection_levels(kx, ours, box):
    """Security | a vault is created at one of the template's protection levels and moved to another | basic (9 passes) → high (44): the passes are the level's on any device, same memory, same content, KeePassXC opens both"""
    with open(os.path.join(os.path.dirname(__file__), "..", "..", "client", "s3keepass", "server", "base_template.json"), encoding="utf-8") as fh:
        template = json.load(fh)
    assert sorted(template["kdf_levels"]) == ["basic", "high", "standard"]
    f, out = box.box("库1.kdbx"), box.box("high.kdbx")
    ours.create(f, PW, TREE, template=template, level="basic")
    basic, before = ours.info(f, PW, template, "basic"), kx.tree(f, PW)
    ours.edit(f, PW, [["protect", template, "high"]], out)
    high = ours.info(out, PW, template, "high")
    assert kx.tree(out, PW) == ours.tree(out, PW) == before
    assert basic["level"] == high["level"] == "good" and basic["memory"] == high["memory"] == 128 * 1024 * 1024
    assert (basic["iterations"], high["iterations"]) == (9, 44)
    assert ours.info(f, PW, template, "high")["level"] == "warn"          # a basic vault is below the high level
