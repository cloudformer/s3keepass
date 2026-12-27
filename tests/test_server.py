"""The server Lambda, called in-process against the fake S3: auth, the web UI, the vault API, its guarantees."""
import base64
import hashlib
import json
import os
import re
import urllib.parse

import pytest

import lambda_function as lf

AUTH = "Basic " + base64.b64encode(b"admin:pw").decode()
KDBX = b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5" + b"ciphertext"   # the KDBX signature, then anything: the server never decrypts


def call(method, path, body=None, auth=AUTH, headers=None, query=None):
    """body: bytes = a vault file (sent base64, as a Function URL sends application/octet-stream)."""
    h = dict({"authorization": auth} if auth else {}, **(headers or {}))
    event = {"requestContext": {"http": {"method": method}}, "rawPath": path, "headers": h,
             "queryStringParameters": query}
    if isinstance(body, bytes):
        event.update(body=base64.b64encode(body).decode(), isBase64Encoded=True)
    resp = lf.lambda_handler(event, None)
    ctype = resp["headers"]["content-type"]
    if ctype.startswith("application/json"):
        return resp["statusCode"], json.loads(resp["body"]), resp["headers"]
    if resp.get("isBase64Encoded"):
        return resp["statusCode"], base64.b64decode(resp["body"]), resp["headers"]
    return resp["statusCode"], resp["body"], resp["headers"]


def vault(name):
    return "/api/vaults/" + urllib.parse.quote(name)   # a browser percent-encodes 库1


def vault_keys(fake):
    """The vault files in the bucket (log/ holds the access records, task 4)."""
    return {k for k in fake.versions if k.startswith("keepass/")}


def create(name, data=KDBX):
    status, out, _ = call("PUT", vault(name), data, headers={"if-none-match": "*"})
    assert status == 201, out
    return out["etag"]


# ---- the page ----

def test_ui_and_vendor_are_public_and_the_api_needs_auth(fake_s3):
    status, body, headers = call("GET", "/", auth=None)
    assert status == 200 and "<html" in body and "vault-core" in body
    for f in ("kdbxweb.min.js", "argon2-bundled.min.js"):
        status, js, headers = call("GET", "/vendor/" + f, auth=None)
        assert status == 200 and headers["content-type"].startswith("text/javascript") and len(js) > 10000
    assert call("GET", "/vendor/README.md", auth=None)[0] == 401          # only the .js files are served
    assert call("GET", "/api/vaults", auth=None)[0] == 401
    assert call("GET", "/api/vaults", auth="Basic " + base64.b64encode(b"admin:wrong").decode())[0] == 401
    assert call("GET", "/api/ping")[1]["ok"] is True


def test_me_is_the_signed_in_user(fake_s3):
    """http_auth: the identity is the HTTP Basic user (owner and access records use it)."""
    status, out, _ = call("GET", "/api/me")
    assert status == 200 and out["identity"] == "admin" and out["auth_method"] == "http"
    assert call("GET", "/api/me", auth=None)[0] == 401


# ---- cloudflare_auth: an RS256 JWT from Cloudflare Access, checked against the team's keys ----

TEAM, AUD = "myteam", "aud-of-the-app"


def _prime(bits, rng):
    def probable(n):
        d, r = n - 1, 0
        while d % 2 == 0:
            d, r = d // 2, r + 1
        for _ in range(20):
            x = pow(rng.randrange(2, n - 1), d, n)
            if x in (1, n - 1):
                continue
            for _ in range(r - 1):
                x = pow(x, 2, n)
                if x == n - 1:
                    break
            else:
                return False
        return True
    while True:
        n = rng.getrandbits(bits) | (1 << bits - 1) | 1
        if all(n % p for p in (3, 5, 7, 11, 13, 17, 19, 23)) and probable(n):
            return n


def rsa_key(seed):
    """A 1024-bit RSA key in pure Python (CI has no crypto library): (n, e, d)."""
    import random
    rng, e = random.Random(seed), 65537
    while True:
        p, q = _prime(512, rng), _prime(512, rng)
        phi = (p - 1) * (q - 1)
        if p != q and phi % e:
            return p * q, e, pow(e, -1, phi)


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def jwt(key, kid="k1", **claims):
    """RS256 (RSASSA-PKCS1-v1_5, SHA-256), the way Cloudflare Access signs."""
    import time
    n, e, d = key
    body = dict({"aud": [AUD], "iss": f"https://{TEAM}.cloudflareaccess.com", "email": "frank@example.com",
                 "exp": int(time.time()) + 600, "iat": int(time.time())}, **claims)
    signed = b64u(json.dumps({"alg": "RS256", "kid": kid}).encode()) + "." + b64u(json.dumps(body).encode())
    k = (n.bit_length() + 7) // 8
    t = bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(signed.encode()).digest()
    em = b"\x00\x01" + b"\xff" * (k - 3 - len(t)) + b"\x00" + t
    return signed + "." + b64u(pow(int.from_bytes(em, "big"), d, n).to_bytes(k, "big"))


KEY, OTHER = rsa_key(1), rsa_key(2)


@pytest.fixture
def cloudflare(monkeypatch):
    """cloudflare_auth on with the team's key KEY (kid k1); http_auth stays as the test sets it."""
    monkeypatch.setattr(lf, "CLOUDFLARE_AUTH", True)
    monkeypatch.setattr(lf, "CLOUDFLARE_TEAM", TEAM)
    monkeypatch.setattr(lf, "CLOUDFLARE_AUD", AUD)
    monkeypatch.setattr(lf, "_CF_KEYS", {"k1": KEY[:2]})
    monkeypatch.setattr(lf, "_CF_FETCHED", [9e18])   # no fetch: the keys above are the team's


def cf(token):
    return {"cf-access-jwt-assertion": token}


def test_cloudflare_jwt_signs_in_with_its_email(fake_s3, cloudflare):
    status, out, _ = call("GET", "/api/me", auth=None, headers=cf(jwt(KEY)))
    assert status == 200 and out == {"identity": "frank@example.com", "auth_method": "cloudflare", "ms": out["ms"]}


@pytest.mark.parametrize("token", [
    jwt(OTHER),                                          # signed by another key
    jwt(OTHER, kid="k9"),                                # a key the team does not have
    jwt(KEY, aud=["another-app"]),                       # another Access application
    jwt(KEY, iss="https://otherteam.cloudflareaccess.com"),
    jwt(KEY, exp=1),                                     # expired
    jwt(KEY, nbf=4102444800),                            # not valid yet (2100)
    jwt(KEY)[:-4] + "AAAA",                              # signature changed
    ".".join([jwt(KEY).split(".")[0], jwt(KEY, email="mallory@example.com").split(".")[1],
              jwt(KEY).split(".")[2]]),                  # claims changed after signing
    "not.a.jwt", "", "a.b",
])
def test_cloudflare_rejects_a_bad_jwt(fake_s3, cloudflare, monkeypatch, token):
    monkeypatch.setattr(lf, "HTTP_AUTH", False)
    assert call("GET", "/api/me", auth=None, headers=cf(token))[0] == 401


def test_cloudflare_rejects_alg_none(fake_s3, cloudflare, monkeypatch):
    """A token that claims no signature is never accepted."""
    monkeypatch.setattr(lf, "HTTP_AUTH", False)
    head, claims, _ = jwt(KEY).split(".")
    none = b64u(json.dumps({"alg": "none", "kid": "k1"}).encode()) + "." + claims + "."
    assert call("GET", "/api/me", auth=None, headers=cf(none))[0] == 401


def test_cloudflare_alone_guards_the_page_too(fake_s3, cloudflare, monkeypatch):
    """With http_auth off nothing is served without the JWT, the page included; a password does not help."""
    monkeypatch.setattr(lf, "HTTP_AUTH", False)
    for path in ("/", "/vendor/kdbxweb.min.js", "/api/ping", "/api/vaults"):
        status, out, _ = call("GET", path, auth=None)
        assert status == 401 and out["http_auth"] is False, path
    assert call("GET", "/api/vaults")[0] == 401                       # the Basic user is not a way in now
    assert call("GET", "/", auth=None, headers=cf(jwt(KEY)))[0] == 200
    assert call("GET", "/api/vaults", auth=None, headers=cf(jwt(KEY)))[0] == 200


def test_either_method_passes_when_both_are_on(fake_s3, cloudflare):
    assert call("GET", "/api/me", auth=None, headers=cf(jwt(KEY)))[1]["auth_method"] == "cloudflare"
    assert call("GET", "/api/me")[1]["auth_method"] == "http"
    status, out, _ = call("GET", "/api/me", auth=None, headers=cf(jwt(OTHER)))
    assert status == 401 and out["http_auth"] is True                 # the page then asks for the password
    assert call("GET", "/", auth=None)[0] == 200                       # http_auth on: the page is public


def test_unknown_kid_fetches_the_keys_at_most_once_a_minute(fake_s3, cloudflare, monkeypatch):
    """Cloudflare rotates its keys: a new kid fetches them again, but a flood of unknown kids fetches once."""
    import io
    fetched = []

    def urlopen(url, timeout):
        fetched.append(url)
        n, e, _ = OTHER
        doc = {"keys": [{"kty": "RSA", "kid": "k2", "n": b64u(n.to_bytes(128, "big")), "e": b64u(e.to_bytes(3, "big"))}]}
        return io.BytesIO(json.dumps(doc).encode())

    monkeypatch.setattr(lf.urllib.request, "urlopen", urlopen)
    monkeypatch.setattr(lf, "_CF_FETCHED", [0.0])
    monkeypatch.setattr(lf, "HTTP_AUTH", False)
    assert call("GET", "/api/me", auth=None, headers=cf(jwt(OTHER, kid="k2")))[0] == 200
    assert fetched == [f"https://{TEAM}.cloudflareaccess.com/cdn-cgi/access/certs"]
    for _ in range(3):
        assert call("GET", "/api/me", auth=None, headers=cf(jwt(OTHER, kid="k3")))[0] == 401
    assert len(fetched) == 1


def test_cloudflare_matches_a_real_crypto_library():
    """Our RS256 check against signatures made by the cryptography package (skipped where it is not installed)."""
    crypto = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.rsa")
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    key = crypto.generate_private_key(public_exponent=65537, key_size=2048)
    pub = key.public_key().public_numbers()
    msg = b"header.claims"
    sig = key.sign(msg, padding.PKCS1v15(), hashes.SHA256())
    assert lf._rs256_ok((pub.n, pub.e), msg, sig)
    assert not lf._rs256_ok((pub.n, pub.e), msg + b"x", sig)


@pytest.mark.parametrize("settings, problem", [
    ({"HTTP_AUTH": False, "CLOUDFLARE_AUTH": False}, "no sign-in method"),
    ({"USER": ""}, "http_auth is on without"),
    ({"PASSWORD": ""}, "http_auth is on without"),
    ({"CLOUDFLARE_AUTH": True, "CLOUDFLARE_TEAM": "", "CLOUDFLARE_AUD": AUD}, "cloudflare_auth is on without"),
    ({"CLOUDFLARE_AUTH": True, "CLOUDFLARE_TEAM": TEAM, "CLOUDFLARE_AUD": ""}, "cloudflare_auth is on without"),
    ({"CLOUDFLARE_AUTH": True, "CLOUDFLARE_TEAM": "evil.com/x", "CLOUDFLARE_AUD": AUD}, "cloudflare_auth is on without"),
])
def test_sign_in_that_cannot_work_fails_closed(fake_s3, monkeypatch, settings, problem):
    """A method on without its settings, or none on: every request is refused (503), never left open."""
    for k, v in settings.items():
        monkeypatch.setattr(lf, k, v)
    for path in ("/", "/api/ping", "/api/me", "/api/vaults"):
        status, out, _ = call("GET", path, auth=None)
        assert status == 503 and problem in out["error"], path


def test_csp_runs_only_this_pages_scripts():
    """A title from an uploaded vault cannot become script: inline scripts run only by hash, no unsafe-inline."""
    status, body, headers = call("GET", "/", auth=None)
    csp = headers["content-security-policy"]
    script_src = re.search(r"script-src ([^;]+)", csp).group(1)
    assert "'unsafe-inline'" not in script_src and "'unsafe-eval'" not in script_src
    inline = re.findall(r"<script>(.*?)</script>", body, re.S)
    assert len(inline) == 2
    for s in inline:
        assert "'sha256-%s'" % base64.b64encode(hashlib.sha256(s.encode()).digest()).decode() in script_src
    assert "connect-src 'self'" in csp and "frame-ancestors 'none'" in csp
    assert not re.search(r"<[^>]+\son[a-z]+=", body), "inline event handlers would be blocked by the CSP"


def test_vendored_libraries_match_their_pins():
    """client/s3keepass/server/vendor/README.md pins every vendored file by SHA-256."""
    vendor = os.path.join(os.path.dirname(lf.__file__), "vendor")
    with open(os.path.join(vendor, "README.md"), encoding="utf-8") as f:
        pins = dict(re.findall(r"^\| (\S+\.js) \|.*?\| `([0-9a-f]{64})` \|", f.read(), re.M))
    assert set(pins) == set(lf.VENDOR) == {"kdbxweb.min.js", "argon2-bundled.min.js"}
    for name, sha in pins.items():
        with open(os.path.join(vendor, name), "rb") as f:
            assert hashlib.sha256(f.read()).hexdigest() == sha, name


# ---- the vault API ----

def test_create_list_and_open_vaults(fake_s3):
    """Acceptance 2: 库1 and 库2 are listed; opening returns the same bytes and the ETag to save against."""
    etag = create("库1")
    create("库2", KDBX + b"2")
    status, out, _ = call("GET", "/api/vaults")
    assert status == 200 and [v["name"] for v in out["vaults"]] == ["库1", "库2"]
    assert out["vaults"][0]["etag"] == etag and out["vaults"][0]["size"] == len(KDBX)
    assert "S3 list" in out["backend"] and isinstance(out["ms"], float)
    status, data, headers = call("GET", vault("库1"))
    assert status == 200 and data == KDBX and headers["etag"] == etag
    assert headers["content-type"] == "application/octet-stream" and "S3 get" in headers["x-backend"]
    assert float(headers["x-server-ms"]) >= 0
    assert vault_keys(fake_s3) == {"keepass/库1.kdbx", "keepass/库2.kdbx"}   # task 4: log/ holds access records


def test_create_refuses_an_existing_name(fake_s3):
    create("库1")
    status, out, _ = call("PUT", vault("库1"), KDBX + b"other", headers={"if-none-match": "*"})
    assert status == 412 and "already exists" in out["error"]
    assert call("GET", vault("库1"))[1] == KDBX


def test_save_with_the_etag_it_read(fake_s3):
    etag = create("库1")
    status, out, _ = call("PUT", vault("库1"), KDBX + b"v2", headers={"if-match": etag})
    assert status == 200 and out["etag"] != etag and "If-Match" in out["backend"]
    assert call("GET", vault("库1"))[1] == KDBX + b"v2"


def test_stale_save_is_refused_never_overwritten(fake_s3):
    """Acceptance 4: two tabs open the same version; the first save wins, the second is refused with 412."""
    etag = create("库1")
    tab1 = call("PUT", vault("库1"), KDBX + b"tab 1", headers={"if-match": etag})
    tab2 = call("PUT", vault("库1"), KDBX + b"tab 2", headers={"if-match": etag})
    assert tab1[0] == 200
    assert tab2[0] == 409 and "changed elsewhere" in tab2[1]["error"] and "nothing was overwritten" in tab2[1]["error"]   # task 5: 409
    assert call("GET", vault("库1"))[1] == KDBX + b"tab 1"


def test_unconditional_save_is_refused(fake_s3):
    create("库1")
    status, out, _ = call("PUT", vault("库1"), KDBX + b"blind")
    assert status == 428 and "If-Match" in out["error"]
    assert call("GET", vault("库1"))[1] == KDBX
    assert call("PUT", vault("nope"), KDBX, headers={"if-match": '"x"'})[0] == 404


def test_saves_are_sse_kms_ciphertext(fake_s3):
    """Acceptance 5: only KeePass files are accepted, and every put asks for SSE-KMS."""
    create("库1")
    assert [c for c in fake_s3.calls if c["Key"].startswith("keepass/")][-1]["ServerSideEncryption"] == "AES256"   # task 11: SSE-S3 (was aws:kms)
    status, out, _ = call("PUT", vault("plain"), b'{"password": "hunter2"}', headers={"if-none-match": "*"})
    assert status == 400 and "not a KeePass file" in out["error"]
    assert call("PUT", vault("empty"), b"", headers={"if-none-match": "*"})[0] == 400
    assert call("PUT", vault("big"), KDBX + b"x" * lf.MAX_BYTES, headers={"if-none-match": "*"})[0] == 413
    assert vault_keys(fake_s3) == {"keepass/库1.kdbx"}   # task 4: log/ holds access records


@pytest.mark.parametrize("name,status", [
    ("库1", 201), ("Personal (old) v2.1", 201), ("a", 201),
    (".hidden", 400), (" lead", 400), ("trail ", 400), ("a%2Fb", 404), ("..", 400), ("x" * 65, 400), ("semi;colon", 400),
])
def test_vault_names(fake_s3, name, status):
    path = "/api/vaults/" + (name if "%" in name else urllib.parse.quote(name))
    assert call("PUT", path, KDBX, headers={"if-none-match": "*"})[0] == status


def test_versions_and_reading_an_old_one(fake_s3):
    etag = create("库1")
    for i in (2, 3):
        etag = call("PUT", vault("库1"), KDBX + b"v%d" % i, headers={"if-match": etag})[1]["etag"]
    status, out, _ = call("GET", vault("库1") + "/versions")
    assert status == 200 and len(out["versions"]) == 3
    assert [v["latest"] for v in out["versions"]] == [True, False, False]
    oldest = out["versions"][-1]["version_id"]
    status, data, headers = call("GET", vault("库1"), query={"version": oldest})
    assert status == 200 and data == KDBX and headers["x-version-id"] == oldest
    assert call("GET", vault("库1"), query={"version": "nope"})[0] == 404
    assert call("GET", vault("missing") + "/versions")[0] == 404


def test_older_versions_are_deleted_for_good_never_the_current_one(fake_s3):
    """After a master key change the older versions still open with the old key: one of them, or all, can go."""
    etag = create("库1")
    for i in (2, 3, 4):
        etag = call("PUT", vault("库1"), KDBX + b"v%d" % i, headers={"if-match": etag})[1]["etag"]
    ids = lambda: [v["version_id"] for v in call("GET", vault("库1") + "/versions")[1]["versions"]]   # noqa: E731
    current, second, third, oldest = ids()
    assert call("DELETE", vault("库1") + "/versions")[0] == 400                                       # which ones?
    assert call("DELETE", vault("库1") + "/versions", query={"version": oldest, "older": "1"})[0] == 400
    assert call("DELETE", vault("库1") + "/versions", query={"version": current})[0] == 400          # never the current one
    assert call("DELETE", vault("库1") + "/versions", query={"version": "nope"})[0] == 404
    assert call("DELETE", vault("missing") + "/versions", query={"older": "1"})[0] == 404
    assert ids() == [current, second, third, oldest]
    status, out, _ = call("DELETE", vault("库1") + "/versions", query={"version": oldest})
    assert status == 200 and out["deleted"] == 1 and ids() == [current, second, third]
    assert call("GET", vault("库1"), query={"version": oldest})[0] == 404                             # gone for good
    status, out, _ = call("DELETE", vault("库1") + "/versions", query={"older": "1"})
    assert status == 200 and out["deleted"] == 2 and ids() == [current]
    assert call("DELETE", vault("库1") + "/versions", query={"older": "1"})[1]["deleted"] == 0
    assert call("GET", vault("库1"))[1] == KDBX + b"v4"                                               # the vault is as it was
    records = [r for r in call("GET", "/api/audit", query={"path": "keepass/库1.kdbx", "limit": "50"})[1]["records"]
               if r["action"] == "delete-versions"]
    assert sorted(r["count"] for r in records) == [1, 2] and all(r["who"] == "admin" for r in records)


def test_deleting_versions_says_when_the_deployment_does_not_allow_it(fake_s3, monkeypatch):
    etag = create("库1")
    call("PUT", vault("库1"), KDBX + b"2", headers={"if-match": etag})
    monkeypatch.setattr(fake_s3, "delete_object", lambda **k: fake_s3._err("AccessDenied", "DeleteObject"))
    status, out, _ = call("DELETE", vault("库1") + "/versions", query={"older": "1"})
    assert status == 403 and "s3:DeleteObjectVersion" in out["error"]
    assert len(call("GET", vault("库1") + "/versions")[1]["versions"]) == 2


def test_delete_needs_the_current_etag_and_keeps_versions(fake_s3):
    etag = create("库1")
    assert call("DELETE", vault("库1"))[0] == 428
    assert call("DELETE", vault("库1"), headers={"if-match": '"stale"'})[0] == 412
    status, out, _ = call("DELETE", vault("库1"), headers={"if-match": etag})
    assert status == 200 and out["deleted"] == "库1"
    assert call("GET", "/api/vaults")[1]["vaults"] == []
    assert call("GET", vault("库1"))[0] == 404
    versions = call("GET", vault("库1") + "/versions")[1]["versions"]
    assert [v["deleted"] for v in versions] == [True, False]          # recoverable: the file is still a version
    assert call("DELETE", vault("库1"), headers={"if-match": etag})[0] == 404
    assert create("库1")                                              # the name is free again


def test_listing_ignores_other_keys(fake_s3):
    create("库1")
    fake_s3._add("keepass/sub/x.kdbx", body=KDBX, etag='"a"', deleted=False)
    fake_s3._add("keepass/notes.txt", body=b"x", etag='"b"', deleted=False)
    fake_s3._add("other/y.kdbx", body=KDBX, etag='"c"', deleted=False)
    assert [v["name"] for v in call("GET", "/api/vaults")[1]["vaults"]] == ["库1"]


def test_unknown_routes(fake_s3):
    assert call("GET", "/api/nope")[0] == 404
    assert call("POST", vault("库1"), KDBX)[0] == 404


# ---- the breach check: off by default; on, only a 5-digit prefix ever goes to Have I Been Pwned ----

def test_breach_check_is_off_by_default(fake_s3, monkeypatch):
    def no_request(*a, **k):
        raise AssertionError("off means no request leaves")
    monkeypatch.setattr(lf.urllib.request, "urlopen", no_request)
    status, out, _ = call("GET", "/api/hibp/5BAA6")
    assert status == 403 and "hibp_audit" in out["error"]
    assert call("GET", "/api/hibp/5BAA6", auth=None)[0] == 401
    assert "'__HIBP_AUDIT__' === '1'" not in call("GET", "/", auth=None)[1]   # the page is told, and told "off"
    assert "'0' === '1'" in call("GET", "/", auth=None)[1]


def test_breach_check_asks_for_the_prefix_and_nothing_else(fake_s3, monkeypatch):
    asked = []

    class Answer:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return b"1E4C9B93F3F0682250B6CF8331B7EE68FD8:42\r\n" + b"0" * 35 + b":0"

    def urlopen(req, timeout):
        asked.append((req.full_url, timeout))
        return Answer()

    monkeypatch.setattr(lf, "HIBP_AUDIT", True)
    monkeypatch.setattr(lf.urllib.request, "urlopen", urlopen)
    status, out, _ = call("GET", "/api/hibp/5baa6")
    assert status == 200 and out["prefix"] == "5BAA6" and out["range"].startswith("1E4C9B93F3F0682250B6CF8331B7EE68FD8:42")
    assert asked == [("https://api.pwnedpasswords.com/range/5BAA6", 8)]
    for path in ("/api/hibp/5BAA", "/api/hibp/5BAA61", "/api/hibp/5BAAG", "/api/hibp/5BAA6/x",
                 "/api/hibp/5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8"):   # a whole hash is never passed on
        assert call("GET", path)[0] == 404
    assert len(asked) == 1


def test_breach_check_says_when_hibp_does_not_answer(fake_s3, monkeypatch):
    def urlopen(req, timeout):
        raise OSError("timed out")
    monkeypatch.setattr(lf, "HIBP_AUDIT", True)
    monkeypatch.setattr(lf.urllib.request, "urlopen", urlopen)
    status, out, _ = call("GET", "/api/hibp/5BAA6")
    assert status == 502 and "Have I Been Pwned" in out["error"]


# ---- task 2: folders — keepass/ (top level) and keepass/<folder>/, names only, no rules ----

def file(folder, name):
    return "/api/files/" + urllib.parse.quote(folder, safe="") + "/" + urllib.parse.quote(name, safe="")


def test_files_in_any_folder(fake_s3):
    """A vault lives at the top level or in any folder. /api/vaults/<name> = the top level, as before."""
    assert call("PUT", file("shared", "team"), KDBX, headers={"if-none-match": "*"})[0] == 201
    assert call("PUT", file("bob@example.com", "bob1"), KDBX + b"b", headers={"if-none-match": "*"})[0] == 201
    mine = create("mine")
    assert vault_keys(fake_s3) == {"keepass/shared/team.kdbx", "keepass/bob@example.com/bob1.kdbx", "keepass/mine.kdbx"}
    status, data, headers = call("GET", vault("mine"))
    assert status == 200 and data == KDBX and headers["etag"] == mine
    assert call("GET", file("bob@example.com", "bob1"))[1] == KDBX + b"b"    # no per-person isolation yet
    etag = call("GET", file("shared", "team"))[2]["etag"]
    assert call("PUT", file("shared", "team"), KDBX + b"2", headers={"if-match": etag})[0] == 200
    assert call("DELETE", file("shared", "team"), headers={"if-match": call("GET", file("shared", "team"))[2]["etag"]})[0] == 200


@pytest.mark.parametrize("folder,name,status", [
    ("shared", "ok", 201), ("frank@example.com", "ok", 201), ("frank", "库1", 201),
    ("..", "x", 400), (".hidden", "x", 400), ("a b", "x", 400), ("shared", "..", 400), ("shared", ".x", 400),
    ("x" * 129, "x", 400),
])
def test_folder_and_name_rules(fake_s3, folder, name, status):
    """Only keepass/[<folder>/]<name>.kdbx: no '..', no hidden names, nothing outside keepass/."""
    assert call("PUT", file(folder, name), KDBX, headers={"if-none-match": "*"})[0] == status


def test_paths_cannot_escape_or_nest(fake_s3):
    for raw in ("/api/files/shared/a%2Fb", "/api/files/a%2F..%2Fb/x", "/api/files/shared", "/api/files//x",
                "/api/files/shared/x/versions/y"):
        assert call("PUT", raw, KDBX, headers={"if-none-match": "*"})[0] in (400, 404), raw
    assert not fake_s3.versions


def test_tree_lists_folders_and_files(fake_s3):
    """GET /api/tree: the top level first (even empty), then every folder that holds a vault, by name."""
    create("mine")
    call("PUT", file("bob@example.com", "b"), KDBX, headers={"if-none-match": "*"})
    fake_s3._add("keepass/shared/readme.txt", body=b"x", etag='"t"', deleted=False)      # not a vault: ignored
    fake_s3._add("keepass/x/deep/y.kdbx", body=KDBX, etag='"d"', deleted=False)          # deeper: ignored
    fake_s3._add("other/old.kdbx", body=KDBX, etag='"o"', deleted=False)                 # outside keepass/: ignored
    status, out, _ = call("GET", "/api/tree")
    assert status == 200 and out["me"] == "admin"
    assert [f["name"] for f in out["folders"]] == ["", "bob@example.com"]          # shared holds no vault: not listed
    assert [f["path"] for f in out["folders"]] == ["keepass/", "keepass/bob@example.com/"]
    mine = out["folders"][0]["files"][0]
    assert mine["name"] == "mine" and mine["path"] == "keepass/mine.kdbx" and mine["size"] == len(KDBX)
    assert mine["modified"] and mine["etag"]
    assert [f["name"] for f in out["folders"][1]["files"]] == ["b"]


# ---- the file list reads each vault's key derivation from its (unencrypted) header ----

def kdbx4_header(kind_hex, **numbers):
    """A KDBX 4 header with only what matters here: the cipher field, then the KDF dictionary."""
    import struct
    entries = bytes([0x42]) + struct.pack("<i", 5) + b"$UUID" + struct.pack("<i", 16) + bytes.fromhex(kind_hex)
    for name, (code, fmt, value) in numbers.items():
        entries += bytes([code]) + struct.pack("<i", len(name)) + name.encode() + struct.pack("<i", struct.calcsize(fmt)) + struct.pack(fmt, value)
    kdf = b"\x00\x01" + entries + b"\x00"
    field = lambda fid, data: bytes([fid]) + struct.pack("<I", len(data)) + data   # noqa: E731
    return (bytes.fromhex("03d9a29a67fb4bb5") + struct.pack("<HH", 1, 4) + field(2, bytes.fromhex("31c1f2e6bf714350be5805216afc5aff")) + field(11, kdf)
            + field(0, b"\r\n\r\n") + b"ciphertext" * 500)


ARGON2ID, ARGON2D, AES = "9e298b1956db4773b23dfc3ec6f0a1e6", "ef636ddf8c29444b91f7a9a403e30a0c", "c9d9f39a628a4460bf740d08c18a4fea"


def test_the_file_list_shows_each_vaults_key_derivation(fake_s3):
    import struct
    create("strong", kdbx4_header(ARGON2ID, M=(5, "<Q", 128 << 20), I=(5, "<Q", 14), P=(4, "<I", 2)))
    create("lighter", kdbx4_header(ARGON2D, M=(5, "<Q", 64 << 20), I=(5, "<Q", 10), P=(4, "<I", 2)))
    create("aes", kdbx4_header(AES, R=(5, "<Q", 60000)))
    create("old", bytes.fromhex("03d9a29a67fb4bb5") + struct.pack("<HH", 1, 3) + bytes([2]) + struct.pack("<H", 16) + bytes.fromhex("d6038a2b8b6f4cb5a524339a31dbb59a")
           + bytes([6]) + struct.pack("<H", 8) + struct.pack("<Q", 6000) + b"rest")
    create("unreadable")                       # the signature, then nothing a header holds
    files = {f["name"]: f["kdf"] for f in call("GET", "/api/tree")[1]["folders"][0]["files"]}
    assert files["strong"] == {"version": 4, "cipher": "AES-256", "kind": "Argon2id", "memory_mib": 128, "iterations": 14, "parallelism": 2}
    assert files["lighter"] == {"version": 4, "cipher": "AES-256", "kind": "Argon2d", "memory_mib": 64, "iterations": 10, "parallelism": 2}
    assert files["aes"] == {"version": 4, "cipher": "AES-256", "kind": "AES-KDF", "memory_mib": 0, "iterations": 60000, "parallelism": 1}
    assert files["old"] == {"version": 3, "cipher": "ChaCha20", "kind": "AES-KDF", "memory_mib": 0, "iterations": 6000, "parallelism": 1}
    assert files["unreadable"] is None


def test_the_header_is_all_the_file_list_reads(fake_s3, monkeypatch):
    create("big", kdbx4_header(ARGON2ID, M=(5, "<Q", 128 << 20), I=(5, "<Q", 14), P=(4, "<I", 2)))
    asked, get = [], fake_s3.get_object

    def spy(**kw):
        asked.append(kw.get("Range"))
        return get(**kw)
    monkeypatch.setattr(fake_s3, "get_object", spy)
    assert call("GET", "/api/tree")[1]["folders"][0]["files"][0]["owner"] == "admin"
    assert "bytes=0-4095" in asked


def test_a_vault_keeps_the_protection_level_it_was_saved_with(fake_s3):
    """X-Kdf-Level on a save is kept as the file's metadata, shown in the file list, kept by later saves and a move."""
    level = lambda: call("GET", "/api/tree")[1]["folders"][0]["files"][0]["level"]   # noqa: E731
    status, out, _ = call("PUT", vault("库1"), KDBX, headers={"if-none-match": "*", "x-kdf-level": "high"})
    assert status == 201 and level() == "high"
    etag = call("PUT", vault("库1"), KDBX + b"2", headers={"if-match": out["etag"]})[1]["etag"]      # a save that says nothing
    assert level() == "high" and fake_s3._current("keepass/库1.kdbx")["meta"]["owner"] == "admin"
    etag = call("PUT", vault("库1"), KDBX + b"3", headers={"if-match": etag, "x-kdf-level": "basic"})[1]["etag"]
    assert level() == "basic"
    assert call("PUT", vault("库1"), KDBX, headers={"if-match": etag, "x-kdf-level": "No Such/Level"})[0] == 400
    assert level() == "basic"
    create("plain")
    files = {f["name"]: f["level"] for f in call("GET", "/api/tree")[1]["folders"][0]["files"]}
    assert files == {"plain": "", "库1": "basic"}                                   # none chosen: the page reads it as standard


def test_the_template_names_its_protection_levels(fake_s3):
    levels = call("GET", "/api/template")[1]["template"]["kdf_levels"]
    assert {k: v["iterations"] for k, v in levels.items()} == {"basic": 9, "standard": 18, "high": 44}


# ---- task 3: owner = who created the vault (http_auth: the user; cloudflare_auth: the email) ----

def as_user(monkeypatch, user):
    monkeypatch.setattr(lf, "USER", user)
    monkeypatch.setattr(lf, "PASSWORD", "pw-" + user)
    return "Basic " + base64.b64encode(f"{user}:pw-{user}".encode()).decode()


def test_owner_is_who_created_it_and_a_save_keeps_it(fake_s3, monkeypatch):
    a = as_user(monkeypatch, "alice")
    status, out, _ = call("PUT", vault("库1"), KDBX, auth=a, headers={"if-none-match": "*"})
    assert status == 201
    assert fake_s3._current("keepass/库1.kdbx")["meta"]["owner"] == "alice"
    b = as_user(monkeypatch, "bob")
    status, out, _ = call("PUT", vault("库1"), KDBX + b"by bob", auth=b, headers={"if-match": out["etag"]})
    assert status == 200
    assert fake_s3._current("keepass/库1.kdbx")["meta"]["owner"] == "alice"      # bob saved, alice still owns it
    tree = call("GET", "/api/tree", auth=b)[1]
    assert tree["folders"][0]["files"][0]["owner"] == "alice"


def test_owner_survives_a_non_ascii_user(fake_s3, monkeypatch):
    """S3 metadata is ASCII only: a user name like 张三 is stored percent-encoded and shown as typed."""
    u = as_user(monkeypatch, "张三")
    call("PUT", file("shared", "team"), KDBX, auth=u, headers={"if-none-match": "*"})
    assert fake_s3._current("keepass/shared/team.kdbx")["meta"]["owner"].isascii()
    assert call("GET", "/api/tree", auth=u)[1]["folders"][1]["files"][0]["owner"] == "张三"   # folders: "", shared


# ---- task 4: access records — one small JSON per event under log/, newest first; also one CloudWatch line ----

def records(path, limit=None):
    status, out, _ = call("GET", "/api/audit", query=dict({"path": path}, **({"limit": str(limit)} if limit else {})))
    assert status == 200, out
    return out["records"]


def test_every_read_save_create_delete_is_recorded(fake_s3, capsys):
    etag = create("库1")
    call("GET", vault("库1"))
    etag2 = call("PUT", vault("库1"), KDBX + b"2", headers={"if-match": etag})[1]["etag"]
    call("DELETE", vault("库1"), headers={"if-match": etag2})
    recs = records("keepass/库1.kdbx")
    assert [r["action"] for r in recs] == ["delete", "save", "read", "create"]          # newest first
    assert all(r["who"] == "admin" and r["path"] == "keepass/库1.kdbx" and r["at"] for r in recs)
    assert recs[1]["etag"] == etag2 and recs[3]["etag"] == etag                          # the ETag after the save
    assert all(k.startswith("log/keepass/库1.kdbx/") and k.endswith(".json") for k in fake_s3.versions if k.startswith("log/"))
    lines = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.startswith("{")]
    assert [l["audit"]["action"] for l in lines] == ["create", "read", "save", "delete"]   # CloudWatch: one JSON line each


def test_unlock_result_is_self_reported_and_carries_no_secret(fake_s3):
    create("库1")
    assert call("POST", "/api/audit/unlock", json.dumps({"path": "keepass/库1.kdbx", "ok": False}).encode(),
                headers={"content-type": "application/json"})[0] == 200
    assert call("POST", "/api/audit/unlock", json.dumps({"path": "keepass/库1.kdbx", "ok": True}).encode())[0] == 200
    for bad in ({"path": "keepass/库1.kdbx", "ok": True, "password": "x"},         # anything but path and ok: refused
                {"path": "keepass/库1.kdbx", "ok": "yes"}, {"path": "../etc/passwd", "ok": True}, {"ok": True}):
        assert call("POST", "/api/audit/unlock", json.dumps(bad).encode())[0] == 400, bad
    recs = records("keepass/库1.kdbx")
    assert [(r["action"], r.get("ok")) for r in recs[:2]] == [("unlock", True), ("unlock", False)]
    assert recs[0]["self_reported"] is True


def test_records_newest_first_with_a_limit_and_the_tree_shows_the_last_unlock(fake_s3):
    create("库1")
    for ok in (True, False, True):
        call("POST", "/api/audit/unlock", json.dumps({"path": "keepass/库1.kdbx", "ok": ok}).encode())
    assert len(records("keepass/库1.kdbx", limit=2)) == 2
    assert call("GET", "/api/audit", query={"path": "../x", "limit": "2"})[0] == 400
    last = call("GET", "/api/tree")[1]["folders"][0]["files"][0]["last_unlock"]
    assert last["ok"] is True and last["who"] == "admin" and last["at"]


def test_a_failing_log_never_blocks_the_vault(fake_s3, monkeypatch):
    real_put = fake_s3.put_object
    def put(**kw):
        if kw["Key"].startswith("log/"):
            raise RuntimeError("log bucket down")
        return real_put(**kw)
    monkeypatch.setattr(fake_s3, "put_object", put)
    assert create("库1")                                          # the save itself succeeds
    assert call("GET", vault("库1"))[0] == 200


# ---- task 5: stale save = 409, upload into a folder never overwrites, at most 4.5 MB ----

def test_upload_into_a_folder_never_overwrites(fake_s3):
    up = lambda body: call("PUT", file("team", "imported"), body, headers={"if-none-match": "*"}, query={"action": "upload"})
    assert up(KDBX)[0] == 201
    status, out, _ = up(KDBX + b"other")
    assert status == 412 and "already exists" in out["error"]
    assert call("GET", file("team", "imported"))[1] == KDBX
    assert records("keepass/team/imported.kdbx")[-1]["action"] == "upload"


def test_size_limit_is_4_5_mb(fake_s3):
    assert lf.MAX_BYTES == 4_718_592                                # 4.5 MiB: a Function URL request is 6 MB, base64 included
    assert call("PUT", vault("at-limit"), KDBX + b"x" * (lf.MAX_BYTES - len(KDBX)), headers={"if-none-match": "*"})[0] == 201
    status, out, _ = call("PUT", vault("over"), KDBX + b"x" * (lf.MAX_BYTES - len(KDBX) + 1), headers={"if-none-match": "*"})
    assert status == 413 and "4.5 MB" in out["error"]


# ---- the new-vault template: base_template.json in the package, the deployment's custom template on top ----

BASE = {"kdf": {"memory_mib": 128, "parallelism": 2, "unlock_ms": 2000},
        "kdf_levels": {"basic": {"iterations": 9}, "standard": {"iterations": 18}, "high": {"iterations": 44}}, "cipher": "aes256", "groups": [], "fields": [],
        "history_max_items": 0, "recycle_bin": False}


def test_without_a_custom_template_the_base_one_is_served(fake_s3):
    """No config/custom_template.json: base_template.json, the safe defaults shipped in the package."""
    with open(os.path.join(os.path.dirname(lf.__file__), "base_template.json"), encoding="utf-8") as f:
        assert json.load(f) == BASE
    status, out, _ = call("GET", "/api/template")
    assert status == 200 and out["template"] == BASE and out["source"] == "base"


def test_a_custom_template_overrides_field_by_field(fake_s3):
    """Only the fields the deployment sets change; kdf is merged one level down (unlock_ms alone keeps the memory)."""
    fake_s3.put_object(Bucket="b", Key="config/custom_template.json",
                       Body=json.dumps({"kdf": {"unlock_ms": 3000}, "recycle_bin": True}).encode())
    status, out, _ = call("GET", "/api/template")
    assert status == 200 and out["source"] == "base+s3:config/custom_template.json"
    assert out["template"] == dict(BASE, kdf={"memory_mib": 128, "parallelism": 2, "unlock_ms": 3000}, recycle_bin=True)


def test_a_custom_template_changes_and_adds_protection_levels(fake_s3):
    """kdf_levels is merged by name: the levels the deployment sets change or are added, the others stay."""
    fake_s3.put_object(Bucket="b", Key="config/custom_template.json",
                       Body=json.dumps({"kdf_levels": {"standard": {"iterations": 24}, "paranoid": {"iterations": 100}}}).encode())
    assert call("GET", "/api/template")[1]["template"]["kdf_levels"] == {
        "basic": {"iterations": 9}, "standard": {"iterations": 24}, "high": {"iterations": 44}, "paranoid": {"iterations": 100}}


def test_a_broken_custom_template_says_what_to_do(fake_s3):
    fake_s3.put_object(Bucket="b", Key="config/custom_template.json", Body=b"{not json")
    status, out, _ = call("GET", "/api/template")
    assert status == 500 and "custom_template" in out["error"]


# ---- move a vault file to another folder (S3 has no rename: write the copy, then delete the original) ----

def move(path, etag, folder, auth=AUTH):
    return call("POST", "/api/move", json.dumps({"path": path, "etag": etag, "folder": folder}).encode(), auth=auth)


def test_move_a_vault_to_another_folder(fake_s3, monkeypatch):
    a = as_user(monkeypatch, "alice")
    etag = call("PUT", vault("库1"), KDBX, auth=a, headers={"if-none-match": "*"})[1]["etag"]
    status, out, _ = move("keepass/库1.kdbx", etag, "team", auth=a)
    assert status == 200 and out["path"] == "keepass/team/库1.kdbx"
    assert call("GET", vault("库1"), auth=a)[0] == 404                                   # gone from the top level
    assert call("GET", file("team", "库1"), auth=a)[1] == KDBX                           # same bytes in team/
    assert fake_s3._current("keepass/team/库1.kdbx")["meta"]["owner"] == "alice"         # the owner moves along
    recs = call("GET", "/api/audit", auth=a, query={"path": "keepass/team/库1.kdbx"})[1]["records"]
    assert [r["from"] for r in recs if r["action"] == "move"] == ["keepass/库1.kdbx"]   # newest is the read just above
    status, out, _ = move("keepass/team/库1.kdbx", out["etag"], "", auth=a)              # and back to the top level
    assert status == 200 and out["path"] == "keepass/库1.kdbx"


def test_move_never_overwrites_and_never_loses(fake_s3):
    e1 = create("库1")
    call("PUT", file("team", "库1"), KDBX + b"other", headers={"if-none-match": "*"})
    status, out, _ = move("keepass/库1.kdbx", e1, "team")
    assert status == 412 and "already" in out["error"]
    assert call("GET", vault("库1"))[1] == KDBX and call("GET", file("team", "库1"))[1] == KDBX + b"other"
    assert move("keepass/库1.kdbx", '"stale"', "x")[0] == 412                             # changed since it was listed
    assert move("keepass/库1.kdbx", e1, "")[0] == 400                                    # already there
    assert move("keepass/库1.kdbx", e1, "../x")[0] == 400
    assert move("keepass/nope.kdbx", e1, "x")[0] == 404
