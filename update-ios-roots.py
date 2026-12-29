"""Builds roots/ios-*.pem for cert-check.ps1. Needs Python 3 and git. Run it only to refresh the lists.

Which roots each iOS version trusts comes from Apple's support pages (SHA-256 fingerprints); the
certificates themselves come from Apple's open source repository and are matched by fingerprint.
When Apple publishes a new trust store, change the page number of "latest".
"""
import base64, hashlib, html, pathlib, re, subprocess, sys, tempfile, time, urllib.error, urllib.request

PAGES = {
    "12": 103247, "13": 103243, "13.4": 103249, "14": 103248, "14.2": 103251, "15": 103252, "15.1": 103254,
    "16": 103100, "16.5": 102666, "17": 105116, "17.4": 121728, "18": 121672, "26": 126047, "latest": 149945,
}
CONSTRAINTS_PAGE = 103255
REPO = "https://github.com/apple-oss-distributions/security_certificates"
ROOTS = pathlib.Path(__file__).resolve().parent / "roots"


def page(number):
    request = urllib.request.Request(f"https://support.apple.com/en-us/{number}", headers={"User-Agent": "Mozilla/5.0"})
    for wait in (5, 15, 30, 0):
        try:
            with urllib.request.urlopen(request, timeout=40) as r:
                return r.read().decode("utf-8")
        except urllib.error.HTTPError as e:
            if e.code != 429 or not wait:
                raise
            time.sleep(wait)  # Apple limits quick repeated requests


def heading(text, title):
    m = re.search(r"<h[1-4][^>]*>(?:\s|<[^>]+>)*" + title, text)
    return m.start() if m else -1


def fingerprints(text):
    """Table cells and paragraphs that hold exactly one SHA-256 value."""
    found = set()
    for cell in re.split(r"(?i)</?(?:td|th|tr|p|div|li|br)\b[^>]*>", text):
        value = re.sub(r"[\s:\u00a0\u200b]", "", html.unescape(re.sub(r"<[^>]+>", "", cell)))
        if re.fullmatch(r"[0-9A-Fa-f]{64}", value):
            found.add(value.upper())
    return found


def certificates(folder):
    git = lambda *a, **k: subprocess.run(["git", "-C", folder, *a], check=True, stdout=subprocess.PIPE, **k).stdout
    subprocess.run(["git", "clone", "-q", "--filter=blob:none", "--no-checkout", REPO, folder], check=True)
    ids = set()
    for tag in git("tag").decode().split():
        number = re.search(r"-(\d+)", tag)
        if number and int(number.group(1)) >= 55093:  # iOS 12 / macOS 10.14 and later
            for line in git("ls-tree", "-r", tag, "--", "certificates/roots", "certificates/removed").decode().splitlines():
                ids.add(line.split()[2])
    wanted = "\n".join(sorted(ids)).encode() + b"\n"
    # One request for all files; otherwise git downloads them one by one, which takes minutes.
    git("-c", "fetch.negotiationAlgorithm=noop", "fetch", "-q", "origin", "--no-tags", "--no-write-fetch-head",
        "--filter=blob:none", "--stdin", input=wanted)
    data, pos, pool = git("cat-file", "--batch", input=wanted), 0, {}
    while pos < len(data):
        end = data.index(b"\n", pos)
        size = int(data[pos:end].split()[2])
        blob, pos = data[end + 1:end + 1 + size], end + size + 2
        pems = re.findall(rb"-----BEGIN CERTIFICATE-----(.+?)-----END", blob, re.S)
        for der in [base64.b64decode(p) for p in pems] or [blob]:
            pool[hashlib.sha256(der).hexdigest().upper()] = der
    return pool


def main():
    limits = page(CONSTRAINTS_PAGE)
    blocked = fingerprints(limits[heading(limits, "Blocked Certificates"):heading(limits, "Constrained Certificates")])
    no_tls = fingerprints(limits[heading(limits, "TLS constrained"):heading(limits, "S/MIME constrained")])
    if not blocked or not no_tls:
        sys.exit("Apple's constraints page has a new layout; nothing was changed")
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        pool = certificates(folder)
    result, problems = {}, []
    for version, number in PAGES.items():
        text = page(number)
        end = heading(text, "Always Ask certificates")  # after the trusted ones, older pages list untrusted ones too
        listed = fingerprints(text[:end] if end > 0 else text)
        if len(listed) < 100:
            sys.exit(f"iOS {version}: only {len(listed)} roots found on page {number}; nothing was changed")
        # Apple sends these limits to devices separately, so they apply to every version.
        usable = listed - blocked - no_tls
        missing = usable - pool.keys()
        problems += [f"iOS {version}: certificate file not found for {m}" for m in sorted(missing)]
        result[version] = [pool[f] for f in sorted(usable & pool.keys())]
        print(f"iOS {version}: {len(listed)} listed, {len(listed) - len(usable)} blocked or not for TLS, {len(result[version])} saved")
        time.sleep(2)
    ROOTS.mkdir(exist_ok=True)
    for version, certs in result.items():
        pem = "".join("-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(c).decode() + "-----END CERTIFICATE-----\n" for c in certs)
        (ROOTS / f"ios-{version}.pem").write_text(pem, encoding="ascii", newline="\n")
    print("\n".join(problems) or "All listed roots were found")


main()
