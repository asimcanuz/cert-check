"""Builds roots/android-*.pem for cert-check.ps1. Needs Python 3 and git. Run it only to refresh the lists.

The roots come from the first release of each Android version in AOSP, from Android 7 on. New Android
versions are found automatically. Android 14 and later can also get newer roots through Google Play
system updates; those are not included here.
"""
import pathlib, re, subprocess, sys, tempfile

REPO = "https://android.googlesource.com/platform/system/ca-certificates"
ROOTS = pathlib.Path(__file__).resolve().parent / "roots"
FIRST_VERSION = 7


def main():
    result = {}
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        git = lambda *a, **k: subprocess.run(["git", "-C", folder, *a], check=True, stdout=subprocess.PIPE, **k).stdout
        subprocess.run(["git", "clone", "-q", "--bare", "--filter=blob:none", REPO, folder], check=True)

        files = {}  # version -> ids of its certificate files
        for tag in git("tag").decode().split():
            m = re.fullmatch(r"android-(\d+)\.0\.0_r1", tag)
            if m and int(m.group(1)) >= FIRST_VERSION:
                files[int(m.group(1))] = [line.split()[2] for line in git("ls-tree", f"{tag}:files").decode().splitlines()]

        wanted = "\n".join(sorted({i for ids in files.values() for i in ids})).encode() + b"\n"
        # One request for all files; otherwise git downloads them one by one, which takes minutes.
        git("-c", "fetch.negotiationAlgorithm=noop", "fetch", "-q", "origin", "--no-tags", "--no-write-fetch-head",
            "--filter=blob:none", "--stdin", input=wanted)
        data, pos, blobs = git("cat-file", "--batch", input=wanted), 0, {}
        while pos < len(data):
            end = data.index(b"\n", pos)
            name, _, size = data[pos:end].decode().split()
            blobs[name], pos = data[end + 1:end + 1 + int(size)], end + int(size) + 2

    for version, ids in sorted(files.items()):
        pems = [p.decode() for i in ids for p in
                re.findall(rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", blobs[i], re.S)]
        if len(pems) < 100:
            sys.exit(f"Android {version}: only {len(pems)} roots found; nothing was changed")
        result[version] = pems
    if not result:
        sys.exit("No Android versions found; nothing was changed")

    ROOTS.mkdir(exist_ok=True)
    for version, pems in result.items():
        (ROOTS / f"android-{version}.pem").write_text("\n".join(pems) + "\n", encoding="ascii", newline="\n")
        print(f"Android {version}: {len(pems)} saved")


main()
