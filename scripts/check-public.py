"""Check the Git index for material unsuitable for the public repository."""

from collections import Counter
import fnmatch
import os
import re
import shutil
import subprocess
import sys

BLOCKED = """
.env .env.* .netrc .npmrc .pypirc id_rsa id_ed25519 *.db *.db-* *.sqlite*
*.key *.psk *.token *.csr *.der *.crt *.cer *.pem *.p12 *.pfx *.pcap*
*.jks *.keystore *.sublink *.rsc local.properties subgrid.toml config.json
""".split()

RULES = {
    "PEM material": rb"-----BEGIN [ A-Z0-9-]*(?:PRIVATE KEY|CERTIFICATE)-----",
    "local user path": rb"/(?:Users|home)/[\w.-]+/|[a-z]:\\Users\\[\w.-]+\\",
    "internal URL": (
        rb"(?:https?|ssh|wss?)://(?:[^/\s@]+@)?"
        rb"(?:[\w.-]+\.(?:internal|lan|corp|local)|"
        rb"(?:10|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.[\d.]+)"
        rb"(?=[:/?#\s\"'\x60)]|$)"
    ),
    "literal credential": (
        rb"""\b(?:psk|master[_-]?key|password|token|api[_-]?key|secret)["']?\s*[:=]\s*"""
        rb"""["']?[a-z0-9+/_=.~-]{16,}"""
    ),
    "bearer credential": rb"\bbearer\s+[a-z0-9+/_=.~-]{16,}",
}


def git(*args):
    return subprocess.check_output(["git", *args])


def main():
    if not shutil.which("gitleaks"):
        sys.exit("Install Gitleaks before committing. See CONTRIBUTING.md.")
    failed = False
    changes = git("diff", "--cached", "--raw", "--no-abbrev", "--no-renames",
                  "--diff-filter=d", "-z").split(b"\0")
    for header, raw_path in zip(changes[::2], changes[1::2]):
        path = os.fsdecode(raw_path)
        name = os.path.basename(path).lower()
        if (path.lower().startswith(("data/", ".dev-local/", ".cargo/config"))
                or any(fnmatch.fnmatchcase(name, pattern) for pattern in BLOCKED)):
            print(f"{path!r}: private file type", file=sys.stderr)
            failed = True
            continue
        old_mode, mode, old_oid, oid, _ = header[1:].split()
        if mode == b"160000":
            continue
        blob = git("cat-file", "blob", oid)
        if blob.startswith(b"SQLite format 3\0"):
            print(f"{path!r}: SQLite database", file=sys.stderr)
            failed = True
        # Do not block edits to files containing unchanged synthetic examples.
        old = b"" if old_mode in (b"000000", b"160000") else git("cat-file", "blob", old_oid)
        for reason, pattern in RULES.items():
            regex = re.compile(pattern, re.I | re.M)
            previous = Counter(regex.findall(old))
            for match in regex.finditer(blob):
                if previous[match[0]]:
                    previous[match[0]] -= 1
                    continue
                line = blob.count(b"\n", 0, match.start()) + 1
                print(f"{path!r}:{line}: {reason}", file=sys.stderr)
                failed = True
                break
    result = subprocess.run([
        "gitleaks", "git", "--pre-commit", "--staged", "--redact=100",
        "--no-banner", "--ignore-gitleaks-allow",
    ])
    if failed or result.returncode:
        sys.exit("Public commit blocked. Review, sanitize and re-stage the changes.")


if __name__ == "__main__":
    main()
