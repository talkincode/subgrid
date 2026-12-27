"""Offline release workflow exercise with disposable signing keys and pinned fixtures."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile


def exercise(archive, project, version, commit, target, digest, tool, dest, source):
    def call(*cmd, ok=True):
        result = subprocess.run(
            cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=20
        )
        if (result.returncode == 0) != ok:
            raise RuntimeError(
                f"unexpected result from {cmd[0]}: {result.stderr.decode()[:160]}"
            )

    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        for name in ("signer", "other"):
            call("openssl", "genpkey", "-algorithm", "ED25519", "-out", d / name)
            call(
                "openssl",
                "pkey",
                "-in",
                d / name,
                "-pubout",
                "-out",
                d / (name + ".pub"),
            )
        path = d / archive.name
        shutil.copyfile(archive, path)
        coordinates = [
            "--project",
            project,
            "--version",
            version,
            "--commit",
            commit,
            "--target",
            target,
        ]
        sign = [
            tool,
            "sign",
            "--key",
            d / "signer",
            "--source",
            source,
            "--approved-sha256",
            digest,
            *coordinates,
            path,
        ]
        verify = [
            tool,
            "verify",
            "--key",
            d / "signer.pub",
            "--stage",
            dest,
            *coordinates,
            path,
        ]
        call(*verify, ok=False)
        (d / "signer").chmod(0o644)
        call(*sign, ok=False)
        (d / "signer").chmod(0o600)
        for field, wrong in [(digest, "0" * 64), (commit, "0" * 40)]:
            call(*[wrong if arg == field else arg for arg in sign], ok=False)
        call(*sign)
        call(*sign, ok=False)
        call(
            *[d / "other.pub" if arg == d / "signer.pub" else arg for arg in verify],
            ok=False,
        )
        for field, wrong in [
            (target, "test-wrong"),
            (version, "v0.0.0"),
            (commit, "0" * 40),
        ]:
            call(*[wrong if arg == field else arg for arg in verify], ok=False)
        sidecar = path.with_name(path.name + ".signed.json")
        original = sidecar.read_bytes()
        wrong = json.loads(original)
        wrong["signature"] = ("A" if wrong["signature"][0] != "A" else "B") + wrong[
            "signature"
        ][1:]
        sidecar.write_text(
            json.dumps(wrong, sort_keys=True, separators=(",", ":")) + "\n"
        )
        call(*verify, ok=False)
        sidecar.write_bytes(original)
        with path.open("ab") as out:
            out.write(b"changed")
        call(*verify, ok=False)
        assert not (dest / path.name).exists()
        shutil.copyfile(archive, path)
        call(*verify)
        call(*verify, ok=False)
        assert hashlib.sha256((dest / path.name).read_bytes()).hexdigest() == digest
    print(
        "PASS",
        project,
        "signature, trusted key, coordinates, content, failure isolation and recovery",
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("enable assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archives", type=Path)
    parser.add_argument("--subgrid", type=Path, default=Path.cwd())
    parser.add_argument("--subnetra", type=Path, required=True)
    parser.add_argument("destination", type=Path)
    parser.add_argument(
        "--tool",
        type=Path,
        default=Path(__file__).resolve().parents[2] / "deploy/security/subgrid-release",
    )
    a = parser.parse_args()
    a.destination.mkdir(mode=0o700)
    for project, version, commit, target, digest in [
        (
            "subgrid",
            "v0.3.0",
            "f3d63f3b2c2f2a4949b02f83da6fc20aa1870c48",
            "aarch64-unknown-linux-musl",
            "928e3968f59e199c80358f020acfaa9e900838154b2d06d4dabbd508e80e49a1",
        ),
        (
            "subnetra",
            "v0.11.3",
            "27ee34ea25de386cd57c8c1283d0d5a2a348a778",
            "linux-arm64-hub128",
            "7602a146eb04416cb483b4eab8de40c97ad8c06d473ecdf84c36f5f5ee26eab1",
        ),
    ]:
        exercise(
            a.archives / f"{project}-{version}-{target}.tar.gz",
            project,
            version,
            commit,
            target,
            digest,
            a.tool,
            a.destination,
            getattr(a, project),
        )
