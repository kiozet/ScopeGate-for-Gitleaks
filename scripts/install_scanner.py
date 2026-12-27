"""Install the verified Linux x86-64 scanner and its license in .tools."""
import argparse
import hashlib
import io
from pathlib import Path
import platform
import tarfile
import tempfile
from urllib.request import urlopen

from gitleaks_exceptions.scanner import PINNED_VERSION

SHA256 = "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"
URL = (
    f"https://github.com/gitleaks/gitleaks/releases/download/v{PINNED_VERSION}/"
    f"gitleaks_{PINNED_VERSION}_linux_x64.tar.gz"
)


def install(destination: Path, archive: bytes) -> None:
    if hashlib.sha256(archive).hexdigest() != SHA256:
        raise SystemExit("Gitleaks archive checksum mismatch")
    destination.mkdir(exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as bundle:
        with tempfile.TemporaryDirectory(dir=destination) as directory:
            for name, filename, mode in (
                ("LICENSE", "GITLEAKS-LICENSE", 0o644),
                ("gitleaks", "gitleaks", 0o755),
            ):
                path = Path(directory) / filename
                with bundle.extractfile(name) as stream:
                    path.write_bytes(stream.read())
                path.chmod(mode)
                path.replace(destination / filename)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, help="use a previously downloaded archive")
    args = parser.parse_args()
    if (platform.system(), platform.machine()) != ("Linux", "x86_64"):
        parser.error("only Linux x86-64 is supported")
    if args.archive:
        data = args.archive.read_bytes()
    else:
        with urlopen(URL, timeout=90) as response:
            data = response.read()
    install(Path(__file__).resolve().parents[1] / ".tools", data)
