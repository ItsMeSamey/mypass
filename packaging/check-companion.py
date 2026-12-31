"""Check the native host and extension as staged for the Linux package."""
import base64
import hashlib
import json
import os
from pathlib import Path
import sys
import stat


def require(condition, message):
    if not condition:
        raise SystemExit(message)


root = Path(sys.argv[1]).resolve(strict=True)
browser = Path(__file__).resolve().parents[1] / "browser"


def protected(path):
    # Before fakeroot the staging owner may be the build user. In an
    # installed tree only root may own any component below the prefix.
    owners = {0} if root == Path("/") else {0, os.geteuid()}
    current = root
    for part in path.relative_to(root).parts:
        current /= part
        meta = current.lstat()
        require(not stat.S_ISLNK(meta.st_mode) and meta.st_uid in owners
                and not (meta.st_mode & 0o022), f"Unsafe companion path: {current}")
        require(stat.S_ISREG(meta.st_mode) if current == path else stat.S_ISDIR(meta.st_mode),
                f"Unexpected companion file type: {current}")


source = browser / "companion"
staged = root / "usr/share/mypass/companion"
protected(staged / "manifest.json")
files = {p.name for p in source.iterdir() if p.is_file()}
require({p.name for p in staged.iterdir()} == files, "Companion assets differ")
for name in sorted(files):
    path = staged / name
    protected(path)
    require(not path.is_symlink() and path.read_bytes() == (source / name).read_bytes(),
            f"Unexpected companion asset: {name}")

manifest = json.loads((staged / "manifest.json").read_bytes())
digest = hashlib.sha256(base64.b64decode(manifest["key"], validate=True)).hexdigest()
extension_id = digest[:32].translate(str.maketrans("0123456789abcdef", "abcdefghijklmnop"))
require(extension_id == "oheopgkmpamjmcmembcoineijcmpblhc", "Unexpected companion ID")
require(manifest["manifest_version"] == 3 and "nativeMessaging" in manifest["permissions"],
        "Missing Chromium native messaging support")
host = root / "usr/bin/mypass"
protected(host)
require(host.is_file() and not host.is_symlink() and os.access(host, os.X_OK),
        "Missing unified MyPass executable")
for directory in ("chromium", "opt/chrome", "brave"):
    name = "dev.itsmesamey.mypass"
    filename = name + ".json"
    path = root / "etc" / directory / "native-messaging-hosts" / filename
    protected(path)
    require(not path.is_symlink() and path.read_bytes() == (browser / "native" / filename).read_bytes(),
            f"Unexpected host manifest for {directory}")
    config = json.loads(path.read_bytes())
    require(config["name"] == name and config["type"] == "stdio" and
            config["path"] == "/usr/bin/mypass" and
            config["allowed_origins"] == [f"chrome-extension://{extension_id}/"],
            f"Native host mismatch for {directory}")
print(f"Verified {len(files)} companion files and three native host manifests")
