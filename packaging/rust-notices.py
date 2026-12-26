#!/usr/bin/env python3
"""Install notices for the actual Cargo normal/build graph, not test crates."""
import gzip
import json
from pathlib import Path
import re
import sys


def collect(metadata, cargo_home, sysroot, destination):
    metadata, cargo_home, sysroot, destination = map(Path, (metadata, cargo_home, sysroot, destination))
    cargo_home = cargo_home.resolve(strict=True)
    graph = json.loads(metadata.read_text())
    packages = {p["id"]: p for p in graph["packages"]}
    nodes = {n["id"]: n for n in graph["resolve"]["nodes"]}
    roots = [p["id"] for p in packages.values() if p["name"] == "mypass-core" and p["source"] is None]
    if len(roots) != 1:
        raise ValueError("Expected one MyPass core")
    seen, pending = set(), roots[:]
    while pending:
        i = pending.pop()
        if i in seen:
            continue
        seen.add(i)
        pending.extend(d["pkg"] for d in nodes[i]["deps"]
                       if any(k["kind"] in (None, "build") for k in d["dep_kinds"]))

    # Only the resolved public crate directories, not unrelated caches.
    # Use a fresh package-local destination and preserve license filenames.
    destination.mkdir(mode=0o755, exist_ok=False)
    for i in sorted(seen - set(roots)):
        p = packages[i]
        name = p["name"] + "-" + p["version"]
        if (p["source"] != "registry+https://github.com/rust-lang/crates.io-index" or
                not re.fullmatch(r"[A-Za-z0-9_.+-]{1,160}", name) or not p["license"]):
            raise ValueError("Unrecognized dependency/license: " + name)
        crate = Path(p["manifest_path"]).parent
        if crate.resolve(strict=True) != crate or not crate.is_relative_to(cargo_home / "registry" / "src"):
            raise ValueError("Dependency outside Cargo registry: " + name)
        files = {x for x in crate.iterdir() if x.name.upper().startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE"))
                 and x.is_file()}
        if p.get("license_file"):
            files.add(crate / p["license_file"])
        if not files:
            raise ValueError("Missing license: " + name)
        out = destination / "rust-crates" / name
        out.mkdir(mode=0o755, parents=True)
        (out / "SPDX.txt").write_text(p["license"] + "\n")
        names = {"SPDX.txt"}
        for f in sorted(files):
            if (f.resolve(strict=True) != f or not f.is_relative_to(crate) or
                    not f.is_file() or f.name in names or f.stat().st_size > 16 * 1024**2):
                raise ValueError("Unsafe/duplicate license: " + str(f))
            names.add(f.name)
            (out / f.name).write_bytes(f.read_bytes())

    candidates = (sysroot / "share/doc/rust/COPYRIGHT-library.html",
                  Path("/usr/share/doc/rust/html/COPYRIGHT-library.html"),
                  Path("/usr/share/licenses/rust/COPYRIGHT-library.html"))
    rust = next((p for p in candidates if p.is_file() and p.stat().st_size), None)
    if rust is None:
        raise ValueError("Missing Rust standard-library copyright catalog")
    (destination / "RUST-STDLIB-COPYRIGHT.html.gz").write_bytes(gzip.compress(rust.read_bytes(), mtime=0))
    # The license directory in an installed package must be readable.
    for path in destination.rglob("*"):
        path.chmod(0o755 if path.is_dir() else 0o644)


if __name__ == "__main__":
    collect(*sys.argv[1:])
