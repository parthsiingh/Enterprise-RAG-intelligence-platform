"""Build a reproducible source release from a restricted file inventory."""

import argparse
import hashlib
import json
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
VERSION = "0.6.0-rc1"
TOP_FILES = ("README.md", "requirements.txt", "requirements.lock", "Dockerfile", ".dockerignore", "compose.yaml",
             "docs/deployment.md", "docs/architecture.md", "deploy/Caddyfile", "deploy/.env.example", "deploy/images.json")


def release_files():
    files = [ROOT / filename for filename in TOP_FILES]
    files.extend(path for path in (ROOT / "rag_platform").rglob("*")
                 if path.is_file() and path.suffix in (".py", ".html", ".css", ".js") and "__pycache__" not in path.parts)
    return sorted(files, key=lambda path: path.relative_to(ROOT).as_posix())


def add(archive, name, body):
    info = ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0))
    info.compress_type = ZIP_DEFLATED
    info.external_attr = 0o100644 << 16
    archive.writestr(info, body)


def build(output):
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    entries = {path.relative_to(ROOT).as_posix(): path.read_bytes() for path in release_files()}
    manifest = {"version": VERSION, "files": {name: hashlib.sha256(body).hexdigest() for name, body in entries.items()}}
    with ZipFile(output, "w") as archive:
        for name, body in entries.items():
            add(archive, name, body)
        add(archive, "release-manifest.json", (json.dumps(manifest, indent=2) + "\n").encode())
    return {"version": VERSION, "artifact": str(output), "files": len(entries),
            "sha256": hashlib.sha256(output.read_bytes()).hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "dist" / f"enterprise-rag-{VERSION}.zip")
    args = parser.parse_args()
    print(json.dumps(build(args.output), indent=2))


if __name__ == "__main__":
    main()
