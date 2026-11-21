from pathlib import Path
import sys


def main() -> None:
    source, destination, manifest = map(Path, sys.argv[1:])
    for name in manifest.read_text(encoding="utf-8").splitlines():
        output = destination / name
        output.parent.mkdir(parents=True, exist_ok=True)
        contents = (source / name).read_bytes().replace(b"\r\n", b"\n")
        if not output.is_file() or output.read_bytes() != contents:
            output.write_bytes(contents)

    for name in ("gen/generate_interpreter.js", "tools/rust-lld-wrapper"):
        (destination / name).chmod(0o755)


if __name__ == "__main__":
    main()
