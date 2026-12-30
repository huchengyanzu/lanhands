"""Assemble release artifacts with Python 3's standard library, from local or CI layouts."""
from __future__ import annotations

import gzip
import hashlib
from pathlib import Path
import re
import shutil
import sys
import tarfile
from tempfile import TemporaryDirectory
import zipfile


def collect(source: Path, version: str) -> dict[str, dict[str, Path]]:
    pattern = re.compile(rf"(lanctl|lanctld)-{re.escape(version)}-([\w]+(?:-[\w]+)+)(\.exe)?")
    groups: dict[str, dict[str, Path]] = {}
    for path in sorted(source.rglob("lanctl*")):
        match = pattern.fullmatch(path.name)
        if not match or not path.is_file():
            continue
        binary, target, ext = match.groups()
        if path.is_symlink() or not path.stat().st_size or bool(ext) != ("-windows-" in target):
            raise ValueError(f"无效构建产物 {path}")
        group = groups.setdefault(target, {})
        if binary in group:
            raise ValueError(f"重复构建产物 {path} 与 {group[binary]}")
        group[binary] = path
    if not groups:
        raise ValueError(f"{source} 下没有版本 {version} 的产物")
    for target, group in groups.items():
        if set(group) != {"lanctl", "lanctld"}:
            raise ValueError(f"{target} 缺少配套的 lanctl 或 lanctld")
    return groups


def package_mode(file: Path) -> int:
    return 0o644 if file.name == "LICENSE" else 0o755


def archive(path: Path, files: list[Path]) -> None:
    # Fixed timestamps, owners, modes and order keep a second run byte-identical.
    if path.suffix == ".zip":
        with zipfile.ZipFile(path, "w") as out:
            for file in files:
                entry = zipfile.ZipInfo(file.name)
                entry.create_system = 3
                entry.external_attr = (0o100000 | package_mode(file)) << 16
                entry.compress_type = zipfile.ZIP_DEFLATED
                with out.open(entry, "w") as sink, file.open("rb") as src:
                    shutil.copyfileobj(src, sink)
        return
    with path.open("wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:
        with tarfile.open(mode="w|", fileobj=gz) as out:
            for file in files:
                info = tarfile.TarInfo(file.name)
                info.size = file.stat().st_size
                info.mode = package_mode(file)
                with file.open("rb") as src:
                    out.addfile(info, src)


def assemble(source: Path, root: Path, version: str) -> None:
    if not re.fullmatch(r"[0-9][0-9A-Za-z.+-]*", version):
        raise ValueError("无效版本号")
    groups = collect(source, version)
    output = root / version
    if output.is_symlink():
        raise ValueError("输出目录不能是符号链接")
    output.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=output, prefix=".stage-") as tmp:
        stage = Path(tmp)
        generated = [stage / "VERSION"]
        generated[0].write_bytes((version + "\n").encode("ascii"))
        for target, group in sorted(groups.items()):
            windows = "-windows-" in target
            files = []
            (stage / target).mkdir()
            for name, source_file in sorted(group.items()):
                dest = stage / target / (name + (".exe" if windows else ""))
                shutil.copyfile(source_file, dest)
                dest.chmod(0o755)
                files.append(dest)
            files.append(Path(__file__).resolve().parents[1] / "LICENSE")
            suffix = "zip" if windows else "tar.gz"
            dest = stage / f"lanhands-{version}-{target}.{suffix}"
            archive(dest, files)
            generated.append(dest)
        stale = {p.name for p in output.glob(f"lanhands-{version}-*")
                 if p.name.endswith((".tar.gz", ".zip"))} - {p.name for p in generated}
        if stale:
            raise ValueError(f"目标目录有旧产物，请指定空的 --dist-root 目录。旧文件为 {sorted(stale)}")
        sums = stage / "SHA256SUMS"
        with sums.open("w", encoding="utf-8", newline="\n") as f:
            for path in generated:
                checksum = hashlib.sha256()
                with path.open("rb") as src:
                    for block in iter(lambda: src.read(1 << 20), b""):
                        checksum.update(block)
                f.write(f"{checksum.hexdigest()}  {path.name}\n")
        for path in [*generated, sums]:
            path.replace(output / path.name)
            print(output / path.name)


if __name__ == "__main__":
    try:
        assemble(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3])
    except (ValueError, OSError) as exc:
        sys.exit(f"打包失败，{exc}")
