#!/usr/bin/env python3
"""修复 Mach-O dylib 的 strtab 8 字节对齐问题（macOS 27 dyld 校验）。

背景（M6 实机踩坑记录）：
- rustc 1.94.1 (LLVM 21.1.8) 在 macOS 27 beta (dyld 26B131) 上生成的某些 proc-macro
  dylib（如 sqlx_macros release 构建），其 LC_SYMTAB 的 strtab 起点/结束落在 4 字节
  对齐而非 8 字节对齐位置；
- 本机 dyld 加载时报 `mis-aligned LINKEDIT string pool`，导致 cargo 编译期
  dlopen proc-macro 失败（E0432）；
- 实测（2026-12-29，macOS 27.2.1 / cargo 1.94.1）：把 strtab 内容复制到文件尾
  8 对齐位置、更新 SYMAB.stroff 指向、ad-hoc 重签名后 dlopen 正常。

修复算法：
1. 解析 LC_SYMTAB，取 stroff/strsize；
2. 若 stroff % 8 == 0 且 (stroff+strsize) % 8 == 0 → 无需修复；
3. 否则：把 strtab 内容（strsize 字节）复制到文件尾 8 对齐偏移处，
   SYMAB.stroff 改为新偏移（symtab 里符号的 n_strx 是相对偏移，内容搬移后不变）；
4. ad-hoc 重签名（codesign -f -s -），否则修改后的文件被系统 SIGKILL。

用法：fix_dylib_strtab.py <file.dylib>...  （就地修复；退出码 0 = 全部成功或无需修复）
"""
import struct
import subprocess
import sys
from pathlib import Path

MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x2


def find_symtab(data: bytes):
    """返回 (cmd_offset, symoff, nsyms, stroff, strsize) 或 None。"""
    magic, = struct.unpack_from('<I', data, 0)
    if magic != MH_MAGIC_64:
        return None
    ncmds, sizeofcmds = struct.unpack_from('<II', data, 4)
    off = 32
    for _ in range(ncmds):
        if off + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack_from('<II', data, off)
        if cmd == LC_SYMTAB and cmdsize >= 24:
            symoff, nsyms, stroff, strsize = struct.unpack_from('<IIII', data, off + 8)
            return off, symoff, nsyms, stroff, strsize
        off += cmdsize
    return None


def fix(path: Path) -> bool:
    data = bytearray(path.read_bytes())
    info = find_symtab(bytes(data))
    if info is None:
        print(f'{path}: 非 Mach-O 64 或无 SYMTAB，跳过')
        return True
    cmd_off, symoff, nsyms, stroff, strsize = info
    if stroff % 8 == 0 and (stroff + strsize) % 8 == 0:
        print(f'{path.name}: strtab 已 8 对齐（stroff={hex(stroff)}），无需修复')
        return True
    # 复制到文件尾 8 对齐位置
    new_off = (len(data) + 7) & ~7
    data += b'\0' * (new_off - len(data))
    data += data[stroff:stroff + strsize]
    struct.pack_into('<I', data, cmd_off + 16, new_off)  # stroff
    path.write_bytes(bytes(data))
    # ad-hoc 重签名（否则系统 SIGKILL）
    r = subprocess.run(['codesign', '-f', '-s', '-', str(path)],
                       capture_output=True, text=True)
    if r.returncode != 0:
        print(f'{path}: codesign 失败: {r.stderr.strip()}', file=sys.stderr)
        return False
    print(f'{path.name}: strtab {hex(stroff)}(misaligned) → {hex(new_off)}(8-aligned)，已重签名')
    return True


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    ok = True
    for arg in sys.argv[1:]:
        ok &= fix(Path(arg))
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())