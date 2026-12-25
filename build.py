#!/usr/bin/env python3
"""Build smb-pkg-store.elf using ps5-payload-sdk v0.50, libsmb2 6.2, and LLVM 18.

Expects dependencies in ./deps (or pass --deps-dir / set PS5_STORE_DEPS):
  - ps5-payload-sdk/   (from https://github.com/ps5-payload-dev/sdk/releases/download/v0.50/ps5-payload-sdk.zip)
  - libsmb2-libsmb2-6.2/ (from https://github.com/sahlberg/libsmb2/archive/refs/tags/libsmb2-6.2.tar.gz)
  - Windows: llvm-mingw-*/bin/{clang,ld.lld,llvm-ar,llvm-readelf,llvm-nm}.exe (or LLVM on PATH)
  - Linux/macOS: clang, ld.lld, llvm-ar, llvm-readelf, llvm-nm on PATH
"""
import argparse
import os
import pathlib
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent
SRC = ROOT / "src"
BUILD = ROOT / "build"
OBJ_SMB2 = BUILD / "obj_smb2"
OUT_ELF = ROOT / "smb-pkg-store.elf"

SMB2_SOURCES = [
    "aes.c", "aes128ccm.c", "alloc.c", "asn1-ber.c", "compat.c",
    "dcerpc.c", "dcerpc-lsa.c", "dcerpc-srvsvc.c", "errors.c",
    "hmac.c", "hmac-md5.c", "init.c", "libsmb2.c", "md4c.c", "md5.c",
    "ntlmssp.c", "pdu.c", "sha1.c", "sha224-256.c", "sha384-512.c",
    "smb2-cmd-close.c", "smb2-cmd-create.c", "smb2-cmd-echo.c",
    "smb2-cmd-error.c", "smb2-cmd-flush.c", "smb2-cmd-ioctl.c",
    "smb2-cmd-lock.c", "smb2-cmd-logoff.c", "smb2-cmd-negotiate.c",
    "smb2-cmd-notify-change.c", "smb2-cmd-oplock-break.c",
    "smb2-cmd-query-directory.c", "smb2-cmd-query-info.c",
    "smb2-cmd-read.c", "smb2-cmd-session-setup.c", "smb2-cmd-set-info.c",
    "smb2-cmd-tree-connect.c", "smb2-cmd-tree-disconnect.c",
    "smb2-cmd-write.c", "smb2-data-file-info.c",
    "smb2-data-filesystem-info.c", "smb2-data-reparse-point.c",
    "smb2-data-security-descriptor.c", "smb2-share-enum.c",
    "smb2-signing.c", "smb3-seal.c", "socket.c", "spnego-wrapper.c",
    "sync.c", "timestamps.c", "unicode.c", "usha.c",
]


def find_tool(llvm_bin, name):
    suffix = ".exe" if os.name == "nt" else ""
    if llvm_bin and (llvm_bin / f"{name}{suffix}").exists():
        return str(llvm_bin / f"{name}{suffix}")
    found = shutil.which(name)
    if found:
        return found
    sys.exit(f"ERROR: Could not find tool '{name}'")


def run(cmd, env):
    res = subprocess.run(cmd, env=env, capture_output=True, text=True)
    if res.returncode != 0:
        print("CMD FAILED:", " ".join(cmd))
        print("STDOUT:", res.stdout)
        print("STDERR:", res.stderr)
        sys.exit(res.returncode)
    return res.stdout + res.stderr


def gen_ui_header():
    html = (SRC / "store_ui.html").read_bytes()
    hdr = SRC / "store_ui.h"
    lines = [
        "/* Auto-generated from store_ui.html */",
        "#pragma once",
        "#include <stddef.h>",
        "static const unsigned char STORE_UI_HTML[] = {",
    ]
    for i in range(0, len(html), 16):
        chunk = html[i:i + 16]
        lines.append("  " + ",".join(f"0x{b:02x}" for b in chunk) + ",")
    lines.append("};")
    lines.append(f"static const size_t STORE_UI_HTML_LEN = {len(html)}U;")
    hdr.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[ui] Generated store_ui.h ({len(html)} bytes)")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--deps-dir", default=os.environ.get("PS5_STORE_DEPS", str(ROOT / "deps")))
    args = ap.parse_args()

    deps = pathlib.Path(args.deps_dir).resolve()
    sdk = deps / "ps5-payload-sdk"
    smb2 = deps / "libsmb2-libsmb2-6.2"
    if not sdk.is_dir():
        sys.exit(f"ERROR: ps5-payload-sdk not found at {sdk}")
    if not smb2.is_dir():
        sys.exit(f"ERROR: libsmb2-libsmb2-6.2 not found at {smb2}")

    llvm_dirs = sorted(deps.glob("llvm-mingw-*"))
    llvm_bin = (llvm_dirs[-1] / "bin") if llvm_dirs else None

    clang = find_tool(llvm_bin, "clang")
    ld_lld = find_tool(llvm_bin, "ld.lld")
    llvm_ar = find_tool(llvm_bin, "llvm-ar")
    llvm_readelf = find_tool(llvm_bin, "llvm-readelf")
    llvm_nm = find_tool(llvm_bin, "llvm-nm")

    env = os.environ.copy()
    if llvm_bin:
        env["PATH"] = str(llvm_bin) + os.pathsep + env.get("PATH", "")
    env["PS5_PAYLOAD_SDK"] = str(sdk)

    BUILD.mkdir(parents=True, exist_ok=True)
    OBJ_SMB2.mkdir(parents=True, exist_ok=True)
    gen_ui_header()

    common = [
        "-target", "x86_64-sie-ps5",
        "-isysroot", str(sdk),
        "-isystem", str(sdk / "target" / "include"),
        "-fno-stack-protector",
        "-fno-plt",
        "-femulated-tls",
        "-fvisibility-nodllstorageclass=default",
        "-O2",
        "-ffunction-sections",
        "-fdata-sections",
        "-D_U_=__attribute__((unused))",
    ]

    smb2_flags = common + [
        "-DHAVE_CONFIG_H",
        "-D__BSD_VISIBLE=1",
        f"-I{SRC}",
        f"-I{smb2 / 'include'}",
        f"-I{smb2 / 'include' / 'smb2'}",
        "-Wno-unused-parameter",
        "-Wno-sign-compare",
        "-Wno-missing-field-initializers",
    ]
    objs = []
    for name in SMB2_SOURCES:
        src = smb2 / "lib" / name
        obj = OBJ_SMB2 / (name + ".o")
        run([clang] + smb2_flags + ["-c", str(src), "-o", str(obj)], env)
        objs.append(str(obj))

    libsmb2 = BUILD / "libsmb2.a"
    if libsmb2.exists():
        libsmb2.unlink()
    run([llvm_ar, "rcs", str(libsmb2)] + objs, env)
    print(f"[smb2] Built {libsmb2.name} ({len(objs)} objects, {libsmb2.stat().st_size} bytes)")

    main_obj = BUILD / "main.o"
    main_flags = common + [
        "-Wall", "-Wextra", "-Werror",
        f"-I{SRC}",
        f"-I{smb2 / 'include'}",
    ]
    run([clang] + main_flags + ["-c", str(SRC / "main.c"), "-o", str(main_obj)], env)
    print(f"[main] Compiled main.o ({main_obj.stat().st_size} bytes)")

    link_cmd = [
        ld_lld,
        "-m", "elf_x86_64",
        "-pie",
        "--eh-frame-hdr",
        "-z", "max-page-size=0x4000",
        "--gc-sections",
        "--hash-style=gnu",
        "-mllvm", "-emulated-tls",
        "-T", str(sdk / "ldscripts" / "elf_x86_64.x"),
        "-L", str(sdk / "target" / "lib"),
        "-L", str(sdk / "target" / "user" / "homebrew" / "lib"),
        str(sdk / "target" / "lib" / "crt1.o"),
        str(main_obj),
        str(libsmb2),
        "-lc",
        "-lkernel_web",
        "-lSceLibcInternal",
        "-lSceNet",
        "-lSceSystemService",
        "-lSceUserService",
        "-o", str(OUT_ELF),
    ]
    run(link_cmd, env)
    print(f"[link] Built {OUT_ELF.name} ({OUT_ELF.stat().st_size} bytes)")

    # Safety audit on main.o
    main_syms = run([llvm_nm, "-u", str(main_obj)], env)
    forbidden = {
        "kernel_get_ucred", "kernel_copyin", "kernel_copyout", "kernel_mprotect",
        "kernel_set_ucred", "sceKernelMprotect", "mdbg", "iommu", "klog",
        "smb2_write", "smb2_pwrite", "smb2_mkdir", "smb2_rmdir", "smb2_unlink",
        "smb2_rename", "smb2_truncate", "smb2_ftruncate",
        "unlink", "rmdir", "mkdir", "rename", "truncate", "chmod", "chown", "remove",
        "open", "write", "pwrite",
    }
    bad = [line.split()[-1] for line in main_syms.splitlines() if line.split() and line.split()[-1] in forbidden]
    if bad:
        sys.exit(f"SAFETY AUDIT FAILED: forbidden symbols in main.o: {bad}")
    print("[audit] PASS: zero kernel, SMB-write, or local file-write symbols in main.o")

    # Verify all undefined symbols in final ELF resolve in PS5 .sprx stubs
    undef = [line.split()[-1] for line in run([llvm_nm, "-u", str(OUT_ELF)], env).splitlines() if line.split()]
    avail = set()
    for so in ("libkernel_web.so", "libSceLibcInternal.so", "libSceNet.so",
               "libSceSystemService.so", "libSceUserService.so"):
        for line in run([llvm_nm, "-D", "--defined-only", str(sdk / "target" / "lib" / so)], env).splitlines():
            parts = line.split()
            if len(parts) >= 3:
                avail.add(parts[-1])
    missing = sorted(set(undef) - avail)
    if missing:
        sys.exit(f"SYMBOL AUDIT FAILED: missing from NEEDED .so stubs: {missing}")
    print(f"[audit] PASS: {len(undef)}/{len(undef)} imported symbols resolved in PS5 .sprx stubs")

    hdr = run([llvm_readelf, "-h", str(OUT_ELF)], env)
    for line in hdr.splitlines():
        if any(k in line for k in ("Class:", "Type:", "Machine:", "Entry point")):
            print("[elf]", line.strip())


if __name__ == "__main__":
    main()
