"""Isolated probe execution runtime, memory-cap enforcement, and syntax parsers.

Keeps `hosts.probes` focused on registry/capability logic while encapsulating:
1. Single-threaded out-of-process `RLIMIT_AS` launcher (no `preexec_fn` inside a
   multithreaded driver process).
2. Linux `/proc` process-group `VmRSS` physical-memory watchdog (required for
   managed runtimes such as 64-bit JVM `javac` and Go `go list`, whose virtual
   address reservations exceed 2 GiB even for tiny inputs).
3. Real JVMS §4 `.class` bytecode symbol + `LineNumberTable` parser for `javac`.
4. Real concatenated-JSON package/import parser for `go list -mod=readonly -e -json`.

Zero third-party dependencies (Python >=3.10 stdlib only).
"""

from __future__ import annotations

import json
import os
import struct
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

# Tools whose runtimes reserve multi-GiB virtual address space on 64-bit Linux
# and therefore crash on startup under naive RLIMIT_AS; physical memory (VmRSS)
# is still enforced by the parent process-group watchdog.
_VIRTUAL_MEM_RESERVING_TOOLS = frozenset({"javac", "go_list"})

# Fresh single-threaded Python launcher executed via `python -I -c`.
# Sets RLIMIT_AS before `os.execve`, avoiding multithreaded `preexec_fn` UB.
_PROBE_EXEC_HELPER = (
    "import json, os, resource, sys\n"
    "spec = json.loads(sys.argv[1])\n"
    "lim_mb = spec.get('max_memory_mb')\n"
    "if spec.get('apply_rlimit_as') and lim_mb:\n"
    "    lim_b = int(lim_mb) * 1024 * 1024\n"
    "    _soft, hard = resource.getrlimit(resource.RLIMIT_AS)\n"
    "    if hard != resource.RLIM_INFINITY:\n"
    "        lim_b = min(lim_b, hard)\n"
    "    resource.setrlimit(resource.RLIMIT_AS, (lim_b, lim_b))\n"
    "os.execve(spec['argv'][0], spec['argv'], spec['env'])\n"
)


def should_apply_rlimit_as(tool: str) -> bool:
    """Return True when the tool should run with hard virtual-memory `RLIMIT_AS`."""
    return tool not in _VIRTUAL_MEM_RESERVING_TOOLS


def wrap_probe_command(
    tool: str,
    argv: Sequence[str],
    env: Dict[str, str],
    *,
    max_memory_mb: Optional[int],
) -> Tuple[List[str], Dict[str, str]]:
    """Wrap a probe argv in the isolated single-threaded `RLIMIT_AS` launcher when applicable."""
    if not max_memory_mb or max_memory_mb <= 0 or not should_apply_rlimit_as(tool):
        return list(argv), dict(env)
    spec = {
        "argv": list(argv),
        "env": dict(env),
        "max_memory_mb": int(max_memory_mb),
        "apply_rlimit_as": True,
    }
    # Pass minimal safe environment to the short-lived Python launcher itself;
    # the helper replaces itself via os.execve with the probe's sanitized env.
    launcher_env = {"PATH": env.get("PATH", ""), "LC_ALL": "C"}
    return [sys.executable, "-I", "-c", _PROBE_EXEC_HELPER, json.dumps(spec)], launcher_env


def read_process_group_rss_kb(pgid: int) -> Optional[int]:
    """Sum `VmRSS` (KiB) across all live Linux processes in process group `pgid`.

    Returns `None` when `/proc` is unavailable (non-Linux host).
    """
    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return None
    total_kb = 0
    seen_any = False
    try:
        entries = list(proc_root.iterdir())
    except OSError:
        return None
    for entry in entries:
        if not entry.name.isdigit():
            continue
        try:
            stat_text = (entry / "stat").read_text(encoding="ascii", errors="replace")
            # comm may contain spaces/parens; split after final ')'
            rparen = stat_text.rfind(")")
            if rparen < 0:
                continue
            fields = stat_text[rparen + 2 :].split()
            # fields[0]=state, fields[1]=ppid, fields[2]=pgrp
            if len(fields) < 3 or int(fields[2]) != pgid:
                continue
            status_text = (entry / "status").read_text(encoding="ascii", errors="replace")
        except (OSError, ValueError):
            continue
        seen_any = True
        for line in status_text.splitlines():
            if line.startswith("VmRSS:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    total_kb += int(parts[1])
                break
    return total_kb if seen_any else 0


# ---------------------------------------------------------------------------
# JVMS §4 .class bytecode parser for `javac` (zero regex, zero external tools)
# ---------------------------------------------------------------------------

_JAVA_ACC_INTERFACE = 0x0200
_JAVA_ACC_SYNTHETIC = 0x1000


def _skip_java_attributes(buf: bytes, pos: int, count: int) -> int:
    for _ in range(count):
        if pos + 6 > len(buf):
            raise ValueError("truncated attribute header")
        attr_len = struct.unpack_from(">I", buf, pos + 2)[0]
        pos += 6 + attr_len
        if pos > len(buf):
            raise ValueError("truncated attribute body")
    return pos


def _parse_class_constant_pool(buf: bytes, pos: int, cp_count: int) -> Tuple[List[Any], int]:
    pool: List[Any] = [None] * cp_count
    idx = 1
    while idx < cp_count:
        if pos >= len(buf):
            raise ValueError("truncated constant pool")
        tag = buf[pos]
        pos += 1
        if tag == 1:  # CONSTANT_Utf8
            if pos + 2 > len(buf):
                raise ValueError("truncated utf8 length")
            length = struct.unpack_from(">H", buf, pos)[0]
            pos += 2
            if pos + length > len(buf):
                raise ValueError("truncated utf8 bytes")
            pool[idx] = ("utf8", buf[pos : pos + length].decode("utf-8", errors="replace"))
            pos += length
        elif tag in (7, 8, 16, 19, 20):  # Class, String, MethodType, Module, Package
            if pos + 2 > len(buf):
                raise ValueError("truncated u2 cp entry")
            val = struct.unpack_from(">H", buf, pos)[0]
            pool[idx] = (tag, val)
            pos += 2
        elif tag in (3, 4, 9, 10, 11, 12, 17, 18):  # 4-byte entries
            if pos + 4 > len(buf):
                raise ValueError("truncated u4 cp entry")
            pool[idx] = (tag, None)
            pos += 4
        elif tag in (5, 6):  # Long, Double (occupy two constant pool slots)
            if pos + 8 > len(buf):
                raise ValueError("truncated u8 cp entry")
            pool[idx] = (tag, None)
            pos += 8
            idx += 1
        elif tag == 15:  # MethodHandle
            if pos + 3 > len(buf):
                raise ValueError("truncated method handle")
            pool[idx] = (tag, None)
            pos += 3
        else:
            raise ValueError(f"unknown constant pool tag {tag}")
        idx += 1
    return pool, pos


def _cp_utf8(pool: Sequence[Any], idx: int) -> str:
    if 0 < idx < len(pool):
        entry = pool[idx]
        if isinstance(entry, tuple) and entry[0] == "utf8":
            return str(entry[1])
    return ""


def _cp_class_name(pool: Sequence[Any], idx: int) -> str:
    if 0 < idx < len(pool):
        entry = pool[idx]
        if isinstance(entry, tuple) and entry[0] == 7:
            return _cp_utf8(pool, int(entry[1]))
    return ""


def _parse_single_class_bytes(buf: bytes) -> Optional[Dict[str, Any]]:
    """Parse one JVMS `.class` binary into class name, source file, methods, and fields."""
    if len(buf) < 10 or struct.unpack_from(">I", buf, 0)[0] != 0xCAFEBABE:
        return None
    try:
        cp_count = struct.unpack_from(">H", buf, 8)[0]
        pool, pos = _parse_class_constant_pool(buf, 10, cp_count)
        if pos + 8 > len(buf):
            return None
        access_flags, this_cls_idx, _super_idx, iface_count = struct.unpack_from(">HHHH", buf, pos)
        pos += 8 + 2 * iface_count
        if pos + 2 > len(buf):
            return None
        class_name = _cp_class_name(pool, this_cls_idx)

        fields_count = struct.unpack_from(">H", buf, pos)[0]
        pos += 2
        fields: List[str] = []
        for _ in range(fields_count):
            if pos + 8 > len(buf):
                return None
            f_flags, f_name_idx, _f_desc_idx, f_attr_count = struct.unpack_from(">HHHH", buf, pos)
            pos += 8
            pos = _skip_java_attributes(buf, pos, f_attr_count)
            if not (f_flags & _JAVA_ACC_SYNTHETIC):
                fname = _cp_utf8(pool, f_name_idx)
                if fname:
                    fields.append(fname)

        if pos + 2 > len(buf):
            return None
        methods_count = struct.unpack_from(">H", buf, pos)[0]
        pos += 2
        methods: List[Dict[str, Any]] = []
        for _ in range(methods_count):
            if pos + 8 > len(buf):
                return None
            m_flags, m_name_idx, _m_desc_idx, m_attr_count = struct.unpack_from(">HHHH", buf, pos)
            pos += 8
            m_lines: List[int] = []
            for _ in range(m_attr_count):
                if pos + 6 > len(buf):
                    return None
                a_name_idx, a_len = struct.unpack_from(">HI", buf, pos)
                pos += 6
                a_end = pos + a_len
                if a_end > len(buf):
                    return None
                if _cp_utf8(pool, a_name_idx) == "Code" and pos + 8 <= a_end:
                    code_len = struct.unpack_from(">I", buf, pos + 4)[0]
                    cpos = pos + 8 + code_len
                    if cpos + 2 <= a_end:
                        exc_len = struct.unpack_from(">H", buf, cpos)[0]
                        cpos += 2 + 8 * exc_len
                        if cpos + 2 <= a_end:
                            sub_count = struct.unpack_from(">H", buf, cpos)[0]
                            cpos += 2
                            for _ in range(sub_count):
                                if cpos + 6 > a_end:
                                    break
                                sa_name_idx, sa_len = struct.unpack_from(">HI", buf, cpos)
                                cpos += 6
                                sa_end = cpos + sa_len
                                if sa_end > a_end:
                                    break
                                if _cp_utf8(pool, sa_name_idx) == "LineNumberTable" and cpos + 2 <= sa_end:
                                    lnt_len = struct.unpack_from(">H", buf, cpos)[0]
                                    lpos = cpos + 2
                                    for _ in range(lnt_len):
                                        if lpos + 4 > sa_end:
                                            break
                                        _pc, ln = struct.unpack_from(">HH", buf, lpos)
                                        if ln > 0:
                                            m_lines.append(ln)
                                        lpos += 4
                                cpos = sa_end
                pos = a_end

            if m_flags & _JAVA_ACC_SYNTHETIC:
                continue
            mname = _cp_utf8(pool, m_name_idx)
            if not mname or mname == "<clinit>":
                continue
            methods.append(
                {
                    "name": mname,
                    "kind": "constructor" if mname == "<init>" else "method",
                    "line_start": min(m_lines) if m_lines else 0,
                    "line_end": max(m_lines) if m_lines else 0,
                }
            )

        if pos + 2 > len(buf):
            return None
        cls_attr_count = struct.unpack_from(">H", buf, pos)[0]
        pos += 2
        source_file = ""
        for _ in range(cls_attr_count):
            if pos + 6 > len(buf):
                return None
            a_name_idx, a_len = struct.unpack_from(">HI", buf, pos)
            pos += 6
            a_end = pos + a_len
            if a_end > len(buf):
                return None
            if _cp_utf8(pool, a_name_idx) == "SourceFile" and a_len == 2:
                sf_idx = struct.unpack_from(">H", buf, pos)[0]
                source_file = _cp_utf8(pool, sf_idx)
            pos = a_end

        return {
            "class_name": class_name,
            "is_interface": bool(access_flags & _JAVA_ACC_INTERFACE),
            "source_file": source_file,
            "methods": methods,
            "fields": fields,
        }
    except (ValueError, struct.error):
        return None


def _resolve_java_source_path(
    class_name: str,
    source_file: str,
    input_files: Sequence[str],
) -> Optional[str]:
    if not source_file:
        return None
    pkg_dir = class_name.rsplit("/", 1)[0] if "/" in class_name else ""
    norm_inputs = [(f, f.replace("\\", "/")) for f in input_files]
    if pkg_dir:
        suffix = f"/{pkg_dir}/{source_file}"
        for orig, norm in norm_inputs:
            if norm == f"{pkg_dir}/{source_file}" or norm.endswith(suffix):
                return orig
    # Default-package or non-standard directory layout: match unique basename.
    matches = [orig for orig, norm in norm_inputs if os.path.basename(norm) == source_file]
    if len(matches) == 1:
        return matches[0]
    return None


def parse_javac_classes(workspace: str | Path, input_files: Sequence[str]) -> List[Dict[str, Any]]:
    """Extract exact class/method/field symbols with LineNumberTable bounds from `.class` outputs."""
    ws = Path(workspace)
    symbols: List[Dict[str, Any]] = []
    for cls_path in sorted(ws.rglob("*.class")):
        try:
            raw = cls_path.read_bytes()
        except OSError:
            continue
        parsed = _parse_single_class_bytes(raw)
        if not parsed or not parsed["class_name"]:
            continue
        src_path = _resolve_java_source_path(parsed["class_name"], parsed["source_file"], input_files)
        if not src_path:
            continue
        all_lines = [
            ln
            for m in parsed["methods"]
            for ln in (m["line_start"], m["line_end"])
            if ln > 0
        ]
        cls_start = min(all_lines) if all_lines else 1
        cls_end = max(all_lines) if all_lines else cls_start
        simple_name = parsed["class_name"].rsplit("/", 1)[-1]
        symbols.append(
            {
                "path": src_path,
                "symbol": simple_name,
                "line_start": cls_start,
                "line_end": cls_end,
                "kind": "interface" if parsed["is_interface"] else "class",
            }
        )
        for m in parsed["methods"]:
            m_start = m["line_start"] if m["line_start"] > 0 else cls_start
            m_end = m["line_end"] if m["line_end"] > 0 else m_start
            symbols.append(
                {
                    "path": src_path,
                    "symbol": m["name"],
                    "line_start": m_start,
                    "line_end": max(m_start, m_end),
                    "kind": m["kind"],
                }
            )
        for fname in parsed["fields"]:
            symbols.append(
                {
                    "path": src_path,
                    "symbol": fname,
                    "line_start": cls_start,
                    "line_end": cls_start,
                    "kind": "field",
                }
            )
    return symbols


# ---------------------------------------------------------------------------
# Concatenated-JSON package/import parser for `go list -mod=readonly -e -json`
# ---------------------------------------------------------------------------


def parse_go_list_packages(stdout: str, input_files: Sequence[str] = ()) -> List[Dict[str, Any]]:
    """Parse concatenated JSON objects from `go list -mod=readonly -e -json`.

    NOTE: `go list` emits package-level metadata and import edges only; it does
    NOT emit per-function line boundaries.
    """
    decoder = json.JSONDecoder()
    pos = 0
    length = len(stdout)
    norm_inputs = {f.replace("\\", "/"): f for f in input_files}
    symbols: List[Dict[str, Any]] = []
    while pos < length:
        while pos < length and stdout[pos].isspace():
            pos += 1
        if pos >= length:
            break
        try:
            obj, end = decoder.raw_decode(stdout, pos)
        except ValueError:
            break
        pos = end
        if not isinstance(obj, dict):
            continue
        pkg_name = str(obj.get("Name") or "")
        import_path = str(obj.get("ImportPath") or "")
        pkg_dir = str(obj.get("Dir") or "")
        imports = [str(imp) for imp in (obj.get("Imports") or []) if isinstance(imp, str)]
        go_files = [str(gf) for gf in (obj.get("GoFiles") or []) if isinstance(gf, str)]
        if not pkg_name and not import_path:
            continue
        matched_paths: List[str] = []
        if pkg_dir and go_files:
            for gf in go_files:
                candidate = os.path.join(pkg_dir, gf).replace("\\", "/")
                matched_paths.append(norm_inputs.get(candidate, candidate))
        elif isinstance(obj.get("Match"), list):
            for m in obj["Match"]:
                ms = str(m).replace("\\", "/")
                matched_paths.append(norm_inputs.get(ms, ms))
        for p in matched_paths or ([pkg_dir] if pkg_dir else []):
            symbols.append(
                {
                    "path": p,
                    "symbol": pkg_name or import_path,
                    "line_start": 1,
                    "line_end": 1,
                    "kind": "package",
                    "import_path": import_path,
                    "imports": imports,
                }
            )
    return symbols
