"""Language detection and base-language relationships.

Implements DSR-014 / DSR-038 / SD-02 / SR-003:
- Supports 15 core catalog languages + unknown language handling.
- Maps base language associations:
  - TypeScript -> JavaScript
  - Kotlin -> Java (when on JVM)
  - Scala -> Java
  - C++ -> C
- Recognizes extensions, filenames, and shebang lines.
"""

# 需求追踪 (Requirement Traceability)
# ---------------------------------------------------------------------------
# 上层需求: docs/design/SOFTWARE_DEVELOPMENT_REQUIREMENTS.md §2
# 设计依据: docs/design/SOFTWARE_DESIGN.md
# SWR-004  语言/组件识别；未知语言单列并可采用通用方法
#   绑定实现: DSR-014
# 状态以统一测试结论为准；未实测能力保持 unknown（设计原则 8：能观测的不靠声明）。
#

from __future__ import annotations
import os
from pathlib import Path
import re
from typing import Any, Dict, List, Optional

EXTENSION_MAP: Dict[str, str] = {
    # C
    ".c": "c",
    ".h": "c",
    # C++
    ".cpp": "cpp",
    ".cc": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
    ".hxx": "cpp",
    ".hh": "cpp",
    # C#
    ".cs": "csharp",
    # Go
    ".go": "go",
    # Java
    ".java": "java",
    # Rust
    ".rs": "rust",
    # Python
    ".py": "python",
    ".pyw": "python",
    ".wsgi": "python",
    # JavaScript
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    # TypeScript
    ".ts": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".tsx": "typescript",
    # Kotlin
    ".kt": "kotlin",
    ".kts": "kotlin",
    # Scala
    ".scala": "scala",
    ".sc": "scala",
    # PHP
    ".php": "php",
    ".phtml": "php",
    # Ruby
    ".rb": "ruby",
    ".rake": "ruby",
    # Swift
    ".swift": "swift",
    # Shell
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ksh": "shell",
}

EXACT_FILENAME_MAP: Dict[str, str] = {
    "Gemfile": "ruby",
    "Rakefile": "ruby",
    "Dockerfile": "shell",
}

BASE_LANGUAGE_MAP: Dict[str, str] = {
    "typescript": "javascript",
    "kotlin": "java",
    "scala": "java",
    "cpp": "c",
}


def detect_language(path: str, header_bytes: bytes = b"") -> str:
    """Detect language from path and optional header bytes (shebang).

    Requirements: SWR-004(语言识别未知单列) / DSR-014(扩展名/文件名/shebang).
    """
    basename = os.path.basename(path)
    if basename in EXACT_FILENAME_MAP:
        return EXACT_FILENAME_MAP[basename]

    _, ext = os.path.splitext(basename)
    ext_lower = ext.lower()
    if ext_lower in EXTENSION_MAP:
        return EXTENSION_MAP[ext_lower]

    # Shebang check
    if header_bytes.startswith(b"#!"):
        first_line = header_bytes.splitlines()[0].decode("utf-8", errors="ignore").lower()
        if "python" in first_line:
            return "python"
        elif "node" in first_line:
            return "javascript"
        elif "ruby" in first_line:
            return "ruby"
        elif "php" in first_line:
            return "php"
        elif any(sh in first_line for sh in ("bash", "sh", "zsh", "ksh")):
            return "shell"

    return "unknown"


def get_base_languages(
    language: str,
    platform_is_jvm: Optional[bool] = True,
    cpp_c_signals: bool = True,
) -> List[str]:
    """Return applicable base languages for a given primary language.

    - TypeScript always includes JavaScript.
    - C++ includes C only when C/raw-memory interface signals are present.
    - Kotlin and Scala include Java only when JVM build evidence is present.
    """
    low = (language or "").strip().lower()
    if low == "typescript":
        return ["javascript"]
    if low == "cpp":
        return ["c"] if cpp_c_signals else []
    if low in ("kotlin", "scala"):
        return ["java"] if platform_is_jvm else []
    return []


class LanguageResolver:
    """Resolves conditional platform matrices per S0 manifest and build evidence (SWR21-009)."""

    JVM_BUILD_FILES = frozenset({"pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts"})
    C_INTERFACE_RE = r'(extern\s+"C"|malloc\s*\(|calloc\s*\(|realloc\s*\(|strcpy\s*\(|memcpy\s*\()'

    def resolve(
        self,
        manifest: Any,
        *,
        snapshot_root: Optional[str | os.PathLike] = None,
    ) -> Dict[str, Any]:
        """Compute conditional base language matrix and explicit `platform_unknown` tags."""
        files = list(getattr(manifest, "files", None) or (manifest.get("files", []) if isinstance(manifest, dict) else []))
        langs_present = {
            str(f.get("language", "unknown")).lower()
            for f in files
            if not f.get("is_binary") and f.get("language", "unknown") != "unknown"
        }

        has_jvm_evidence = False
        # SDR21-023: C is attached to C++ only on a real C-interface/raw-memory
        # signal in C++ sources or shared `.h` headers; the mere presence of
        # `.c`/`.h` files is not evidence of a C++→C boundary.
        has_c_interface_signals = False
        for f in files:
            p = str(f.get("path") or "")
            base = os.path.basename(p)
            if base in self.JVM_BUILD_FILES or str(f.get("language", "")).lower() == "java":
                has_jvm_evidence = True
            scan_for_c = f.get("language") == "cpp" or p.endswith(".h")
            if "cpp" in langs_present and snapshot_root and not f.get("is_binary") and scan_for_c:
                try:
                    txt = (Path(snapshot_root) / p).read_text(encoding="utf-8", errors="replace")
                    if re.search(self.C_INTERFACE_RE, txt):
                        has_c_interface_signals = True
                except OSError:
                    pass

        matrix: Dict[str, Dict[str, Any]] = {}
        for lang in sorted(langs_present):
            if lang == "typescript":
                matrix[lang] = {"base_languages": ["javascript"], "platform_base": "javascript", "platform_unknown": False}
            elif lang == "cpp":
                bases = ["c"] if has_c_interface_signals else []
                matrix[lang] = {
                    "base_languages": bases,
                    "platform_base": "c" if bases else "cpp_standalone",
                    "platform_unknown": False,
                }
            elif lang in ("kotlin", "scala"):
                if has_jvm_evidence:
                    matrix[lang] = {"base_languages": ["java"], "platform_base": "java", "platform_unknown": False}
                else:
                    matrix[lang] = {"base_languages": [], "platform_base": "platform_unknown", "platform_unknown": True}
            else:
                matrix[lang] = {"base_languages": [], "platform_base": lang, "platform_unknown": False}

        return {
            "languages": matrix,
            "has_jvm_evidence": has_jvm_evidence,
            "has_c_interface_signals": has_c_interface_signals,
        }
