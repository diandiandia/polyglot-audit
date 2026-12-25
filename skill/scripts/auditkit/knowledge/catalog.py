"""Knowledge catalog loader, card indexing, and base language resolution.

Implements DSR-038 / DSR-041 / DSR-042 / SD-02 / DR-014:
- Loads language cards, signals, and indices from skill/knowledge/languages/<lang>/.
- Resolves composite base language indices:
  - TypeScript includes JavaScript index.
  - C++ includes C index.
  - Kotlin/Scala include the Java index ONLY for JVM platforms; with unknown
    platform evidence (is_jvm=None) the Java index is not expanded and the
    packet carries an explicit "platform unknown" note (SR-003 / SD-02).
"""

# 需求追踪 (Requirement Traceability)
# ---------------------------------------------------------------------------
# 上层需求: docs/design/SOFTWARE_DEVELOPMENT_REQUIREMENTS_V2_1.md §2
# 设计依据: docs/design/SOFTWARE_DESIGN_V2_1.md §4.8
# SWR21-022 / SDR21-032:
# - 16 语言目录（C..Shell + Objective-C）+ 通用 method.md
# - active / deprecated 生命周期（替代固定 10 条淘汰制）
# - 第三方 Web/ORM 框架作为独立可选扩展包加载（默认不污染核心库）
# - 允许目录外发现及 other:<tag>
# SWR-002 / SWR-003 保持向后兼容。
#

from __future__ import annotations
import glob
import json
import os
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

CARD_STATUS_ACTIVE = "active"

BASE_LANGUAGE_MAP: Dict[str, List[str]] = {
    "typescript": ["javascript"],
    # Objective-C is a strict superset of C: the C base index loads
    # UNCONDITIONALLY (no has_c_interface conditioning -- every .m/.mm
    # translation unit is a C translation unit by construction).
    "objective-c": ["c"],
}
JVM_CONDITIONAL_LANGUAGES: Set[str] = {"kotlin", "scala"}
# C++ -> C is CONDITIONAL (SDR21-023 / SD §4.4: only when C-interface/memory
# signals were detected in the snapshot). The catalog stays evidence-free
# (no `inventory` import: acyclic DAG) -- the CALLER passes scan evidence via
# ``has_c_interface``; without evidence the C base index is NOT loaded and the
# omission is disclosed, never silently assumed.
CPP_CONDITIONAL_BASE = "c"

def _resolve_base_languages(
    lang: str,
    platform_is_jvm: Optional[bool] = None,
    has_c_interface: Optional[bool] = None,
) -> List[str]:
    """Resolve base languages without importing `inventory` (preserves §3.3 acyclic DAG)."""
    low = (lang or "").strip().lower()
    if low in BASE_LANGUAGE_MAP:
        return list(BASE_LANGUAGE_MAP[low])
    if low == "cpp":
        return [CPP_CONDITIONAL_BASE] if has_c_interface else []
    if low in JVM_CONDITIONAL_LANGUAGES:
        return ["java"] if platform_is_jvm else []
    return []

class KnowledgeCatalog:
    """Loads and serves language vulnerability cards, indices, signals, and optional extensions.

    Requirements: SWR21-022(16语言+生命周期+可选扩展包+other:<tag>), SWR-002, SWR-003
    """

    def __init__(
        self,
        knowledge_root: str | Path,
        extension_packs: Optional[Iterable[str | Path]] = None,
    ) -> None:
        """Resolve the knowledge root; reads skill assets only, no run state.

        Optional third-party framework ``extension_packs`` are kept strictly
        separate from core assets and are inactive unless enabled explicitly.
        """
        self.knowledge_root = Path(os.path.realpath(os.path.abspath(knowledge_root)))
        self.languages_dir = self.knowledge_root / "languages"
        self._cards_cache: Dict[str, Dict[str, Any]] = {}
        self._indices_cache: Dict[str, List[Dict[str, Any]]] = {}
        self._signals_cache: Dict[str, List[Dict[str, Any]]] = {}
        self._extension_packs: Dict[str, Dict[str, Any]] = {}

        if extension_packs:
            for pack_path in extension_packs:
                self.load_extension_pack(pack_path, enabled=True)

    @staticmethod
    def is_card_active(item: Dict[str, Any]) -> bool:
        """Return True unless explicitly marked ``status == 'deprecated'``."""
        return str(item.get("status", CARD_STATUS_ACTIVE)).strip().lower() == CARD_STATUS_ACTIVE

    def load_extension_pack(
        self, pack_dir: str | Path, enabled: Optional[bool] = None
    ) -> Dict[str, Any]:
        """Register an optional third-party framework extension pack.

        Reads ``<pack_dir>/manifest.json`` and optional ``languages/<lang>/`` assets.
        Core language catalogs remain untouched when extension packs are disabled.
        """
        pack_root = Path(os.path.realpath(os.path.abspath(pack_dir)))
        manifest_path = pack_root / "manifest.json"
        if not manifest_path.is_file():
            raise ValueError(f"Extension pack missing manifest.json: {pack_root}")
        with open(manifest_path, "r", encoding="utf-8") as f:
            manifest = json.load(f)
        pack_id = str(manifest.get("pack_id") or pack_root.name).strip()
        is_enabled = (
            bool(enabled)
            if enabled is not None
            else bool(manifest.get("enabled_by_default", False))
        )
        entry = {
            "pack_id": pack_id,
            "version": str(manifest.get("version", "1.0.0")),
            "framework": str(manifest.get("framework", pack_id)),
            "root": pack_root,
            "enabled": is_enabled,
            "manifest": manifest,
        }
        self._extension_packs[pack_id] = entry
        return entry

    def enable_extension_pack(self, pack_id: str) -> None:
        """Enable a loaded framework extension pack by pack_id."""
        if pack_id not in self._extension_packs:
            raise ValueError(f"Unknown extension pack: {pack_id}")
        self._extension_packs[pack_id]["enabled"] = True

    def active_extension_roots(self) -> List[Path]:
        """Root directories of the enabled extension packs (for S0 signal loading)."""
        return [Path(p["root"]) for p in self._active_extension_packs()]

    def active_extension_summary(self) -> List[Dict[str, Any]]:
        """Disclosure records (id/version/framework/root) of the enabled extension packs."""
        return [
            {
                "pack_id": p["pack_id"],
                "version": p["version"],
                "framework": p["framework"],
                "root": str(p["root"]),
            }
            for p in self._active_extension_packs()
        ]

    def _active_extension_packs(
        self, enabled_extensions: Optional[Iterable[str]] = None
    ) -> List[Dict[str, Any]]:
        if enabled_extensions is not None:
            wanted = {str(x) for x in enabled_extensions}
            return [p for pid, p in self._extension_packs.items() if pid in wanted]
        return [p for p in self._extension_packs.values() if p.get("enabled")]

    def active_card_ids(self) -> List[str]:
        """Return every active core-catalog card id across the languages tree.

        Used by the S6 card-coverage audit (SDR21-038: cited cards vs cards
        available). Extension-pack cards participate only when their pack has
        been explicitly loaded and enabled, mirroring
        ``get_language_index(include_extensions=True)``.
        """
        ids: List[str] = []
        for index_file in sorted(self.languages_dir.glob("*/index.json")):
            try:
                with open(index_file, "r", encoding="utf-8") as f:
                    items = json.load(f)
            except (OSError, ValueError):
                continue
            for item in items or []:
                if isinstance(item, dict) and item.get("id") and self.is_card_active(item):
                    ids.append(str(item["id"]))
        for pack in self._active_extension_packs():
            ext_idx = pack["root"] / "languages"
            if ext_idx.is_dir():
                for index_file in sorted(ext_idx.glob("*/index.json")):
                    try:
                        with open(index_file, "r", encoding="utf-8") as f:
                            items = json.load(f)
                    except (OSError, ValueError):
                        continue
                    for item in items or []:
                        if isinstance(item, dict) and item.get("id") and self.is_card_active(item):
                            ids.append(str(item["id"]))
        return ids

    def get_language_index(
        self,
        lang: str,
        include_deprecated: bool = False,
        include_extensions: bool = False,
    ) -> List[Dict[str, Any]]:
        """Return card index items for a language (active by default; no hard cap)."""
        if lang not in self._indices_cache:
            index_file = self.languages_dir / lang / "index.json"
            if index_file.exists():
                with open(index_file, "r", encoding="utf-8") as f:
                    self._indices_cache[lang] = json.load(f)
            else:
                self._indices_cache[lang] = []

        items = [
            item
            for item in self._indices_cache[lang]
            if include_deprecated or self.is_card_active(item)
        ]
        if include_extensions:
            for pack in self._active_extension_packs():
                ext_idx = pack["root"] / "languages" / lang / "index.json"
                if ext_idx.is_file():
                    with open(ext_idx, "r", encoding="utf-8") as f:
                        for item in json.load(f):
                            if include_deprecated or self.is_card_active(item):
                                items.append(item)
        return items

    def get_applicable_indices(
        self,
        lang: str,
        is_jvm: Optional[bool] = None,
        include_deprecated: bool = False,
        enabled_extensions: Optional[Iterable[str]] = None,
        has_c_interface: Optional[bool] = None,
    ) -> Tuple[List[str], List[str]]:
        """Return primary language lines and base language lines for prompt packet.

        ``is_jvm`` is three-state (SR-003 / SD-02: state uncertainty when platform
        unknown):
        - True: JVM platform confirmed — Kotlin/Scala expand the Java base index.
        - False: known non-JVM — Kotlin/Scala do NOT expand the Java base index.
        - None (default, unknown): the Java base index is NOT expanded and the
          returned packet lines carry an explicit "platform unknown" note, so
          the omission is disclosed instead of silently assumed.

        ``has_c_interface`` mirrors that discipline for C++ (SDR21-023: C++ -> C
        only on C-interface/memory signals): True expands the C base index; any
        other value leaves it unloaded with an explicit disclosure note.
        """
        lang = str(lang or "").strip().lower()
        primary_items = self.get_language_index(lang, include_deprecated=include_deprecated)
        primary_lines = [
            f"- {item['id']}: {item['title']} (Sink: {item.get('sink_clue', 'N/A')})"
            for item in primary_items
        ]
        if enabled_extensions is not None or any(
            p.get("enabled") for p in self._extension_packs.values()
        ):
            for pack in self._active_extension_packs(enabled_extensions):
                ext_idx = pack["root"] / "languages" / lang / "index.json"
                if ext_idx.is_file():
                    try:
                        with open(ext_idx, "r", encoding="utf-8") as f:
                            ext_items = json.load(f)
                    except (OSError, ValueError):
                        continue
                    for item in ext_items if isinstance(ext_items, list) else []:
                        if include_deprecated or self.is_card_active(item):
                            primary_lines.append(
                                f"- [EXT:{pack['framework']}] {item['id']}: "
                                f"{item['title']} (Sink: {item.get('sink_clue', 'N/A')})"
                            )

        base_lines: List[str] = []
        if lang in ("kotlin", "scala") and is_jvm is None:
            base_lines.append(
                "- [PLATFORM UNKNOWN] No JVM build evidence (pom.xml / build.gradle / "
                ".sbt / .mvn) was found in the snapshot; whether this Kotlin/Scala "
                "target runs on a JVM is unknown, so the Java base-language index is "
                "NOT loaded. Java-runtime risks may therefore be missed for this "
                "target and are explicitly not claimed (SR-003 / SD-02)."
            )
        elif str(lang or "").strip().lower() == "cpp" and not has_c_interface:
            base_lines.append(
                "- [C BASE NOT LOADED] No C-interface/memory signal (extern \"C\" / "
                "malloc-family / string.h-style calls) was detected in this snapshot's "
                "C++ sources or .h headers, so the C base-language index is NOT loaded "
                "for this C++ target (SDR21-023 platform conditioning). C-runtime "
                "risks may therefore be missed and are explicitly not claimed."
            )
        else:
            base_langs = _resolve_base_languages(
                lang, platform_is_jvm=bool(is_jvm), has_c_interface=bool(has_c_interface)
            )
            for base in base_langs:
                base_items = self.get_language_index(
                    base, include_deprecated=include_deprecated
                )
                for item in base_items:
                    base_lines.append(f"- [{base.upper()}] {item['id']}: {item['title']}")

        return primary_lines, base_lines

    def get_card(
        self, card_id: str, include_extensions: bool = True
    ) -> Optional[Dict[str, Any]]:
        """Load card by ID (e.g. py-01, c-03, or enabled extension card)."""
        if card_id in self._cards_cache:
            return self._cards_cache[card_id]

        for card_path in glob.glob(str(self.languages_dir / "*" / f"{card_id}.json")):
            with open(card_path, "r", encoding="utf-8") as f:
                card = json.load(f)
                self._cards_cache[card_id] = card
                return card

        if include_extensions:
            for pack in self._active_extension_packs():
                for card_path in glob.glob(
                    str(pack["root"] / "languages" / "*" / f"{card_id}.json")
                ):
                    with open(card_path, "r", encoding="utf-8") as f:
                        return json.load(f)

        return None

    def get_all_cards_for_language(
        self,
        lang: str,
        include_deprecated: bool = False,
        include_extensions: bool = False,
    ) -> List[Dict[str, Any]]:
        """Load cards for a language (active by default; incremental without hard cap)."""
        cards: List[Dict[str, Any]] = []
        lang_dir = self.languages_dir / lang
        if lang_dir.exists():
            for card_path in sorted(glob.glob(str(lang_dir / "*.json"))):
                fname = os.path.basename(card_path)
                if fname in ("index.json", "signals.json"):
                    continue
                with open(card_path, "r", encoding="utf-8") as f:
                    card = json.load(f)
                if include_deprecated or self.is_card_active(card):
                    cards.append(card)

        if include_extensions:
            for pack in self._active_extension_packs():
                ext_dir = pack["root"] / "languages" / lang
                if not ext_dir.exists():
                    continue
                for card_path in sorted(glob.glob(str(ext_dir / "*.json"))):
                    fname = os.path.basename(card_path)
                    if fname in ("index.json", "signals.json", "manifest.json"):
                        continue
                    with open(card_path, "r", encoding="utf-8") as f:
                        card = json.load(f)
                    if include_deprecated or self.is_card_active(card):
                        cards.append(card)
        return cards

    def get_signals_for_language(
        self,
        lang: str,
        include_deprecated: bool = False,
        include_extensions: bool = False,
    ) -> List[Dict[str, Any]]:
        """Return active regex signal rules defined for language (and enabled extensions)."""
        if lang not in self._signals_cache:
            sig_file = self.languages_dir / lang / "signals.json"
            if sig_file.exists():
                with open(sig_file, "r", encoding="utf-8") as f:
                    self._signals_cache[lang] = json.load(f)
            else:
                self._signals_cache[lang] = []

        signals = [
            sig
            for sig in self._signals_cache[lang]
            if include_deprecated or self.is_card_active(sig)
        ]
        if include_extensions:
            for pack in self._active_extension_packs():
                ext_sig = pack["root"] / "languages" / lang / "signals.json"
                if ext_sig.is_file():
                    with open(ext_sig, "r", encoding="utf-8") as f:
                        for sig in json.load(f):
                            if include_deprecated or self.is_card_active(sig):
                                signals.append(sig)
        return signals
