r"""Asset-verified item/skill catalogs parsed directly from the client .pak archives (M-11).

Triple filter required by the 2013 TW client:
  1. `itemshop.txt` in `item_text.pak` (client sub_557630 / sub_5E9BF0 name lookup: an
     unknown ItemCode aborts 6011/6017 avatar assembly with "Item load failed : %d").
  2. `i<code>.bml` present in any `item*.pak` (XOR-0xFF XML with <channel> and
     <character type="N">, decoded as CP950 before XML parsing). Item .bml files are split
     across ~200 item*.pak archives;
     later numeric archives override earlier ones for the same code.
  3. Every <mesh>/<texture> referenced for the target char_type exists in the VFS:
     `<head>\<tail>` resolves to `<head>.pak` entry `<tail>` first (e.g. res02.pak,
     res_char_fix.pak); `res\...` has NO res.pak in this build and resolves as a virtual
     root across all archives (e.g. res\M_CP_hair.smd -> res15.pak entry m_cp_hair.smd).

Legacy 2005 Korean basics (100401/310001/400001/510101) pass filter #1+#2 but have ZERO
asset-complete char_types and are therefore rejected here.

IMPORTANT (pricing): official prices/level gates lived in the official server DB, NOT in
the .pak files (6068 @49/@53 and 6080 carry prices from the server). The prices below are
explicit private-server defaults defined as constants so BP earned from matches (M-17)
can actually be spent; every 5th code (code % 5 == 0) is SP-priced so both currencies
have a real sink. Documented in docs/08 (H-30).
"""
from __future__ import annotations

import logging
import mmap
import re
import struct
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Iterable

from server.protocol import ENCODING, MAX_CHAR_LEVEL, ROOT

LOG = logging.getLogger("fs_catalog")

# Private-server shop pricing defaults (official prices were server-side only).
CHANNEL_BASE_BP: dict[int, int] = {
    1: 2000,   # hair
    2: 1500,   # face / skin overlay
    4: 3000,   # top
    8: 3000,   # bottom
    12: 5000,  # suit (top + bottom)
    16: 2500,  # shoes
}
DEFAULT_ACCESSORY_BP = 1500
SP_PRICE_DIVISOR = 100  # SP-priced items (code % 5 == 0): price_sp = max(10, bp // 100)
SELL_REFUND_DIVISOR = 5  # MyItemShop op=4 sell refund in BP = max(1, bp_equiv // 5)

# Skill / training private-server prices (official prices were server-side only).
TRAINING_BASE_BP = 1000
TRAINING_TIER_STEP_BP = 500  # Training I..V: 1000 / 1500 / 2000 / 2500 / 3000 BP
TRAINING_TIER_REQ_LEVEL = (1, 5, 10, 15, 20)
SKILL_BASE_BP = 3000
FREESTYLE_BASE_BP = 5000

# 6068/MyItemShop category kind (sub_556E30 L177476 uses S[2] directly; MyItemShop tab
# switch at L409975..410010 maps radio 0..8 -> kind {0,4,1,2,3,5,6,7,8}).
CHANNEL_TO_SHOP_KIND: tuple[tuple[int, int], ...] = (
    (12, 4),   # top+bottom suit
    (1, 1),    # hair
    (4, 2),    # top
    (8, 3),    # bottom
    (16, 5),   # shoes
    (2, 6),    # face/head accessory
)
SHOP_KIND_TO_CHANNELS: dict[int, frozenset[int]] = {
    1: frozenset({1}),
    2: frozenset({4}),
    3: frozenset({8}),
    4: frozenset({12, 4 | 8}),
    5: frozenset({16}),
    6: frozenset(),  # populated dynamically for accessory channels
    7: frozenset(),  # tattoo channels (not separately tagged in .bml)
    8: frozenset(),  # other / misc
}
MYITEM_PAGE_SIZE = 15   # sub_749330 L410143: (total - 1) / 15 + 1
SKILL_PAGE_SIZE = 6     # sub_8576F0: (total - 1) / 6 + 1
MAX_6068_PER_PACKET = 74  # floor((8192 - 12) / 110) = 74 (client 8196B pop buffer)
MAX_SKILL_SLOTS = 5       # base slots per skill/freestyle row; 6116 slot_cnt MUST be <= 20
MAX_OWNED_ITEMS = 500     # per-character inventory cap (6066 paging + abuse guard)


def shop_kind_for_channel(channel: int) -> int:
    ch = int(channel)
    for mask, kind in CHANNEL_TO_SHOP_KIND:
        if ch == mask:
            return kind
    if 32 <= ch <= 4096 and (ch & (ch - 1)) == 0:
        return 6  # single-bit accessory slots
    return 8


def channel_matches_kind(channel: int, kind: int) -> bool:
    """Whether an item of <channel> belongs to MyItemShop/ItemShop category `kind` (0=all)."""
    if kind in (0, 12):
        return True
    return shop_kind_for_channel(channel) == kind


@dataclass(frozen=True)
class ShopItem:
    code: int
    name: str
    channel: int
    kind: int
    valid_types: frozenset[int]
    price_bp: int
    price_sp: int
    req_level: int = 1
    owned: bool = False  # populated per-request via replace() for 6068 S[32] badge

    @property
    def coin_opt(self) -> int:
        """6080 opt / 6069 coin enum: 0=BP, 1=SP, 2=trophy (OPPOSITE of 6068 @49!)."""
        return 1 if self.price_sp > 0 else 0

    @property
    def coin_6068(self) -> int:
        """6068 @49 (S[25]) card currency enum: 0=SP, 1=BP, 2=trophy."""
        return 0 if self.price_sp > 0 else 1

    @property
    def price(self) -> int:
        return self.price_sp if self.price_sp > 0 else self.price_bp

    @property
    def bp_equivalent(self) -> int:
        return self.price_bp if self.price_bp > 0 else self.price_sp * SP_PRICE_DIVISOR

    @property
    def sell_bp(self) -> int:
        return max(1, self.bp_equivalent // SELL_REFUND_DIVISOR)

    @property
    def gender(self) -> int:
        """6067 gender filter: 0=male-only list, 1=female-only list."""
        has_male = bool(self.valid_types & {1, 2, 3})
        has_female = bool(self.valid_types & {4, 5})
        if has_female and not has_male:
            return 1
        return 0


@dataclass(frozen=True)
class SkillDef:
    type: int       # 1=training, 2=skill, 3=freestyle
    id: int
    kind: int       # 6105/6106 tab: 1=training, 2=skill, 3=freestyle
    name: str
    price_bp: int
    price_sp: int
    req_level: int
    req_id: int = -1  # prerequisite skill id of the same type (-1 = none)

    @property
    def coin_opt(self) -> int:
        return 1 if self.price_sp > 0 else 0

    @property
    def price(self) -> int:
        return self.price_sp if self.price_sp > 0 else self.price_bp


@dataclass(frozen=True)
class Catalog:
    items: dict[int, ShopItem]
    all_text_codes: frozenset[int]
    skills: dict[tuple[int, int], SkillDef]
    curse_words: frozenset[str]

    def get_item(self, code: int) -> ShopItem | None:
        return self.items.get(int(code))

    def supports(self, code: int, char_type: int) -> bool:
        it = self.items.get(int(code))
        return it is not None and int(char_type) in it.valid_types

    def get_skill(self, skill_type: int, skill_id: int) -> SkillDef | None:
        return self.skills.get((int(skill_type), int(skill_id)))

    def skills_for_kind(self, kind: int) -> list[SkillDef]:
        return sorted(
            (s for s in self.skills.values() if s.kind == kind),
            key=lambda s: (s.req_level, s.id),
        )

    def is_cursed(self, name: str) -> bool:
        low = name.casefold()
        return any(w in low for w in self.curse_words if w)


def _item_pak_sort_key(p: Path) -> tuple[int, int, str]:
    m = re.fullmatch(r"item(\d*)\.pak", p.name, re.IGNORECASE)
    if m:
        return (0, int(m.group(1)) if m.group(1) else -1, p.name.casefold())
    return (1, 0, p.name.casefold())


def _scan_vfs(root: Path) -> tuple[dict[str, frozenset[str]], frozenset[str], dict[int, bytes], dict[str, bytes]]:
    by_pak: dict[str, set[str]] = {}
    any_entry: set[str] = set()
    item_blobs: dict[int, bytes] = {}
    special_blobs: dict[str, bytes] = {}
    wanted_text = {"itemshop.txt", "skillshop.txt", "trainingshop.txt", "curse.txt"}
    paks = sorted(root.glob("*.pak"), key=_item_pak_sort_key)
    for p in paks:
        try:
            with p.open("rb") as f:
                if p.stat().st_size < 44:
                    continue
                with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                    if mm[:4] != b"PGFN":
                        continue
                    (count,) = struct.unpack_from("<I", mm, 24)
                    off = 28
                    limit = len(mm) - 16
                    names: set[str] = set()
                    is_item_pak = p.name.lower().startswith("item")
                    for _ in range(count):
                        if off + 16 > limit:
                            break
                        nlen, start, length, nxt = struct.unpack_from("<IIII", mm, off)
                        if nlen == 0 or nlen > 512 or nxt <= off or nxt > limit:
                            break
                        nm = (
                            mm[off + 16 : off + 16 + nlen]
                            .rstrip(b"\x00")
                            .decode(ENCODING, errors="replace")
                            .replace("\\", "/")
                            .lstrip("/")
                            .casefold()
                        )
                        names.add(nm)
                        any_entry.add(nm)
                        base = nm.rsplit("/", 1)[-1]
                        if is_item_pak and base.startswith("i") and base.endswith(".bml") and base[1:-4].isdigit():
                            item_blobs[int(base[1:-4])] = bytes(mm[start : start + length])
                        if base in wanted_text:
                            # Later archives override earlier ones (matches VFS priority).
                            special_blobs[base] = bytes(mm[start : start + length])
                        off = nxt
                    by_pak[p.stem.casefold()] = names
        except (OSError, ValueError, struct.error) as exc:
            LOG.warning("skipping unreadable pak %s: %s", p.name, exc)
    return (
        {k: frozenset(v) for k, v in by_pak.items()},
        frozenset(any_entry),
        item_blobs,
        special_blobs,
    )


def _decode_bml(raw: bytes) -> str:
    """Undo the optional BML XOR layer and decode the client's CP950 XML bytes."""
    stripped = raw.lstrip()
    xml_bytes = raw if stripped.startswith(b"<") else bytes(b ^ 0xFF for b in raw)
    return xml_bytes.decode(ENCODING)


@lru_cache(maxsize=1)
def load_catalog(root: Path = ROOT) -> Catalog:
    t0 = time.monotonic()
    by_pak, any_entry, item_blobs, texts = _scan_vfs(root)

    def asset_ok(ref: str) -> bool:
        cleaned = ref.strip().replace("\\", "/")
        q = cleaned.lstrip("./").casefold()
        if not q:
            return True
        head, sep, tail = q.partition("/")
        if sep and head in by_pak and tail in by_pak[head]:
            return True
        if q in any_entry or (sep and tail in any_entry):
            return True
        candidate = root / cleaned
        try:
            candidate.resolve().relative_to(root.resolve())
        except ValueError:
            return False
        return candidate.is_file()

    text_names: dict[int, str] = {}
    raw_shop = texts.get("itemshop.txt", b"")
    for line in raw_shop.decode(ENCODING, errors="replace").splitlines()[1:]:
        parts = line.split("\t")
        first = parts[0].strip()
        if first.isdigit():
            code = int(first)
            name = parts[2].strip() if len(parts) > 2 else ""
            text_names.setdefault(code, name)

    items: dict[int, ShopItem] = {}
    for code, raw in item_blobs.items():
        if code not in text_names:
            continue
        try:
            xml_root = ET.fromstring(_decode_bml(raw))
        except (ET.ParseError, UnicodeDecodeError):
            # Ignore malformed or unsupported asset metadata; never broaden the catalog.
            continue
        ch_el = xml_root.find("channel")
        try:
            channel = int((ch_el.text or "0").strip()) if ch_el is not None else 0
        except ValueError:
            channel = 0
        if channel <= 0:
            continue
        good_types: set[int] = set()
        for ch in xml_root.iter("character"):
            try:
                ctype = int(ch.get("type", "0"))
            except ValueError:
                continue
            if not 1 <= ctype <= 5:
                continue
            refs = [
                (el.text or "")
                for el in ch.iter()
                if el.tag.lower() in ("mesh", "texture") and (el.text or "").strip()
            ]
            if refs and all(asset_ok(r) for r in refs):
                good_types.add(ctype)
        if not good_types:
            continue
        name = text_names[code]
        if not name or name == "--":
            continue
        base_bp = CHANNEL_BASE_BP.get(channel, DEFAULT_ACCESSORY_BP)
        if len(good_types) == 1:
            base_bp = int(base_bp * 1.25)
        if code % 5 == 0:
            price_bp, price_sp = 0, max(10, base_bp // SP_PRICE_DIVISOR)
        else:
            price_bp, price_sp = base_bp, 0
        items[code] = ShopItem(
            code=code,
            name=name,
            channel=channel,
            kind=shop_kind_for_channel(channel),
            valid_types=frozenset(good_types),
            price_bp=price_bp,
            price_sp=price_sp,
            req_level=1,
        )

    skills: dict[tuple[int, int], SkillDef] = {}
    raw_train = texts.get("trainingshop.txt", b"").decode(ENCODING, errors="replace")
    for line in raw_train.splitlines()[1:]:
        parts = line.split("\t")
        if not parts or not parts[0].strip().isdigit():
            continue
        tid = int(parts[0].strip())
        name = parts[1].strip() if len(parts) > 1 else f"Training {tid}"
        tier = tid % 5
        req_lv = TRAINING_TIER_REQ_LEVEL[tier]
        bp = TRAINING_BASE_BP + TRAINING_TIER_STEP_BP * tier
        req_id = tid - 1 if tier > 0 else -1
        skills[(1, tid)] = SkillDef(
            type=1, id=tid, kind=1, name=name,
            price_bp=bp, price_sp=0, req_level=req_lv, req_id=req_id,
        )

    raw_skills = texts.get("skillshop.txt", b"").decode(ENCODING, errors="replace")
    for line in raw_skills.splitlines()[1:]:
        parts = line.split("\t")
        if len(parts) < 3 or not parts[0].strip().isdigit() or not parts[1].strip().isdigit():
            continue
        sid, skind = int(parts[0].strip()), int(parts[1].strip())
        if skind not in (2, 3):
            continue
        name = parts[2].strip()
        if not name or name == "--":
            continue
        # Client sub_5EA1A0 looks up "skill" section key "<id>+<type>"; both type 2 and 3
        # entries in skillshop.txt use their Kind column as `type`.
        req_lv = 1 + (sid // 8) * 5
        base = SKILL_BASE_BP if skind == 2 else FREESTYLE_BASE_BP
        bp = base + (sid // 8) * 1000
        skills[(skind, sid)] = SkillDef(
            type=skind, id=sid, kind=skind, name=name,
            price_bp=bp, price_sp=0, req_level=min(MAX_CHAR_LEVEL, req_lv), req_id=-1,
        )

    curse: set[str] = set()
    raw_curse = texts.get("curse.txt", b"").decode(ENCODING, errors="replace")
    for line in raw_curse.splitlines():
        w = line.split("\t", 1)[0].strip().casefold()
        # Ignore 1-char punctuation tokens from curse.txt (e.g. ';') so normal names pass.
        if w and not w.startswith(";") and any(c.isalnum() for c in w):
            curse.add(w)

    elapsed = time.monotonic() - t0
    LOG.info(
        "catalog loaded in %.2fs: %d/%d shop items (asset-verified), %d skills/trainings, %d curse words",
        elapsed, len(items), len(text_names), len(skills), len(curse),
    )
    return Catalog(
        items=items,
        all_text_codes=frozenset(text_names),
        skills=skills,
        curse_words=frozenset(curse),
    )


def filter_items_for_char(
    items: Iterable[int],
    char_type: int | None = None,
    *,
    special_effects: frozenset[int] = frozenset(),
) -> tuple[int, ...]:
    """Triple-filtered, deduplicated item tuple safe for 6011/6017/6100/6102."""
    cat = load_catalog(ROOT)
    out: list[int] = []
    seen: set[int] = set()
    occupied_channels: set[int] = set()
    for raw in items:
        try:
            code = int(raw)
        except (TypeError, ValueError):
            continue
        if code <= 0 or code in seen:
            continue
        if code in special_effects:
            seen.add(code)
            out.append(code)
            continue
        it = cat.items.get(code)
        if it is None:
            continue
        if char_type is not None and char_type not in it.valid_types:
            continue
        # Never emit two items on the exact same equipment channel in 6011/6017.
        if it.channel in occupied_channels:
            continue
        occupied_channels.add(it.channel)
        seen.add(code)
        out.append(code)
    return tuple(out)


def channel_of(code: int) -> int:
    it = load_catalog(ROOT).items.get(int(code))
    return it.channel if it is not None else 0
