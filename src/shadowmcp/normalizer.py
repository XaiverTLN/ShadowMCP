"""Bounded Stage 0 normalization for untrusted MCP arguments and tool output."""

from __future__ import annotations

import base64
import binascii
import ipaddress
import json
import ntpath
import posixpath
import re
import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote

MAX_DEPTH = 8
MAX_STRING_BYTES = 64 * 1024
MAX_ITEMS = 4096
MAX_DECODE_BYTES = 16 * 1024
ZERO_WIDTH = frozenset("\u200b\u200c\u200d\u2060\ufeff")
_B64_CANDIDATE = re.compile(r"(?<![A-Za-z0-9_+/-])[A-Za-z0-9_+/-]{24,}={0,2}(?![A-Za-z0-9_+/-])")
_HEX_CANDIDATE = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{32,}(?![0-9A-Fa-f])")
_IP_CANDIDATE = re.compile(r"(?<![A-Za-z0-9])(?:0x[0-9a-fA-F]{1,8}|[0-9]{8,10}|(?:\[?[0-9a-fA-F:]{0,39}:[0-9a-fA-F:.]{1,45}\]?)|(?:\d{1,3}\.){3}\d{1,3})(?![A-Za-z0-9])")
_PATH_CANDIDATE = re.compile(r"(?:[A-Za-z]:[\\/]|/|\\\\)[^\s\"']{1,2048}")


@dataclass(frozen=True)
class NormalizedPayload:
    """Original and normalized text views used by deterministic rules."""

    raw_texts: tuple[str, ...]
    views: tuple[str, ...]
    text: str
    obfuscated: bool
    truncated: bool
    item_count: int


def _bounded_text(text: str, max_bytes: int) -> tuple[str, bool]:
    raw = text.encode("utf-8", errors="replace")
    if len(raw) <= max_bytes:
        return text, False
    return raw[:max_bytes].decode("utf-8", errors="ignore"), True


def extract_strings(value: Any, *, max_depth: int = MAX_DEPTH,
                    max_string_bytes: int = MAX_STRING_BYTES,
                    max_items: int = MAX_ITEMS) -> tuple[list[str], bool]:
    """Extract strings from JSON-like data with depth, size, and item limits."""
    result: list[str] = []
    seen: set[int] = set()
    truncated = False
    visited = 0

    def visit(item: Any, depth: int) -> None:
        nonlocal truncated, visited
        if visited >= max_items:
            truncated = True
            return
        visited += 1
        if isinstance(item, str):
            bounded, cut = _bounded_text(item, max_string_bytes)
            result.append(bounded)
            truncated = truncated or cut
            return
        if depth >= max_depth or not isinstance(item, (dict, list, tuple, set)):
            if isinstance(item, (dict, list, tuple, set)):
                truncated = True
            return
        ident = id(item)
        if ident in seen:
            truncated = True
            return
        seen.add(ident)
        values: Iterable[Any]
        if isinstance(item, dict):
            values = (part for pair in item.items() for part in pair)
        else:
            values = iter(item)
        for child in values:
            visit(child, depth + 1)
            if visited >= max_items:
                truncated = True
                break
        seen.discard(ident)

    visit(value, 0)
    return result, truncated


def normalize_unicode(text: str) -> tuple[str, bool]:
    """Apply NFKC and remove invisible Unicode formatting controls."""
    normalized = unicodedata.normalize("NFKC", text)
    cleaned = "".join(ch for ch in normalized if ch not in ZERO_WIDTH and unicodedata.category(ch) != "Cf")
    return cleaned, cleaned != normalized


def _decode_candidates(text: str) -> list[str]:
    decoded: list[str] = []
    for pattern, decoder in ((_B64_CANDIDATE, "base64"), (_HEX_CANDIDATE, "hex")):
        for match in pattern.finditer(text):
            token = match.group(0)
            try:
                if decoder == "base64":
                    data = base64.urlsafe_b64decode(token + "=" * (-len(token) % 4))
                else:
                    data = binascii.unhexlify(token)
                if not data or len(data) > MAX_DECODE_BYTES:
                    continue
                candidate = data.decode("utf-8")
                printable = sum(ch.isprintable() or ch in "\r\n\t" for ch in candidate)
                if candidate and printable / len(candidate) >= 0.85:
                    decoded.append(candidate)
            except (ValueError, UnicodeDecodeError, binascii.Error):
                continue
    return decoded


def normalized_ip_views(text: str) -> list[str]:
    """Return canonical IP literals, including decimal/hex and mapped forms."""
    values: list[str] = []
    for match in _IP_CANDIDATE.finditer(text):
        token = match.group(0).strip("[]")
        address: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
        try:
            if token.lower().startswith("0x"):
                address = ipaddress.ip_address(int(token, 16))
            elif token.isdigit() and len(token) >= 8:
                address = ipaddress.ip_address(int(token, 10))
            else:
                address = ipaddress.ip_address(token)
        except (ValueError, OverflowError):
            continue
        values.append(str(address))
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            values.append(str(address.ipv4_mapped))
    return values


def normalize_text(text: str) -> tuple[list[str], bool]:
    """Return inspection views and whether invisible characters were removed."""
    bounded, truncated = _bounded_text(text, MAX_STRING_BYTES)
    unicode_text, obfuscated = normalize_unicode(bounded)
    views = [unicode_text]
    decoded_any = False
    current = unicode_text
    for _ in range(2):
        decoded = unquote(current)
        if decoded == current:
            break
        decoded_any = True
        current, _ = normalize_unicode(decoded)
        views.append(current)

    for path_match in _PATH_CANDIDATE.finditer(current):
        path = path_match.group(0).rstrip(".,;)")
        views.append(posixpath.normpath(path))
        windows_path = ntpath.normpath(path)
        if windows_path != path:
            views.append(windows_path)
    decoded_candidates = _decode_candidates(current)
    views.extend(normalize_unicode(candidate)[0] for candidate in decoded_candidates)
    views.extend(normalized_ip_views(" ".join(views)))

    deduplicated: list[str] = []
    seen: set[str] = set()
    for view in views:
        if view and view not in seen:
            deduplicated.append(view)
            seen.add(view)
    return deduplicated, obfuscated or truncated or decoded_any or bool(decoded_candidates)


def normalize_payload(value: Any) -> NormalizedPayload:
    """Normalize a JSON-like payload and preserve raw text for comparisons."""
    raw_texts, truncated = extract_strings(value)
    views: list[str] = []
    obfuscated = False
    for raw in raw_texts:
        normalized, changed = normalize_text(raw)
        views.extend(normalized)
        obfuscated = obfuscated or changed
    # Retain bounded JSON serialization so key names and scalar values are visible
    # to rules that operate on the original argument structure.
    try:
        serialized, cut = _bounded_text(json.dumps(value, ensure_ascii=False, sort_keys=True, default=str), MAX_STRING_BYTES)
        views.append(serialized)
        truncated = truncated or cut
    except (TypeError, ValueError, RecursionError):
        truncated = True
    deduplicated = tuple(dict.fromkeys(view for view in views if view))
    return NormalizedPayload(tuple(raw_texts), deduplicated, "\n".join(deduplicated),
                             obfuscated or truncated, truncated, len(raw_texts))
