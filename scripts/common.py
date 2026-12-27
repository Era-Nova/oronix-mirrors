#!/usr/bin/env python3
"""Shared constants, URL/IP/SSRF/pubkey/ID validators, and deterministic I/O helpers.

Enforces every rule in the frozen Oronix Mirrors Catalog v1 contract verbatim.
Zero third-party dependencies — Python 3.10+ standard library only.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

REPO_ROOT = Path(__file__).resolve().parent.parent

CATALOG_FORMAT = "oronix-mirrors"
CATALOG_SCHEMA_VERSION = 1
OFFICIAL_CATALOG_ID = "era-nova-official"
MAX_CATALOG_BYTES = 512 * 1024  # 512 KiB
MAX_URL_LEN = 2048
MAX_FLAKE_URL_LEN = 512

# Hard array caps (frozen Stage 0 contract)
MAX_MIRRORS = 32
MAX_GITHUB_MIRRORS = 16
MAX_EXTRA_CACHES = 16
MAX_PACKAGE_SOURCES = 32
MAX_TEMPLATE_SOURCES = 16
MAX_PROFILES = 16

# Strict identifier & timestamp regexes
CATALOG_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,39}$")
ITEM_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$")
PACKAGE_SOURCE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")
REGION_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,15}$")
ISO_UTC_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
LANG_KEY_RE = re.compile(r"^(?:\*|[a-z]{2,3}(?:-[A-Za-z0-9]{2,8})*)$")
HOSTNAME_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.?$"
)

VALID_GITHUB_MIRROR_MODES = frozenset({"auto", "direct", "custom"})
RESERVED_MIRROR_IDS = frozenset({"manual"})
RESERVED_PACKAGE_SOURCE_IDS = frozenset({"nixos-unstable"})
RESERVED_MINIMAL_TEMPLATE_IDS = frozenset({"minimal", "builtin_minimal"})
OFFICIAL_TEMPLATE_SOURCE_ID = "official"
OFFICIAL_TEMPLATE_URL_RE = re.compile(
    r"^https://raw\.githubusercontent\.com/(?:Era-Nova|qrzbing)/oronix-packages/(?:main|master)/templates/index\.json$"
)

FIRST_PARTY_GITHUB_HOSTS = frozenset(
    {
        "github.com",
        "api.github.com",
        "raw.githubusercontent.com",
        "gist.githubusercontent.com",
        "codeload.github.com",
    }
)

_GITHUB_OWNER_RE = re.compile(r"^[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,98}[A-Za-z0-9_])?$")
_GITHUB_REPO_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$")
_GITHUB_REF_SEG_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.+-]{0,199}$")
_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_NAR_HASH_RE = re.compile(r"^sha256-[A-Za-z0-9+/=]{44}$")


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def dump_json(obj: Any) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=False) + "\n"


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dump_json(obj), encoding="utf-8")


def is_strict_int(val: Any) -> bool:
    """Return True if val is an int and NOT a bool."""
    return isinstance(val, int) and not isinstance(val, bool)


def validate_safe_text(
    val: Any,
    context: str,
    *,
    required: bool = True,
    max_len: int = 512,
) -> list[str]:
    if not isinstance(val, str):
        return [f"{context}: must be a string"]
    if required and not val.strip():
        return [f"{context}: must be a non-empty string"]
    if len(val) > max_len:
        return [f"{context}: exceeds max length {max_len}"]
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in val):
        return [f"{context}: control characters forbidden"]
    return []


def _parse_ipv4_part(part: str) -> int | None:
    if not part or len(part) > 16:
        return None
    radix = 10
    start = 0
    if part.startswith(("0x", "0X")):
        radix = 16
        start = 2
    elif len(part) > 1 and part[0] == "0":
        radix = 8
        start = 1
    if start >= len(part):
        return None
    try:
        val = int(part[start:], radix)
    except ValueError:
        return None
    if val < 0 or val > 0xFFFFFFFF:
        return None
    return val


def parse_inet_aton_ipv4(host: str) -> int | None:
    """Parse dotted/shorthand/octal/hex/integer IPv4 literals (inet_aton rules) into uint32."""
    parts = host.split(".")
    if not (1 <= len(parts) <= 4):
        return None
    vals: list[int] = []
    for p in parts:
        v = _parse_ipv4_part(p)
        if v is None:
            return None
        vals.append(v)
    n = len(vals)
    for i in range(n - 1):
        if vals[i] > 255:
            return None
    max_last = (0xFFFFFFFF, 0xFFFFFF, 0xFFFF, 255)[n - 1]
    if vals[-1] > max_last:
        return None
    if n == 1:
        return vals[0]
    if n == 2:
        return (vals[0] << 24) | vals[1]
    if n == 3:
        return (vals[0] << 24) | (vals[1] << 16) | vals[2]
    return (vals[0] << 24) | (vals[1] << 16) | (vals[2] << 8) | vals[3]


def is_public_ipv4_int(ip4: int) -> bool:
    """Return True iff uint32 IPv4 is globally routable (rejects private/loopback/CGNAT/link-local/etc.)."""
    if ip4 < 0 or ip4 > 0xFFFFFFFF:
        return False
    b0 = (ip4 >> 24) & 0xFF
    b1 = (ip4 >> 16) & 0xFF
    if b0 in (0, 10, 127) or b0 >= 224:
        return False
    if b0 == 100 and 64 <= b1 <= 127:  # 100.64.0.0/10 (RFC 6598 CGNAT)
        return False
    if b0 == 169 and b1 == 254:  # 169.254.0.0/16 (link-local / cloud IMDS)
        return False
    if b0 == 172 and 16 <= b1 <= 31:  # 172.16.0.0/12 (RFC 1918)
        return False
    if b0 == 192 and b1 == 168:  # 192.168.0.0/16 (RFC 1918)
        return False
    if b0 == 198 and b1 in (18, 19):  # 198.18.0.0/15 (benchmarking)
        return False
    return True


def _strip_host_decorations(raw_host: str) -> str:
    h = raw_host.strip()
    if h.startswith("[") and h.endswith("]") and len(h) >= 2:
        h = h[1:-1]
    if "%" in h:
        h = h.split("%", 1)[0]
    h = h.lower()
    while h.endswith("."):
        h = h[:-1]
    return h


def is_loopback_or_unspecified_host(raw_host: str) -> bool:
    """Matches MirrorLogic.isLoopbackOrUnspecifiedHost(rawHost) verbatim."""
    if not isinstance(raw_host, str):
        return True
    h = _strip_host_decorations(raw_host)
    if not h:
        return True
    if h == "localhost" or h.endswith(".localhost"):
        return True
    if ":" in h:
        try:
            addr = ipaddress.IPv6Address(h)
        except ValueError:
            return True  # fail closed on malformed IPv6 literal
        raw = addr.packed
        if raw[:10] == b"\x00" * 10:
            if raw[10:12] == b"\xff\xff":
                o0 = raw[12]
                return o0 in (0, 127)
            if raw[10:12] == b"\x00\x00":
                if raw[12:15] == b"\x00\x00\x00" and raw[15] in (0, 1):
                    return True
                o0 = raw[12]
                return o0 in (0, 127)
        return False
    ip4 = parse_inet_aton_ipv4(h)
    if ip4 is not None:
        o0 = (ip4 >> 24) & 0xFF
        return o0 in (0, 127)
    return False


def is_non_public_ip_host(raw_host: str) -> bool:
    """Return True if raw_host is an IP literal (or malformed IPv6) outside globally routable space."""
    if not isinstance(raw_host, str):
        return True
    h = _strip_host_decorations(raw_host)
    if not h:
        return True
    if ":" in h:
        try:
            addr = ipaddress.IPv6Address(h)
        except ValueError:
            return True  # fail closed on malformed IPv6 literal
        raw = addr.packed
        if raw == b"\x00" * 16 or raw == b"\x00" * 15 + b"\x01":
            return True
        if (raw[0] & 0xFE) == 0xFC:  # fc00::/7 ULA
            return True
        if raw[0] == 0xFE and (raw[1] & 0xC0) == 0x80:  # fe80::/10 link-local
            return True
        if raw[0] == 0xFE and (raw[1] & 0xC0) == 0xC0:  # fec0::/10 deprecated site-local
            return True
        if raw[0] == 0xFF:  # ff00::/8 multicast
            return True
        if raw[:10] == b"\x00" * 10 and raw[10:12] in (b"\xff\xff", b"\x00\x00"):
            embedded = int.from_bytes(raw[12:16], "big")
            return not is_public_ipv4_int(embedded)
        if raw[:12] == b"\x00\x64\xff\x9b" + b"\x00" * 8:  # 64:ff9b::/96 NAT64
            embedded = int.from_bytes(raw[12:16], "big")
            return not is_public_ipv4_int(embedded)
        if (
            addr.is_loopback
            or addr.is_unspecified
            or addr.is_private
            or addr.is_link_local
            or addr.is_multicast
            or addr.is_reserved
        ):
            return True
        return False

    ip4 = parse_inet_aton_ipv4(h)
    if ip4 is not None:
        return not is_public_ipv4_int(ip4)
    return False


def _extract_authority(url: str) -> str:
    idx = url.find("://")
    if idx < 0:
        return ""
    rest = url[idx + 3 :]
    end = len(rest)
    for sep in ("/", "?", "#"):
        pos = rest.find(sep)
        if 0 <= pos < end:
            end = pos
    return rest[:end]


def validate_https_url(
    raw: Any,
    context: str,
    *,
    allow_empty: bool = False,
    allow_trailing_slash: bool = True,
    allow_query: bool = True,
    forbid_first_party_github: bool = False,
) -> list[str]:
    """Validate an HTTPS URL against the Stage 0 strict anti-SSRF contract."""
    if not isinstance(raw, str):
        return [f"{context}: URL must be a string"]
    if raw == "":
        return [] if allow_empty else [f"{context}: URL must not be empty"]
    if len(raw) > MAX_URL_LEN:
        return [f"{context}: URL exceeds max length {MAX_URL_LEN}"]
    for ch in raw:
        code = ord(ch)
        if code <= 0x20 or code >= 0x7F or ch in ('"', "'", "\\", "#"):
            return [f"{context}: URL contains forbidden character {ch!r}"]
    if not raw.startswith("https://"):
        return [f"{context}: URL must start with 'https://', got {raw!r}"]
    if not allow_trailing_slash and raw.endswith("/"):
        return [f"{context}: URL must not end with a trailing slash: {raw!r}"]

    authority = _extract_authority(raw)
    if not authority:
        return [f"{context}: URL missing authority/host"]
    if "@" in authority:
        return [f"{context}: URL userinfo ('@') is forbidden"]
    if "%" in authority:
        return [f"{context}: percent-encoding or zone ID in authority is forbidden"]

    try:
        parsed = urlsplit(raw)
        port = parsed.port
    except ValueError as exc:
        return [f"{context}: malformed URL authority/port: {exc}"]

    if parsed.scheme != "https":
        return [f"{context}: URL scheme must be 'https'"]
    if parsed.username is not None or parsed.password is not None:
        return [f"{context}: URL userinfo is forbidden"]
    if not allow_query and ("?" in raw or parsed.query):
        return [f"{context}: URL query ('?') is forbidden"]
    if parsed.fragment:
        return [f"{context}: URL fragment ('#') is forbidden"]
    if port is not None and not (1 <= port <= 65535):
        return [f"{context}: invalid port {port}"]

    host = parsed.hostname
    if not host:
        return [f"{context}: URL missing hostname"]

    # Reject malformed IPv6 brackets in authority
    raw_host_part = authority
    if raw_host_part.startswith("["):
        if "]" not in raw_host_part:
            return [f"{context}: malformed IPv6 bracket syntax"]
    elif ":" in host:
        return [f"{context}: unbracketed IPv6 host"]

    if is_loopback_or_unspecified_host(host):
        return [f"{context}: loopback or unspecified host forbidden: {host!r}"]
    if is_non_public_ip_host(host):
        return [f"{context}: private or non-public IP host forbidden: {host!r}"]

    norm_host = _strip_host_decorations(host)
    if ":" not in host and parse_inet_aton_ipv4(norm_host) is None:
        if not HOSTNAME_RE.match(host.lower()):
            return [f"{context}: invalid hostname {host!r}"]
        # RFC 3696: TLD/final label cannot be all-numeric (blocks malformed octal IPv4 like 127.0.0.08).
        if norm_host.rsplit(".", 1)[-1].isdigit():
            return [f"{context}: all-numeric final hostname label is forbidden: {host!r}"]

    path = parsed.path or ""
    if any(seg == ".." for seg in path.split("/")):
        return [f"{context}: path traversal ('..') is forbidden"]
    path_lower = path.lower()
    for bad_pct in ("%2e", "%2f", "%5c", "%00"):
        if bad_pct in path_lower:
            return [f"{context}: forbidden percent-encoded sequence {bad_pct!r} in URL path"]

    if forbid_first_party_github:
        if norm_host in FIRST_PARTY_GITHUB_HOSTS:
            return [
                f"{context}: githubMirror prefix must not target first-party GitHub host {norm_host!r}"
            ]

    return []


def is_valid_public_key(raw: Any) -> bool:
    """Matches MirrorLogic.isValidPublicKey(raw) verbatim (plus no surrounding whitespace)."""
    if not isinstance(raw, str) or not raw or raw != raw.strip():
        return False
    colon = raw.find(":")
    if colon <= 0 or colon != raw.rfind(":"):
        return False
    if len(raw) - colon - 1 < 16 or len(raw) > 256:
        return False
    for ch in raw[:colon]:
        code = ord(ch)
        if code <= 0x20 or code >= 0x7F or ch in ("#", '"', "'", "\\"):
            return False
    for ch in raw[colon + 1 :]:
        if not (
            ("A" <= ch <= "Z")
            or ("a" <= ch <= "z")
            or ("0" <= ch <= "9")
            or ch in ("+", "/", "=")
        ):
            return False
    return True


def _is_valid_github_ref(ref: str) -> bool:
    if not ref or len(ref) > 200:
        return False
    if ref.startswith("/") or ref.endswith("/") or "//" in ref or ".." in ref:
        return False
    for seg in ref.split("/"):
        if not seg or seg in (".", "..") or seg.endswith(".") or seg.endswith(".lock"):
            return False
        if not _GITHUB_REF_SEG_RE.match(seg):
            return False
    return True


def validate_flake_url(raw: Any, context: str) -> list[str]:
    """Validate a catalog packageSources[].flakeUrl (`github:...` or `https://...`)."""
    if not isinstance(raw, str) or not raw:
        return [f"{context}: flakeUrl must be a non-empty string"]
    if len(raw) > MAX_FLAKE_URL_LEN:
        return [f"{context}: flakeUrl exceeds max length {MAX_FLAKE_URL_LEN}"]
    for ch in raw:
        code = ord(ch)
        if code <= 0x20 or code >= 0x7F or ch in ('#', '"', "'", '$', '`', ';', '|', '<', '>', '\\'):
            return [f"{context}: flakeUrl contains forbidden character {ch!r}"]

    if raw.startswith("https://"):
        return validate_https_url(raw, context, allow_empty=False, allow_trailing_slash=True)

    if raw.startswith("github:"):
        rest = raw[len("github:") :]
        path_part, sep, query_part = rest.partition("?")
        parts = path_part.split("/")
        if not (2 <= len(parts) <= 3):
            return [f"{context}: invalid github flake URL {raw!r}"]
        owner, repo = parts[0], parts[1]
        if not _GITHUB_OWNER_RE.match(owner):
            return [f"{context}: invalid GitHub owner {owner!r} in flakeUrl"]
        if not _GITHUB_REPO_RE.match(repo) or ".." in repo:
            return [f"{context}: invalid GitHub repo {repo!r} in flakeUrl"]
        path_ref = parts[2] if len(parts) == 3 else ""
        if len(parts) == 3 and not _is_valid_github_ref(path_ref):
            return [f"{context}: invalid GitHub ref {path_ref!r} in flakeUrl"]
        if sep:
            if not query_part:
                return [f"{context}: empty query string in flakeUrl"]
            seen_keys: set[str] = set()
            for pair in query_part.split("&"):
                k, eq, v = pair.partition("=")
                if not eq or not k or not v:
                    return [f"{context}: malformed query parameter {pair!r} in flakeUrl"]
                if k in seen_keys:
                    return [f"{context}: duplicate query parameter {k!r} in flakeUrl"]
                seen_keys.add(k)
                if k == "ref":
                    if path_ref or "rev" in seen_keys:
                        return [f"{context}: conflicting ref/rev in flakeUrl"]
                    decoded = v.replace("%2F", "/").replace("%2f", "/")
                    if "%" in decoded or not _is_valid_github_ref(decoded):
                        return [f"{context}: invalid ref query value {v!r} in flakeUrl"]
                elif k == "rev":
                    if path_ref or "ref" in seen_keys:
                        return [f"{context}: conflicting ref/rev in flakeUrl"]
                    if not _HEX40_RE.match(v.lower()):
                        return [f"{context}: invalid rev query value {v!r} in flakeUrl"]
                elif k == "narHash":
                    decoded = (
                        v.replace("%2B", "+")
                        .replace("%2b", "+")
                        .replace("%2F", "/")
                        .replace("%2f", "/")
                        .replace("%3D", "=")
                        .replace("%3d", "=")
                    )
                    if "%" in decoded or not _NAR_HASH_RE.match(decoded):
                        return [f"{context}: invalid narHash query value {v!r} in flakeUrl"]
                else:
                    return [f"{context}: unsupported query parameter {k!r} in flakeUrl"]
        return []

    return [f"{context}: flakeUrl must start with 'github:' or 'https://', got {raw!r}"]
