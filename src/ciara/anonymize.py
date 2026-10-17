"""Consistent, keyed anonymization of Phase I outputs (Sprint 3, card #779).

Pseudonyms are HMAC-SHA256(key, namespace NUL value), truncated to
``digest_chars`` hex characters (default 12 = 48 bits): ``IP-3f2a9c...``,
``PORT-...``.  With the same key the same value always gets the same
pseudonym, across runs and files; without the key a pseudonym cannot be
reversed or re-computed by brute force over the small IPv4/port spaces,
which a plain hash would allow.  Rotating the key makes outputs unlinkable.

Sprint 2's ``sanitize.Tokenizer`` (first-appearance tokens, no key) is kept
for the Sprint 2 reports; it is only consistent within one run.

Column policy: every output column is listed explicitly below.  A column that
is not listed makes the sanitizer fail (fail closed), so a new feature cannot
reach a sanitized file before someone has classified it.

NIST SP 800-53 Rev. 5 mapping: docs/sprint-3/DATA_PROTECTION_NIST.md.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from collections import Counter, defaultdict
from pathlib import Path

from .local_paths import assert_local_only

KEY_BYTES = 32
_KEY_RE = re.compile(r"[0-9a-f]{64}")


class AnonymizationError(RuntimeError):
    """Raised with messages that never contain raw identifiers or key material."""


# ---------------------------------------------------------------- keys

def generate_key_file(path: str | Path) -> Path:
    """Create a new random 256-bit key (hex).  Never overwrites an existing key."""
    p = assert_local_only(Path(path), "Anonymization key")
    p.parent.mkdir(parents=True, exist_ok=True)
    try:
        with p.open("x", encoding="ascii") as fh:  # exclusive create
            fh.write(secrets.token_hex(KEY_BYTES) + "\n")
    except FileExistsError:
        raise AnonymizationError("An anonymization key already exists there; refusing to overwrite it.") from None
    return p


def load_key(path: str | Path) -> bytes:
    p = assert_local_only(Path(path), "Anonymization key")
    try:
        text = p.read_text(encoding="ascii").strip().lower()
    except (OSError, UnicodeDecodeError):
        raise AnonymizationError("Anonymization key file is missing or unreadable.") from None
    if not _KEY_RE.fullmatch(text):
        raise AnonymizationError("Anonymization key file must hold exactly 64 hex characters (256 bits).")
    return bytes.fromhex(text)


def key_fingerprint(key: bytes) -> str:
    """Identifies which key produced an output (for the manifest) without revealing it."""
    return hmac.new(key, b"ciara-anonymization-key-fingerprint", hashlib.sha256).hexdigest()[:16]


# ---------------------------------------------------------------- pseudonyms

class Anonymizer:
    def __init__(self, key: bytes, digest_chars: int = 12) -> None:
        if len(key) < KEY_BYTES:
            raise AnonymizationError("Anonymization key must be at least 32 bytes.")
        self._key = key
        self._chars = digest_chars
        # pseudonym -> value, per namespace: collision check only, in memory, never written
        self._seen: dict[str, dict[str, str]] = defaultdict(dict)

    def pseudonym(self, namespace: str, value) -> str | None:
        if value is None:
            return None
        v = str(value)
        digest = hmac.new(self._key, f"{namespace}\x00{v}".encode(), hashlib.sha256).hexdigest()
        token = f"{namespace}-{digest[:self._chars]}"
        if self._seen[namespace].setdefault(token, v) != v:
            raise AnonymizationError(f"Pseudonym collision in namespace {namespace}; increase digest_chars.")
        return token

    def ip(self, value: str | None) -> str | None:
        return self.pseudonym("IP", value)

    def port(self, value: int | None) -> str | None:
        return self.pseudonym("PORT", value)

    def raw_values(self, namespace: str) -> set[str]:
        """Raw values seen so far (for leak scanning of outputs; never written)."""
        return set(self._seen[namespace].values())


def port_class(port: int | None) -> str | None:
    """IANA ranges: coarse service information that survives anonymization."""
    if port is None:
        return None
    if port < 1024:
        return "well_known"
    return "registered" if port < 49152 else "dynamic"


# ---------------------------------------------------------------- column policy

KEEP, IP, PORT, REL_TIME = "keep", "ip", "port", "rel_time"

# Reviewed Sprint 3 flow columns.  Analytic aggregates are kept; endpoints are
# pseudonymized; absolute capture times become offsets from capture start.
FLOW_COLUMN_POLICY: dict[str, str] = {
    "src_ip": IP, "src_port": PORT, "dst_ip": IP, "dst_port": PORT,
    "first_seen_ns": REL_TIME, "last_seen_ns": REL_TIME,
    **dict.fromkeys((
        "flow_id protocol direction_basis end_reason duration_s packets_total packets_fwd packets_bwd "
        "bytes_ip_declared_total bytes_ip_declared_fwd bytes_ip_declared_bwd bytes_ip_captured_total "
        "pkt_len_min pkt_len_max pkt_len_mean pkt_len_std fwd_pkt_len_min fwd_pkt_len_max fwd_pkt_len_mean "
        "fwd_pkt_len_std bwd_pkt_len_min bwd_pkt_len_max bwd_pkt_len_mean bwd_pkt_len_std iat_min_s iat_max_s "
        "iat_mean_s iat_std_s fwd_iat_min_s fwd_iat_max_s fwd_iat_mean_s fwd_iat_std_s bwd_iat_min_s "
        "bwd_iat_max_s bwd_iat_mean_s bwd_iat_std_s packets_per_s bytes_per_s bwd_fwd_packet_ratio "
        "tcp_fin_total tcp_syn_total tcp_rst_total tcp_psh_total tcp_ack_total tcp_urg_total tcp_ece_total "
        "tcp_cwr_total tcp_ns_ae_total tcp_syn_fwd tcp_syn_bwd tcp_ack_fwd tcp_ack_bwd tcp_fin_fwd tcp_fin_bwd "
        "tcp_rst_fwd tcp_rst_bwd tcp_psh_fwd tcp_psh_bwd tcp_syn_only tcp_syn_ack tcp_flags_union "
        "inner_packets_distinct reports_repeated reports_non_pass inner_truncated_copies inner_first_fragments "
        "reporting_switches hop_latency_raw_min hop_latency_raw_max hop_latency_raw_mean").split(), KEEP),
}

GROUP_COLUMN_POLICY: dict[str, str] = {
    "group_key": IP,
    "window_start_ns": REL_TIME, "window_end_ns": REL_TIME, "first_seen_ns": REL_TIME, "last_seen_ns": REL_TIME,
    **dict.fromkeys((
        "group_by window_index group_duration_s flows flows_tcp flows_udp flows_other packets_total "
        "packets_fwd packets_bwd bytes_ip_declared_total packets_per_s unique_src_ips unique_dst_ips "
        "unique_src_ports unique_dst_ports unique_dst_endpoints entropy_src_ips_bits entropy_dst_ips_bits "
        "entropy_src_ports_bits entropy_dst_ports_bits flow_packets_mean flow_packets_std flow_packets_max "
        "flow_bytes_mean flow_bytes_std flow_bytes_max flow_duration_mean_s flow_duration_std_s "
        "flow_duration_max_s single_packet_flows flows_without_bwd_packets tcp_syn_only_total "
        "tcp_syn_ack_total tcp_rst_total tcp_fin_total reports_repeated_total").split(), KEEP),
}

_IP_RENAMES = {"src_ip": "src_host", "dst_ip": "dst_host"}


def _check_policy(row: dict, policy: dict[str, str], kind: str) -> None:
    unknown = [c for c in row if c not in policy]
    if unknown:  # column NAMES are safe to report; values never are
        raise AnonymizationError(f"Unreviewed {kind} column(s) {unknown}; classify them in the column policy.")


def sanitized_columns(columns: list[str], policy: dict[str, str]) -> list[str]:
    """Output column names, in order, for rows with ``columns`` under ``policy``."""
    _check_policy(dict.fromkeys(columns), policy, "output")
    out: list[str] = []
    for col in columns:
        rule = policy[col]
        if rule == IP:
            out.append(_IP_RENAMES.get(col, col))
        elif rule == PORT:
            out += [col, f"{col}_class"]
        elif rule == REL_TIME:
            out.append(col.replace("_ns", "_rel_ns"))
        else:
            out.append(col)
    return out


def _rel(value: int | None, start: int) -> int | None:
    return None if value is None else value - start


def sanitize_flow_row(row: dict, anon: Anonymizer, capture_start_ns: int) -> dict:
    _check_policy(row, FLOW_COLUMN_POLICY, "flow")
    out: dict = {}
    for col, value in row.items():
        rule = FLOW_COLUMN_POLICY[col]
        if rule == IP:
            out[_IP_RENAMES[col]] = anon.ip(value)
        elif rule == PORT:
            out[col] = anon.port(value)
            out[f"{col}_class"] = port_class(value)
        elif rule == REL_TIME:
            out[col.replace("_ns", "_rel_ns")] = _rel(value, capture_start_ns)
        else:
            out[col] = value
    return out


def sanitize_group_row(row: dict, anon: Anonymizer, capture_start_ns: int) -> dict:
    _check_policy(row, GROUP_COLUMN_POLICY, "group")
    out: dict = {}
    for col, value in row.items():
        rule = GROUP_COLUMN_POLICY[col]
        if rule == IP:  # host or "host|host"; pair re-sorted so raw order does not leak
            out[col] = "|".join(sorted(anon.ip(v) for v in value.split("|")))
        elif rule == REL_TIME:
            out[col.replace("_ns", "_rel_ns")] = _rel(value, capture_start_ns)
        else:
            out[col] = value
    return out


# ---------------------------------------------------------------- leak scan

_IPV4 = re.compile(r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9.])")
_MAC = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:])")
_TOKEN_SPLIT = re.compile(r"[^0-9A-Za-z.:]+")


def scan_for_leaks(text: str, raw_values: set[str]) -> dict[str, int]:
    """Count identifier-shaped strings and exact raw values in ``text``.

    Returns kinds and counts only, never the matches, so the result can be
    printed or logged safely.  Empty dict = clean.
    """
    findings: Counter = Counter()
    findings["ipv4_shaped"] = len(_IPV4.findall(text))
    findings["mac_shaped"] = len(_MAC.findall(text))
    raw_values = {v for v in raw_values if v}
    if raw_values:
        findings["known_raw_value"] = sum(1 for t in _TOKEN_SPLIT.split(text) if t and t in raw_values)
    return {k: v for k, v in findings.items() if v}
