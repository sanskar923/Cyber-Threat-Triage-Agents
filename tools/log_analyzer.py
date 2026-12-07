import base64
import ipaddress
import json
import ntpath
import os
import re
from typing import Any
from typing_extensions import Annotated


REPO_ROOT = os.path.abspath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
)

IPV4_PATTERN = re.compile(r"(?<![\\.\w-])(?:\d{1,3}\.){3}\d{1,3}(?![\\.\w-])")
URL_HOST_PATTERN = re.compile(r"https?://([A-Za-z0-9.-]+)", re.IGNORECASE)
DOMAIN_PATTERN = re.compile(
    r"(?<![\\/@.-])\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}\b(?![\\-])"
)
SYSMON_HASH_PATTERN = re.compile(
    r"\b(MD5|SHA1|SHA256|IMPHASH)=([A-Fa-f0-9]{32,64})\b", re.IGNORECASE
)
HEX_64_PATTERN = re.compile(r"\b[A-Fa-f0-9]{64}\b")
HEX_40_PATTERN = re.compile(r"\b[A-Fa-f0-9]{40}\b")
HEX_32_PATTERN = re.compile(r"\b[A-Fa-f0-9]{32}\b")
PROCESS_EXE_PATTERN = re.compile(
    r"([A-Za-z0-9_.-]+\.(?:exe|ps1|bat|cmd|vbs|dll|scr|msi))", re.IGNORECASE
)
ENCODED_CMD_PATTERN = re.compile(
    r"(?:-enc|-encodedcommand)\s+([A-Za-z0-9+/=]{16,})", re.IGNORECASE
)

NON_DOMAIN_TLDS = {
    "exe",
    "dll",
    "sys",
    "ps1",
    "psm1",
    "bat",
    "cmd",
    "vbs",
    "js",
    "json",
    "xml",
    "txt",
    "log",
    "csv",
    "pdf",
    "zip",
    "tmp",
    "dat",
    "ini",
    "cfg",
    "msi",
    "scr",
    "local",
    "example",  # handled explicitly below when valid host
}

SUSPICIOUS_FLAG_PATTERNS = [
    ("encoded_powershell_flag", re.compile(r"(?:^|\s)(?:-enc|-encodedcommand)(?=\s|$)", re.IGNORECASE)),
    ("noprofile_flag", re.compile(r"(?:^|\s)(?:-nop|-noprofile)(?=\s|$)", re.IGNORECASE)),
    ("noninteractive_flag", re.compile(r"(?:^|\s)(?:-noni|-noninteractive)(?=\s|$)", re.IGNORECASE)),
    ("hidden_window_flag", re.compile(r"(?:^|\s)(?:-w|-windowstyle)\s+hidden(?=\s|$)", re.IGNORECASE)),
    ("exec_policy_bypass", re.compile(r"(?:^|\s)(?:-ep|-executionpolicy)\s+bypass(?=\s|$)", re.IGNORECASE)),
    ("silent_flag", re.compile(r"(?:^|\s|\"|')(?:--silent|/s|/silent|-silent)(?=\s|\"|'|$)", re.IGNORECASE)),
    ("force_overwrite_flag", re.compile(r"(?:^|\s)/f(?=\s|\"|'|$)", re.IGNORECASE)),
    ("reg_add_command", re.compile(r"\breg(?:\.exe)?\s+add\b", re.IGNORECASE)),
    ("registry_run_key", re.compile(r"\\CurrentVersion\\Run(?:Once)?\b", re.IGNORECASE)),
    ("invoke_expression", re.compile(r"\b(?:iex|invoke-expression)\b", re.IGNORECASE)),
    ("webclient_download", re.compile(r"\b(?:net\.webclient|downloadstring|downloadfile|invoke-webrequest|iwr|curl)\b", re.IGNORECASE)),
    ("from_base64", re.compile(r"\bfrombase64string\b", re.IGNORECASE)),
]


def _resolve_log_path(file_path: str) -> str:
    """Resolve a log path relative to the workspace root when not absolute."""
    if os.path.isabs(file_path):
        return file_path
    return os.path.abspath(os.path.join(REPO_ROOT, file_path))


def _is_valid_ipv4(candidate: str) -> bool:
    try:
        ipaddress.IPv4Address(candidate)
        return True
    except ValueError:
        return False


def _is_valid_domain(candidate: str) -> bool:
    lower = candidate.lower().strip(".")
    if not lower or _is_valid_ipv4(lower):
        return False
    tld = lower.rsplit(".", 1)[-1]
    blocked_extensions = NON_DOMAIN_TLDS - {"example"}
    if tld in blocked_extensions:
        return False
    # Filter Windows namespace tokens like Net.WebClient or v1.0
    if lower in {"net.webclient"} or tld.isdigit():
        return False
    return True


def _decode_powershell_b64(encoded: str) -> str | None:
    """Safely decode UTF-16LE base64 PowerShell payloads without executing anything."""
    padded = encoded + "=" * ((4 - len(encoded) % 4) % 4)
    try:
        raw = base64.b64decode(padded, validate=True)
        decoded = raw.decode("utf-16le").strip("\x00").strip()
        if decoded and all(ch.isprintable() or ch.isspace() for ch in decoded):
            return decoded
    except Exception:
        return None
    return None


def _parse_log_records(raw_text: str) -> list[dict[str, Any]]:
    """Parse JSON array, wrapped JSON object, or NDJSON into a list of event dicts."""
    stripped = raw_text.strip()
    if not stripped:
        return []

    try:
        parsed = json.loads(stripped)
        if isinstance(parsed, list):
            return [item for item in parsed if isinstance(item, dict)]
        if isinstance(parsed, dict):
            for key in ("events", "records", "Events", "Records"):
                if isinstance(parsed.get(key), list):
                    return [item for item in parsed[key] if isinstance(item, dict)]
            return [parsed]
    except json.JSONDecodeError:
        pass

    records: list[dict[str, Any]] = []
    for line in stripped.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
            if isinstance(item, dict):
                records.append(item)
        except json.JSONDecodeError:
            records.append({"raw_line": line})
    return records


def _extract_from_text_blob(
    blob: str,
    ips: set[str],
    domains: set[str],
    hashes: dict[str, set[str]],
    processes: set[str],
    flags: set[str],
    decoded_commands: list[dict[str, str]],
) -> None:
    for match in IPV4_PATTERN.findall(blob):
        if _is_valid_ipv4(match):
            ips.add(match)

    for host in URL_HOST_PATTERN.findall(blob):
        if _is_valid_domain(host):
            domains.add(host.lower())

    for domain in DOMAIN_PATTERN.findall(blob):
        if _is_valid_domain(domain):
            domains.add(domain.lower())

    for algo, digest in SYSMON_HASH_PATTERN.findall(blob):
        hashes.setdefault(algo.lower(), set()).add(digest.lower())

    for digest in HEX_64_PATTERN.findall(blob):
        hashes.setdefault("sha256", set()).add(digest.lower())
    for digest in HEX_40_PATTERN.findall(blob):
        hashes.setdefault("sha1", set()).add(digest.lower())
    for digest in HEX_32_PATTERN.findall(blob):
        hashes.setdefault("md5", set()).add(digest.lower())

    for proc in PROCESS_EXE_PATTERN.findall(blob):
        if proc.lower().endswith(".exe"):
            processes.add(ntpath.basename(proc).lower())

    for flag_name, pattern in SUSPICIOUS_FLAG_PATTERNS:
        if pattern.search(blob):
            flags.add(flag_name)

    for encoded in ENCODED_CMD_PATTERN.findall(blob):
        decoded = _decode_powershell_b64(encoded)
        if decoded:
            decoded_commands.append({"encoded": encoded, "decoded": decoded})
            _extract_from_text_blob(
                decoded,
                ips,
                domains,
                hashes,
                processes,
                flags,
                decoded_commands,
            )


def analyze_log_content(raw_text: str) -> dict[str, Any]:
    """Deterministically extract IOCs, process names, flags, and event summaries from logs."""
    records = _parse_log_records(raw_text)
    ips: set[str] = set()
    domains: set[str] = set()
    hashes: dict[str, set[str]] = {"md5": set(), "sha1": set(), "sha256": set()}
    processes: set[str] = set()
    flags: set[str] = set()
    decoded_commands: list[dict[str, str]] = []
    events_summary: list[dict[str, Any]] = []

    for idx, record in enumerate(records):
        for field in ("Image", "ParentImage", "ProcessName", "SourceImage", "TargetImage"):
            val = record.get(field)
            if isinstance(val, str) and val.strip():
                processes.add(ntpath.basename(val.strip()).lower())

        for field in ("SourceIp", "DestinationIp"):
            val = record.get(field)
            if isinstance(val, str) and _is_valid_ipv4(val.strip()):
                ips.add(val.strip())

        for field in ("QueryName", "DestinationHostname", "Computer"):
            val = record.get(field)
            if isinstance(val, str) and _is_valid_domain(val.strip()):
                domains.add(val.strip().lower())

        text_parts = [
            str(val)
            for val in record.values()
            if isinstance(val, (str, int, float))
        ]
        blob = "\n".join(text_parts)
        _extract_from_text_blob(
            blob, ips, domains, hashes, processes, flags, decoded_commands
        )

        summary_fields = (
            "EventID",
            "EventType",
            "UtcTime",
            "Computer",
            "User",
            "Image",
            "ParentImage",
            "CommandLine",
            "QueryName",
            "DestinationIp",
            "DestinationPort",
            "TargetFilename",
            "TargetObject",
            "Details",
            "raw_line",
        )
        summary = {"index": idx}
        for key in summary_fields:
            if key in record and record[key] not in (None, ""):
                summary[key] = record[key]
        events_summary.append(summary)

    # Deduplicate decoded commands while preserving order
    seen_encoded: set[str] = set()
    unique_decoded: list[dict[str, str]] = []
    for item in decoded_commands:
        if item["encoded"] not in seen_encoded:
            seen_encoded.add(item["encoded"])
            unique_decoded.append(item)

    return {
        "event_count": len(records),
        "ips": sorted(ips),
        "domains": sorted(domains),
        "file_hashes": {
            algo: sorted(values) for algo, values in sorted(hashes.items()) if values
        },
        "process_names": sorted(processes),
        "suspicious_flags": sorted(flags),
        "decoded_commands": unique_decoded,
        "events_summary": events_summary,
    }


def analyze_log_file(
    file_path: Annotated[
        str,
        "Path to the log file to parse (e.g., samples/suspicious_sysmon.json)",
    ]
) -> Annotated[
    str,
    "JSON string containing extracted IPs, domains, file hashes, process names, suspicious flags, decoded commands, and event summaries",
]:
    """Parse a Windows/Sysmon or text log file and return deterministic extracted IOCs."""
    resolved = _resolve_log_path(file_path)
    if not os.path.isfile(resolved):
        return json.dumps({"error": f"Log file not found: {file_path}"})

    with open(resolved, "r", encoding="utf-8", errors="replace") as handle:
        raw_text = handle.read()

    result = analyze_log_content(raw_text)
    result["file_path"] = file_path
    return json.dumps(result, indent=2, ensure_ascii=False)
