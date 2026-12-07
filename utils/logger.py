from datetime import datetime, timezone
import json
import os
import re
import socket
from typing import Any

import utils.constants


DEFAULT_REPORTS_DIR = os.path.abspath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "reports")
)
FILENAME_TS_PATTERN = re.compile(r"_(\d{8}T\d{6})(?:_\d+)?Z\.json$")


def format_local_datetime(dt: datetime | None = None) -> str:
    """Format a datetime into a readable local date/time string."""
    local_dt = (dt or datetime.now().astimezone()).astimezone()
    return local_dt.strftime("%d %b %Y, %I:%M %p")


def infer_system_source(scenario_name: str, system_source: str | None = None) -> str:
    """Return a readable system/source label for a scenario execution."""
    if system_source:
        return system_source
    hostname = socket.gethostname() or "localhost"
    if scenario_name == "TRIAGE_MY_PC":
        return f"Local Windows PC ({hostname})"
    if scenario_name == "TRIAGE_LOGS":
        return "Sample Sysmon Log (suspicious_sysmon.json)"
    if scenario_name == "UPLOAD_TRIAGE":
        return "Uploaded File (uploaded_log.json)"
    return f"Local Host ({hostname})"


def resolve_report_generated_at(
    generated_at: str | None = None,
    timestamp_iso: str | None = None,
    filename: str | None = None,
) -> str | None:
    """Return generated_at or parse a readable fallback from timestamp or filename."""
    if generated_at:
        return generated_at
    if timestamp_iso:
        try:
            parsed = datetime.fromisoformat(str(timestamp_iso).replace("Z", "+00:00"))
            return format_local_datetime(parsed)
        except ValueError:
            pass
    if filename:
        match = FILENAME_TS_PATTERN.search(filename)
        if match:
            try:
                parsed = datetime.strptime(match.group(1), "%Y%m%dT%H%M%S").replace(
                    tzinfo=timezone.utc
                )
                return format_local_datetime(parsed)
            except ValueError:
                pass
    return None


def _sanitize_filename(value: str) -> str:
    """Sanitize a scenario name for safe cross-platform log filenames."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", value.strip())
    return cleaned or "scenario"


def extract_messages_from_chat_results(
    chat_results: Any,
    fallback_messages: list[str] | None = None,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Extract flat message records and summaries from AutoGen ChatResult objects."""
    messages: list[dict[str, Any]] = []
    summaries: list[str] = []

    if chat_results:
        for chat_index, result in enumerate(chat_results):
            summary = getattr(result, "summary", None)
            if isinstance(summary, str) and summary:
                summaries.append(summary)

            history = getattr(result, "chat_history", None) or []
            for msg in history:
                if isinstance(msg, dict):
                    entry = {"chat_index": chat_index, **msg}
                else:
                    entry = {"chat_index": chat_index, "content": str(msg)}
                messages.append(entry)
    elif fallback_messages:
        for idx, msg in enumerate(fallback_messages):
            messages.append({"chat_index": idx, "role": "prompt", "content": msg})

    return messages, summaries


def save_execution_report(
    scenario_name: str,
    messages: list[Any],
    exit_status: str,
    exit_code: int = 0,
    session_id: str | None = None,
    summaries: list[str] | None = None,
    error: str | None = None,
    execution_controls: dict[str, Any] | None = None,
    reports_dir: str | None = None,
    system_source: str | None = None,
) -> str:
    """Write a structured JSON audit report for a scenario run into reports/."""
    target_dir = reports_dir or DEFAULT_REPORTS_DIR
    os.makedirs(target_dir, exist_ok=True)

    now = datetime.now(timezone.utc)
    timestamp_slug = now.strftime("%Y%m%dT%H%M%S_%fZ")
    filename = f"{_sanitize_filename(scenario_name)}_{timestamp_slug}.json"
    report_path = os.path.join(target_dir, filename)

    payload = {
        "scenario": scenario_name,
        "timestamp": now.isoformat(),
        "generated_at": format_local_datetime(now),
        "system_source": infer_system_source(scenario_name, system_source),
        "exit_status": exit_status,
        "exit_code": exit_code,
        "session_id": session_id,
        "model": utils.constants.OPENAI_MODEL_NAME,
        "execution_controls": execution_controls or {},
        "messages": messages,
        "summaries": summaries or [],
        "error": error,
    }

    with open(report_path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False, default=str)

    return report_path
