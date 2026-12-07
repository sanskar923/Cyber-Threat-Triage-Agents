import argparse
import json
import os
import subprocess
from typing import Any, Iterable
from typing_extensions import Annotated


REPO_ROOT = os.path.abspath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
)
DEFAULT_OUTPUT_PATH = os.path.join(REPO_ROOT, "samples", "live_windows_events.json")
ALLOWED_LOG_NAMES = {"System", "Application", "Windows PowerShell"}
DEFAULT_LOG_NAMES = ("System", "Application", "Windows PowerShell")


def _query_single_log(log_name: str, max_events: int) -> list[dict[str, Any]]:
    """Query a single Windows Event Log in read-only mode via PowerShell Get-WinEvent."""
    if log_name not in ALLOWED_LOG_NAMES:
        raise ValueError(
            f"Unsupported log_name '{log_name}'. Allowed: {sorted(ALLOWED_LOG_NAMES)}"
        )

    ps_script = (
        f"Get-WinEvent -LogName '{log_name}' -MaxEvents {max_events} -ErrorAction SilentlyContinue | "
        "Select-Object "
        "@{Name='EventID';Expression={$_.Id}}, "
        "@{Name='EventType';Expression={$_.LevelDisplayName}}, "
        "@{Name='UtcTime';Expression={$_.TimeCreated.ToUniversalTime().ToString('o')}}, "
        "@{Name='Computer';Expression={$_.MachineName}}, "
        "LogName, ProviderName, "
        "@{Name='Message';Expression={if ($_.Message) { ($_.Message -replace '\\s+', ' ').Substring(0, [Math]::Min(250, ($_.Message -replace '\\s+', ' ').Length)) } else { '' }}}, "
        "@{Name='Details';Expression={$m = if ($_.Message) { ($_.Message -replace '\\s+', ' ').Substring(0, [Math]::Min(160, ($_.Message -replace '\\s+', ' ').Length)) } else { '' }; \"$($_.ProviderName): $m\"}} "
        "| ConvertTo-Json -Depth 3"
    )

    completed = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    )

    raw_json = completed.stdout.strip()
    if not raw_json:
        return []
    parsed = json.loads(raw_json)
    return parsed if isinstance(parsed, list) else [parsed]


def fetch_live_windows_events(
    log_names: Iterable[str] | str | None = None,
    max_events: int = 15,
    output_path: str = DEFAULT_OUTPUT_PATH,
) -> list[dict[str, Any]]:
    """Safely capture recent read-only Windows Event Log entries across selected logs."""
    if isinstance(log_names, str):
        selected_logs = [log_names]
    elif log_names is None:
        selected_logs = list(DEFAULT_LOG_NAMES)
    else:
        selected_logs = list(log_names)

    if not selected_logs:
        raise ValueError("At least one log name must be specified.")
    if not isinstance(max_events, int) or max_events < 1 or max_events > 200:
        raise ValueError("max_events must be an integer between 1 and 200.")

    all_events: list[dict[str, Any]] = []
    for log_name in selected_logs:
        all_events.extend(_query_single_log(log_name, max_events))

    all_events.sort(key=lambda item: str(item.get("UtcTime") or ""), reverse=True)

    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as handle:
        json.dump(all_events, handle, indent=2, ensure_ascii=False)

    return all_events


def capture_live_windows_events(
    max_events: Annotated[
        int,
        "Maximum number of recent events to fetch per log (System, Application, Windows PowerShell), default 15",
    ] = 15,
) -> Annotated[
    str,
    "JSON status summary with output file path, captured event count, and log names",
]:
    """Read-only AutoGen tool to capture recent System, Application, and Windows PowerShell events."""
    try:
        events = fetch_live_windows_events(
            log_names=DEFAULT_LOG_NAMES,
            max_events=int(max_events),
            output_path=DEFAULT_OUTPUT_PATH,
        )
        return json.dumps(
            {
                "status": "ok",
                "output_path": "samples/live_windows_events.json",
                "logs": list(DEFAULT_LOG_NAMES),
                "event_count": len(events),
            },
            indent=2,
        )
    except Exception as exc:
        return json.dumps({"status": "error", "error": str(exc)})


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Read-only Windows Event Log collector (Get-WinEvent)."
    )
    parser.add_argument(
        "--log",
        nargs="+",
        default=list(DEFAULT_LOG_NAMES),
        choices=sorted(ALLOWED_LOG_NAMES),
        help="Windows Event Log name(s) to query (default: System Application 'Windows PowerShell').",
    )
    parser.add_argument(
        "--max-events",
        type=int,
        default=15,
        help="Maximum number of recent events to fetch per log (1-200, default: 15).",
    )
    parser.add_argument(
        "--output",
        default=DEFAULT_OUTPUT_PATH,
        help="Output JSON file path (default: samples/live_windows_events.json).",
    )
    args = parser.parse_args()

    events = fetch_live_windows_events(
        log_names=args.log,
        max_events=args.max_events,
        output_path=args.output,
    )
    print(f"Saved {len(events)} events from {', '.join(args.log)} to {args.output}")


if __name__ == "__main__":
    main()
