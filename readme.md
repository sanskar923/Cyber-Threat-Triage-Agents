# Sentinel & Shield — Cyber Threat Triage Agents

**Sentinel & Shield** is an autonomous multi-agent SOC & Purple Team log triage platform built with **Python**, **AutoGen**, and **FastAPI**. It combines deterministic Python IOC extraction with specialist LLM agents to triage Windows Event logs, Sysmon telemetry, and custom `.json`/`.log` uploads into MITRE ATT&CK reports with full JSON audit trails.

> [!CAUTION]
> Running LLM-generated code or red-team playbooks poses security risks to your host environment. Review [AGENTS.md](AGENTS.md) before enabling optional shell or Caldera scenarios, and keep Human-in-the-Loop (`CONFIRM_SHELL_EXECUTION=true`) and Docker isolation (`USE_DOCKER=auto`) enabled.

---

## Key Features

- **Multi-Agent Orchestration:** Coordinates `task_coordinator_agent`, `log_analyst_agent`, and `text_analyst_agent` over OpenAI-compatible endpoints (such as Groq or local Ollama) using step-budgeted AutoGen workflows.
- **Deterministic Log Parsing (`tools/log_analyzer.py`):** Extracts IPv4 addresses, domains, MD5/SHA1/SHA256 hashes, process names, suspicious command-line flags, and decoded UTF-16LE Base64 PowerShell payloads in Python before handing evidence to the LLM analyst.
- **MITRE ATT&CK Mapping & Live Windows Event Scanner (`TRIAGE_MY_PC`):** Maps observed behaviors to MITRE ATT&CK technique IDs (e.g., `T1059.001`, `T1105`, `T1547.001`) and captures recent read-only `System`, `Application`, and `Windows PowerShell` logs via `tools/windows_live_logs.py` when running locally on Windows.
- **Security Guardrails:**
  - Human-in-the-Loop (HITL) shell execution confirmation (`CONFIRM_SHELL_EXECUTION=true`).
  - Container isolation via Docker (`USE_DOCKER=auto` disables unisolated code-block execution when Docker is unavailable).
  - Strict `POST /upload-log` input validation (2 MB size cap, UTF-8 check, security-log heuristic check) and prompt-injection sanitization (strips null bytes, zero-width characters, and ANSI escapes, truncates strings over 1,000 chars, redacts injection phrases to `[REDACTED_INJECTION_PATTERN]`, and wraps plain `.log` files with an untrusted-telemetry boundary).
- **Editorial Scroll-Film Web Dashboard (`app.py`):** Interactive FastAPI dashboard (`http://127.0.0.1:8080`) featuring scenario filters, custom log drag-and-drop upload, extracted IoC summary spread, Markdown/Raw JSON viewer, `generated_at` timestamps, `system_source` metadata, and one-click report download/deletion.

---

## Quick Start (Local Setup)

### 1. Clone the repository

```bash
git clone https://github.com/sanskar923/Cyber-Threat-Triage-Agents.git
cd Cyber-Threat-Triage-Agents
```

### 2. Create a virtual environment & install dependencies

```bash
python -m venv .venv
# Windows (PowerShell):
.\.venv\Scripts\Activate.ps1
# macOS / Linux:
# source .venv/bin/activate

pip install -r requirements.txt
```

### 3. Configure environment variables

Copy `.env_template` to `.env` and add your API key, OpenAI-compatible base URL, and model name:

```bash
cp .env_template .env
```

Example Groq configuration in `.env`:

```env
OPENAI_API_KEY="<YOUR_GROQ_API_KEY>"
OPENAI_API_BASE="https://api.groq.com/openai/v1"
OPENAI_MODEL_NAME="openai/gpt-oss-120b"

USE_DOCKER="auto"
HUMAN_INPUT_MODE="NEVER"
CONFIRM_SHELL_EXECUTION="true"
```

### 4. Start the dashboard

```bash
uvicorn app:app --port 8080
```

Open **`http://127.0.0.1:8080`** in your browser.

### Optional: Run scenarios from CLI (`run_agents.py`)

```bash
# Verify LLM connectivity & audit logging
python run_agents.py HELLO_AGENTS

# Analyze the built-in Sysmon attack sample
python run_agents.py TRIAGE_LOGS

# Scan local Windows Event Viewer logs (Windows host only)
python run_agents.py TRIAGE_MY_PC
```

---

## Project Structure

```text
Cyber-Threat-Triage-Agents/
├── app.py                 # FastAPI backend, upload sanitizer/validator, and web dashboard UI
├── run_agents.py          # CLI entry point for running named multi-agent scenarios
├── agents/                # AutoGen agent definitions (coordinator, text/log analysts, Caldera, web)
├── actions/               # Scenario playbooks & tool registration (actions/agent_actions.py)
├── tools/                 # Deterministic log parser, live Windows event collector, HITL & C2 tools
├── utils/                 # Shared LLM/Docker config, constants, and JSON audit logger
├── samples/               # Pre-loaded Sysmon demo dataset (suspicious_sysmon.json)
├── reports/               # Timestamped JSON audit reports (gitignored locally; .gitkeep tracked)
├── AGENTS.md              # Repository safety & execution guardrails policy
├── .env_template          # Environment variable template (safe placeholders only)
└── requirements.txt       # Python dependencies
```

---

## License & Acknowledgements

Released under the **GNU General Public License v3 (GPL-3)**. Built upon the open-source [cyber-security-llm-agents](https://github.com/tsale/cyber-security-llm-agents) RSAC2024 AutoGen security framework.
