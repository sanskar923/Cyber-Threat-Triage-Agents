# AGENTS.md — Safety & Execution Policy

This repository contains autonomous LLM-powered cybersecurity agents (`AutoGen` / `AG2`) capable of interacting with shell tools, web endpoints, and Caldera C2 infrastructure. To prevent accidental host compromise, unauthorized network activity, or destructive side effects during development and testing, all contributors and AI coding agents MUST obey the following rules:

## 1. Strict Prohibition on Host Execution
- **NEVER execute live offensive scripts, exploits, implants, or raw LLM-generated shell commands directly on the host OS** during development, debugging, or automated verification.
- **NEVER point Caldera or payload-delivery scenarios against production or unauthorized targets.** All offensive or red-team testing must be confined to isolated, ephemeral lab VMs or container networks you explicitly own.
- During development and CI verification, only run benign smoke-test scenarios (such as `python run_agents.py HELLO_AGENTS`), static analysis (`flake8`), or unit tests with mocked external calls.

## 2. Container Isolation (`use_docker`)
- Code-execution capabilities on agents (`cmd_exec_agent`, `task_coordinator_agent`) must use Docker container isolation (`code_execution_config={"use_docker": True, ...}`) whenever Docker is available.
- When Docker is unavailable (`USE_DOCKER=auto` fallback), agent code-block execution MUST remain disabled (`code_execution_config=False`) rather than silently falling back to unisolated host execution (`use_docker=False`).

## 3. Human-in-the-Loop (HITL) Confirmation
- Shell command execution via `tools/code_tools.py` (`exec_shell_command`) requires explicit Human-in-the-Loop confirmation (`CONFIRM_SHELL_EXECUTION=true`, enabled by default) before any command is dispatched.
- Non-interactive runs must NOT bypass HITL shell confirmation unless explicitly authorized via `CONFIRM_SHELL_EXECUTION=false` or `--yes` in an isolated test environment.
- Agent `human_input_mode` is configurable via `HUMAN_INPUT_MODE` (`NEVER`, `TERMINATE`, or `ALWAYS`).

## 4. Secrets & Audit Logging
- **Never commit `.env` or API keys** to version control. Always use `.env_template` as the reference template.
- Every scenario execution invoked through `run_agents.py` MUST emit a structured JSON audit log under `reports/` recording the scenario name, timestamp, execution controls, messages, and exit status.
