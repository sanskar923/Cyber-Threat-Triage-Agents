import os
import shutil
import sys

from autogen.code_utils import in_docker_container, is_docker_running

import utils.constants

# Get path to the script folder
script_folder = os.path.dirname(os.path.abspath(__file__))
working_folder = os.path.join(script_folder, "../" + utils.constants.LLM_WORKING_FOLDER)

config_entry = {
    "model": utils.constants.OPENAI_MODEL_NAME,
    "api_key": utils.constants.OPENAI_API_KEY,
}
if utils.constants.OPENAI_API_BASE:
    config_entry["base_url"] = utils.constants.OPENAI_API_BASE

llm_config = {
    "config_list": [config_entry],
    "cache_seed": None,
}

VALID_HUMAN_INPUT_MODES = {"NEVER", "TERMINATE", "ALWAYS"}


def is_docker_available() -> bool:
    """Return True when running inside Docker or when the Docker daemon is reachable."""
    if in_docker_container():
        return True
    try:
        import docker  # noqa: F401
        return bool(is_docker_running())
    except Exception:
        return False


def get_code_execution_config(work_dir: str | None = None, use_docker: bool | str | None = None):
    """Build a safe AutoGen code_execution_config using Docker isolation when available."""
    target_dir = work_dir or os.path.join(working_folder, "code")
    docker_setting = utils.constants.DOCKER_IMAGE or True

    if use_docker is not None:
        if use_docker is False:
            return False
        os.makedirs(target_dir, exist_ok=True)
        return {"work_dir": target_dir, "use_docker": use_docker}

    mode = utils.constants.USE_DOCKER
    if mode in {"0", "false", "no", "f"}:
        return False
    if mode in {"1", "true", "yes", "t"}:
        os.makedirs(target_dir, exist_ok=True)
        return {"work_dir": target_dir, "use_docker": docker_setting}
    if is_docker_available():
        os.makedirs(target_dir, exist_ok=True)
        return {"work_dir": target_dir, "use_docker": docker_setting}
    return False


def get_human_input_mode() -> str:
    """Return a validated AutoGen human_input_mode value."""
    mode = utils.constants.HUMAN_INPUT_MODE
    return mode if mode in VALID_HUMAN_INPUT_MODES else "NEVER"


def confirm_shell_execution(command: str) -> bool:
    """Prompt a human operator before executing a shell command when HITL confirmation is enabled."""
    if not utils.constants.CONFIRM_SHELL_EXECUTION:
        return True
    if not sys.stdin or not sys.stdin.isatty():
        print("[HITL] Blocked shell command in non-interactive session (set CONFIRM_SHELL_EXECUTION=false or pass --yes to allow).")
        return False
    try:
        answer = input(f"\n[HITL] Confirm execution of shell command:\n  {command}\nProceed? [y/N]: ")
    except EOFError:
        return False
    return answer.strip().lower() in {"y", "yes"}


def clean_working_directory(agent_subfolder: str):
    # Check if the folder exists
    working_subfolder = working_folder + agent_subfolder

    # Avoid accidental deletion of the root folder
    if working_subfolder == "":
        print("Cannot delete the root folder.")
        return

    if not os.path.exists(working_subfolder):
        print(f"The folder {working_subfolder} does not exist.")
        return

    # Loop through all the items in the folder
    for filename in os.listdir(working_subfolder):
        file_path = os.path.join(working_subfolder, filename)
        try:
            # If it's a file, remove it
            if os.path.isfile(file_path) or os.path.islink(file_path):
                os.unlink(file_path)
            # If it's a directory, remove it and all its contents
            elif os.path.isdir(file_path):
                shutil.rmtree(file_path)
        except Exception as e:
            print(f"Failed to delete {file_path}. Reason: {e}")
