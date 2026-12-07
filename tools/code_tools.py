import os
import subprocess
from typing_extensions import Annotated

import utils.constants
from utils.shared_config import confirm_shell_execution

CODE_WORKING_FOLDER = utils.constants.LLM_WORKING_FOLDER + "/code"


def exec_shell_command(
    shell_command: Annotated[
        str,
        "The shell command to execute locally",
    ]
) -> Annotated[str, "The output of the command after execution"]:
    if not confirm_shell_execution(shell_command):
        return "Shell command execution declined by Human-in-the-Loop safety control."

    os.makedirs(CODE_WORKING_FOLDER, exist_ok=True)
    return subprocess.check_output(
        shell_command,
        shell=True,
        cwd=CODE_WORKING_FOLDER,
        stderr=subprocess.STDOUT,
        text=True,
    )
