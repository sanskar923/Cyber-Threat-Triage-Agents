import argparse
import sys
import warnings

import autogen
import autogen.runtime_logging

import actions.agent_actions
from agents import caldera_agents, code_agents, text_agents
from agents.text_agents import task_coordinator_agent
import utils.constants
from utils.logger import extract_messages_from_chat_results, save_execution_report
from utils.logs import print_usage_statistics
from utils.shared_config import (
    clean_working_directory,
    get_code_execution_config,
    get_human_input_mode,
)


def init_agents():
    # Disable logging User warnings - better for demos
    # Suppress UserWarnings
    warnings.filterwarnings("ignore", category=UserWarning)

    # Clean working directories
    clean_working_directory("/caldera")
    clean_working_directory("/pdf")
    clean_working_directory("/code")

    # Register tools
    text_agents.register_tools()
    caldera_agents.register_tools()
    code_agents.register_tools()


def retrieve_agent(agent_name):
    if agent_name == "caldera_agent":
        return caldera_agents.caldera_agent
    elif agent_name == "internet_agent":
        return text_agents.internet_agent
    elif agent_name == "text_analyst_agent":
        return text_agents.text_analyst_agent
    elif agent_name == "cmd_exec_agent":
        return code_agents.cmd_exec_agent
    elif agent_name == "log_analyst_agent":
        return text_agents.log_analyst_agent
    else:
        return None


def run_scenario(scenario_name):
    init_agents()

    scenario_agents = []
    scenario_messages = []

    scenario_tasks = []

    if scenario_name in actions.agent_actions.scenarios.keys():
        scenario_action_names = actions.agent_actions.scenarios[scenario_name]

        for scenario_action_name in scenario_action_names:
            for scenario_action in actions.agent_actions.actions[
                scenario_action_name
            ]:
                scenario_agents.append(scenario_action["agent"])
                scenario_messages.append(scenario_action["message"])

                scenario_task = {
                    "recipient": retrieve_agent(scenario_action["agent"]),
                    "message": scenario_action["message"],
                    "silent": False,
                }

                if "clear_history" in scenario_action:
                    scenario_task["clear_history"] = scenario_action["clear_history"]
                else:
                    scenario_task["clear_history"] = True

                if "summary_prompt" in scenario_action:
                    scenario_task["summary_prompt"] = scenario_action["summary_prompt"]

                if "summary_method" in scenario_action:
                    scenario_task["summary_method"] = scenario_action["summary_method"]

                if "carryover" in scenario_action:
                    scenario_task["carryover"] = scenario_action["carryover"]

                scenario_tasks.append(scenario_task)

    chat_results = None
    logging_session_id = None
    exit_status = "not_found"
    exit_code = 1
    error_msg = None

    execution_controls = {
        "code_execution_config": get_code_execution_config(),
        "human_input_mode": get_human_input_mode(),
        "confirm_shell_execution": utils.constants.CONFIRM_SHELL_EXECUTION,
    }

    try:
        if scenario_messages:
            logging_session_id = autogen.runtime_logging.start(
                config={"dbname": "logs.db"}
            )
            try:
                chat_results = task_coordinator_agent.initiate_chats(scenario_tasks)
                exit_status = "success"
                exit_code = 0
            finally:
                autogen.runtime_logging.stop()

            print_usage_statistics(logging_session_id)
        else:
            print("Scenario not found, exiting")
    except Exception as exc:
        exit_status = "error"
        exit_code = 1
        error_msg = str(exc)
        raise
    finally:
        messages, summaries = extract_messages_from_chat_results(
            chat_results, fallback_messages=scenario_messages
        )
        report_path = save_execution_report(
            scenario_name=scenario_name,
            messages=messages,
            exit_status=exit_status,
            exit_code=exit_code,
            session_id=logging_session_id,
            summaries=summaries,
            error=error_msg,
            execution_controls=execution_controls,
        )
        print(f"Audit report saved to: {report_path}")
    return report_path


def _parse_args(argv):
    parser = argparse.ArgumentParser(
        description="Run a cyber-security LLM agent scenario."
    )
    parser.add_argument(
        "scenario",
        nargs="?",
        help="Scenario name to run (e.g., HELLO_AGENTS, DETECT_EDR).",
    )
    parser.add_argument(
        "-y",
        "--yes",
        action="store_true",
        help="Skip interactive HITL confirmation for shell commands.",
    )
    return parser.parse_args(argv)


if __name__ == "__main__":
    args = _parse_args(sys.argv[1:])

    # Check if a scenario is provided
    if not args.scenario:
        print(
            "Please provide a scenario to run. Example: python %s DETECT_EDR"
            % sys.argv[0]
        )
        sys.exit()

    if args.yes:
        utils.constants.CONFIRM_SHELL_EXECUTION = False

    run_scenario(args.scenario)
