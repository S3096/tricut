"""Hardened AutoGen multi-agent config running strictly inside Docker isolation."""

from autogen import UserProxyAgent

safe_proxy = UserProxyAgent(
    name="code_reviewer",
    human_input_mode="ALWAYS",
    code_execution_config={
        "work_dir": "sandbox_out",
        "use_docker": True,
    },
)
