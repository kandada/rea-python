"""Process entry points for the ``rea-mcp`` command and ``python -m rea_mcp``."""

from __future__ import annotations

import sys

_GLOBAL_FLAGS = {"--token-count", "--version"}
_GLOBAL_VALUES = {"--output-budget", "--filter-output", "--output-dir"}
_SETTING_ENV = {
    "analysis_provider": "REA_ANALYSIS_PROVIDER",
    "log_level": "REA_LOG_LEVEL",
    "mcp_max_response_bytes": "REA_MCP_MAX_RESPONSE_BYTES",
    "mcp_compact_budget_bytes": "REA_MCP_COMPACT_BUDGET_BYTES",
    "mcp_client": "REA_MCP_CLIENT",
    "input_schema_profile": "REA_MCP_INPUT_SCHEMA_PROFILE",
    "output_schema_profile": "REA_MCP_OUTPUT_SCHEMA_PROFILE",
    "mcp_toolset": "REA_MCP_TOOLSET",
    "mcp_available_only": "REA_MCP_AVAILABLE_ONLY",
    "mcp_clean_room": "REA_MCP_CLEAN_ROOM",
}


def apply_settings_file(start: str | None = None) -> str | None:
    """Load nearest .rea/settings.json as environment defaults.

    Explicit environment variables always win. The file is advisory local
    settings, never a source of credentials.
    """

    import json
    import os
    from pathlib import Path

    from ..application.evidence_store import nearest_project

    root = nearest_project(Path(start or ".").expanduser()) or Path.cwd()
    path = root / ".rea" / "settings.json"
    if not path.is_file():
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(payload, dict):
        return None
    for key, value in payload.items():
        env_name = _SETTING_ENV.get(str(key))
        if env_name is None or env_name in os.environ:
            continue
        if isinstance(value, bool):
            os.environ[env_name] = "true" if value else "false"
        elif isinstance(value, (str, int)):
            os.environ[env_name] = str(value)
    return str(path)


def normalize_global_options(argv: list[str]) -> list[str]:
    """Move known global options before the subcommand.

    Click/Typer only accepts group options before the command. Keeping this in
    one place avoids duplicating ``--output-budget`` on hundreds of commands.
    Do not solve this by adding options to every subcommand: that breaks
    compatibility whenever Typer changes its parameter classes.
    """

    global_parts: list[str] = []
    rest: list[str] = []
    index = 0
    while index < len(argv):
        arg = argv[index]
        if arg == "--":
            rest.extend(argv[index:])
            break
        if arg == "--json":
            index += 1
            continue
        if arg in _GLOBAL_VALUES and index + 1 < len(argv):
            global_parts.extend([arg, argv[index + 1]])
            index += 2
            continue
        matched = next(
            (name for name in _GLOBAL_VALUES if arg.startswith(f"{name}=")),
            None,
        )
        if matched is not None:
            global_parts.append(arg)
            index += 1
            continue
        if arg in _GLOBAL_FLAGS:
            global_parts.append(arg)
            index += 1
            continue
        rest.append(arg)
        index += 1
    return [*global_parts, *rest]


def cli_main() -> None:
    """Console-script entry point (``rea-mcp`` / ``rea-python`` / ``rea``)."""

    from ..cli.app import app

    apply_settings_file()
    sys.argv = [sys.argv[0], *normalize_global_options(sys.argv[1:])]

    try:
        app()
    except BrokenPipeError:
        try:
            import os

            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
        except OSError:
            pass
        raise SystemExit(141) from None


def main() -> None:
    cli_main()


if __name__ == "__main__":  # pragma: no cover
    main()


__all__ = ["cli_main", "main"]
