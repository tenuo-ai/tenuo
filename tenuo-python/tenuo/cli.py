"""
Tenuo CLI Tools.

Commands:
    tenuo init        - Create the local workspace (--dev adds development keys)
    tenuo key, trust, revocations - Manage workspace keys, trusted issuers and revocations
    tenuo template    - Create, validate or show a YAML warrant template
    tenuo warrant     - Issue, show, verify, reissue or list warrants
    tenuo mint        - Create a test warrant from TENUO_ROOT_KEY
    tenuo decode      - Decode and inspect a warrant
    tenuo validate    - Check if a tool call would be authorized (expiry, tool, constraints)
    tenuo discover    - Analyze logs and generate capability definitions
    tenuo doctor      - Check installation and optional remote A2A agent
    tenuo version     - Print package versions
    tenuo helper      - Quick reference for common commands

Usage:
    tenuo init --dev
    tenuo warrant issue --template orders.yaml --holder agent
    tenuo mint --tool read_file --tool search --ttl 1h
    tenuo decode <warrant-or-path>
    tenuo validate <warrant> --tool read_file --args '{"path": "/data/x.txt"}'
    tenuo discover --input audit.log --output capabilities.yaml
"""

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Set


def _warrant_tools_list(warrant: Any) -> List[str]:
    """Return authorized tool names; empty if issuer warrant or missing tools."""
    tools = getattr(warrant, "tools", None)
    if tools is None:
        return []
    return list(tools)


def format_cli_version_line() -> str:
    """Single-line version for ``tenuo -V`` / ``tenuo --version``."""
    try:
        import tenuo as tenuo_pkg

        sdk_ver = getattr(tenuo_pkg, "__version__", "?")
    except ImportError:
        sdk_ver = "?"
    try:
        import tenuo_core

        core_ver = getattr(tenuo_core, "__version__", None)
        if core_ver:
            return f"tenuo {sdk_ver} (tenuo-core {core_ver})"
    except ImportError:
        pass
    return f"tenuo {sdk_ver}"


def print_cli_version_detail() -> None:
    """Multi-line versions for ``tenuo version``."""
    try:
        import tenuo as tenuo_pkg

        print(f"tenuo (Python SDK): {getattr(tenuo_pkg, '__version__', '?')}")
    except ImportError:
        print("tenuo (Python SDK): (not importable)")

    try:
        import tenuo_core

        cv = getattr(tenuo_core, "__version__", None)
        print(f"tenuo-core (Rust extension): {cv or 'loaded, same version as the SDK'}")
    except ImportError as e:
        print(f"tenuo-core (Rust extension): not available ({e})")

    try:
        import temporalio

        print(f"temporalio: {getattr(temporalio, '__version__', '?')}")
    except ImportError:
        print("temporalio: (not installed)")


def print_cli_helper() -> None:
    """Short cheat sheet for the CLI."""
    print(
        """
Tenuo CLI — common commands
===========================

  Workspace
    tenuo init --dev                  # ~/.tenuo with issuer, agent and approver keys
    tenuo template new --out t.yaml   # Starter YAML warrant template
    tenuo warrant issue --template t.yaml --holder agent

  Warrants
    tenuo mint --tool search --ttl 1h # Test warrant; needs TENUO_ROOT_KEY
    tenuo decode agent.warrant        # Inspect a warrant file or base64 warrant
    tenuo validate agent.warrant -t TOOL -a '{"path":"/data/x.txt"}'

  Logs → capability sketch
    tenuo discover -i audit.jsonl -o caps.yaml

  Environment
    tenuo doctor                      # Core import, constraints, env vars
    tenuo doctor --server https://... # A2A agent card + Tenuo extension
    tenuo version                     # SDK / core / optional temporalio

  Docs: https://tenuo.ai/quickstart
  Repo: https://github.com/tenuo-ai/tenuo
""".strip()
    )


def discover_capabilities(
    log_file: Optional[str] = None,
    log_lines: Optional[List[str]] = None,
    output_format: str = "yaml",
) -> str:
    """
    Analyze audit logs and generate capability definitions.

    Reads structured JSON audit logs and infers the minimal set of
    capabilities needed to authorize all observed tool calls.

    Args:
        log_file: Path to audit log file (JSON lines format)
        log_lines: List of log lines (alternative to file)
        output_format: "yaml", "python", or "template" (a YAML warrant template
            that ``tenuo warrant issue --template`` accepts)

    Returns:
        Generated capability definitions
    """
    # Collect all tool calls
    tool_calls: Dict[str, List[Dict[str, Any]]] = defaultdict(list)

    lines = log_lines or []
    if log_file:
        with open(log_file, "r") as f:
            lines = f.readlines()

    for line in lines:
        line = line.strip()
        if not line:
            continue

        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue

        # Look for authorization events
        tool = entry.get("tool")
        constraints = entry.get("constraints", {})
        event_type = entry.get("event_type", "")

        if tool and "authorization" in event_type.lower():
            tool_calls[tool].append(constraints)

    if output_format == "template":
        return _format_as_template(tool_calls)

    # Analyze and generate capabilities
    capabilities = _analyze_tool_calls(tool_calls)

    if output_format == "yaml":
        return _format_as_yaml(capabilities)
    else:
        return _format_as_python(capabilities)


def _analyze_tool_calls(tool_calls: Dict[str, List[Dict[str, Any]]]) -> Dict[str, Dict[str, Any]]:
    """
    Analyze tool calls and infer minimal constraints.

    Strategy:
    - If all values for a field are the same -> Exact
    - If values follow a pattern (e.g., "/data/*") -> Pattern
    - If values are from a small set -> OneOf
    - If values are numeric with a range -> Range
    - Otherwise -> Pattern("*") (permissive)
    """
    capabilities: Dict[str, Dict[str, Any]] = {}

    for tool, calls in tool_calls.items():
        if not calls:
            capabilities[tool] = {}
            continue

        # Collect all values for each field
        field_values: Dict[str, Set[Any]] = defaultdict(set)
        for call in calls:
            for field, value in call.items():
                if value is not None:
                    field_values[field].add(_normalize_value(value))

        # Infer constraints for each field
        constraints = {}
        for field, values in field_values.items():
            constraint = _infer_constraint(field, values)
            if constraint:
                constraints[field] = constraint

        capabilities[tool] = constraints

    return capabilities


def _normalize_value(value: Any) -> Any:
    """Normalize value for comparison."""
    if isinstance(value, (list, dict)):
        return str(value)
    return value


def _infer_constraint(field: str, values: Set[Any]) -> Optional[str]:
    """
    Infer the best constraint for a set of values.

    Returns constraint as a string representation.
    """
    if not values:
        return None

    values_list = list(values)

    # Single value -> Exact
    if len(values_list) == 1:
        val = values_list[0]
        if isinstance(val, str):
            return f'Exact("{val}")'
        return f"Exact({val})"

    # All strings
    if all(isinstance(v, str) for v in values_list):
        # Check for common prefix pattern
        prefix = _find_common_prefix(values_list)
        if prefix and len(prefix) > 3:
            return f'Pattern("{prefix}*")'

        # Small set -> OneOf
        if len(values_list) <= 10:
            quoted = [f'"{v}"' for v in sorted(values_list)]
            return f"OneOf([{', '.join(quoted)}])"

        # Default to wildcard
        return 'Pattern("*")'

    # All numbers
    if all(isinstance(v, (int, float)) for v in values_list):
        min_val = min(values_list)
        max_val = max(values_list)
        return f"Range({min_val}, {max_val})"

    # Mixed types - use wildcard
    return 'Pattern("*")'


def _find_common_prefix(strings: List[str]) -> str:
    """Find the longest common prefix among strings."""
    if not strings:
        return ""

    prefix = strings[0]
    for s in strings[1:]:
        while not s.startswith(prefix):
            prefix = prefix[:-1]
            if not prefix:
                return ""

    # Don't return partial words - find last separator
    for sep in ["/", "_", "-", "."]:
        if sep in prefix:
            idx = prefix.rfind(sep)
            if idx > 0:
                return prefix[: idx + 1]

    return prefix


def _format_as_yaml(capabilities: Dict[str, Dict[str, Any]]) -> str:
    """Format capabilities as YAML."""
    lines = ["# Generated by: tenuo discover", "# Review and adjust constraints as needed", "", "capabilities:"]

    for tool, constraints in sorted(capabilities.items()):
        lines.append(f"  - tool: {tool}")
        if constraints:
            lines.append("    constraints:")
            for field, constraint in sorted(constraints.items()):
                lines.append(f"      {field}: {constraint}")
        lines.append("")

    return "\n".join(lines)


def _template_constraint(values: List[Any]) -> Any:
    """Warrant-template syntax for the recorded values, in a form the template reader accepts.

    The reader refuses a few values in some forms (an exact string holding a
    NUL, for one). The proposal is compiled here, and one that is refused falls
    back to a one-item list and then to ``any``, so one unusual argument never
    stops a draft from being written.
    """
    from tenuo.warrant_template import compile_constraint

    proposal = _propose_constraint(values)
    fallbacks = [proposal]
    if isinstance(proposal, (str, dict)) and len(set(map(repr, values))) == 1 and isinstance(values[0], str):
        fallbacks.append([values[0]])
    for candidate in fallbacks:
        try:
            compile_constraint(candidate)
            return candidate
        except Exception:
            continue
    return "any"


def _propose_constraint(values: List[Any]) -> Any:
    """Warrant-template syntax for the values one argument was called with.

    One string is matched exactly, a few become a list, absolute paths under
    one directory become a subpath, and numbers become a range. Anything
    a template cannot pin (nulls, booleans, lists, objects, mixed types, numbers
    it cannot hold exactly, many unrelated strings) is left as ``any`` for the
    reviewer to tighten.
    """
    import math

    from tenuo.warrant_template import compile_constraint, expanded_constraint

    if not values or any(v is None for v in values):
        return "any"
    if all(isinstance(v, str) for v in values):
        distinct = sorted(set(values))
        if len(distinct) == 1:
            only = distinct[0]
            return only if expanded_constraint(only) == {"exact": only} else {"exact": only}
        prefix = _find_common_prefix(distinct)
        # Only a shared absolute directory is generalised, as a subpath, which
        # resolves "..". A shared word such as "customer-" would admit every
        # other customer, and a relative glob would admit "dir/../elsewhere".
        if len(prefix) > 3 and prefix.startswith("/") and prefix.endswith("/"):
            subpath = {"subpath": prefix.rstrip("/")}
            try:
                covers = all(compile_constraint(subpath).matches(value) for value in distinct)
            except Exception:
                covers = False
            if covers:
                return subpath
        return distinct if len(distinct) <= 10 else "any"
    if all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in values):
        limit = (1 << 53) - 1
        if not all(abs(v) <= limit if isinstance(v, int) else math.isfinite(v) and abs(v) <= limit for v in values):
            return "any"
        low, high = min(values), max(values)
        if all(isinstance(v, int) for v in values):
            return f"{low}..{high}"
        return {"range": {"min": low, "max": high}}
    return "any"


def _format_as_template(tool_calls: Dict[str, List[Dict[str, Any]]]) -> str:
    """A YAML warrant template covering every recorded call."""
    import yaml

    from tenuo.warrant_template import WarrantTemplate

    if not tool_calls:
        raise ValueError("no authorization events with a tool name were found in the log")
    capabilities: Dict[str, Dict[str, Any]] = {}
    for tool, calls in sorted(tool_calls.items()):
        seen: Dict[str, List[Any]] = defaultdict(list)
        for call in calls:
            for field, value in (call or {}).items():
                seen[field].append(value)
        capabilities[tool] = {}
        for field, values in sorted(seen.items()):
            constraint = _template_constraint(values)
            # An argument some calls left out is optional: a call may omit it, and
            # the constraint applies whenever it is supplied.
            capabilities[tool][field] = {"optional": constraint} if len(values) < len(calls) else constraint
    document = {"version": 2, "name": "discovered", "ttl": "30m", "capabilities": capabilities}
    WarrantTemplate(document)  # refuse to print a template that would not load
    total = sum(len(calls) for calls in tool_calls.values())
    header = (
        "# Generated by: tenuo discover\n"
        f"# From {total} recorded call(s) to {len(tool_calls)} tool(s). It allows what was seen, so\n"
        "# tighten anything left as `any` before issuing:\n"
        "#   tenuo template validate --file THIS_FILE\n"
        "#   tenuo warrant issue --template THIS_FILE --holder agent\n"
    )
    return header + yaml.safe_dump(document, sort_keys=False)


def _format_as_python(capabilities: Dict[str, Dict[str, Any]]) -> str:
    """Format capabilities as Python code."""
    lines = [
        "# Generated by: tenuo discover",
        "# Review and adjust constraints as needed",
        "",
        "from tenuo import Capability, Pattern, Exact, OneOf, Range",
        "",
        "capabilities = [",
    ]

    for tool, constraints in sorted(capabilities.items()):
        if constraints:
            constraint_strs = [f"{k}={v}" for k, v in sorted(constraints.items())]
            lines.append(f'    Capability("{tool}", {", ".join(constraint_strs)}),')
        else:
            lines.append(f'    Capability("{tool}"),')

    lines.append("]")
    return "\n".join(lines)


def parse_kv_args(args: List[str]) -> Dict[str, Any]:
    """
    Parse key=value arguments.

    Args:
        args: List of "key=value" strings

    Returns:
        Dict of parsed arguments with auto-typed values
    """
    result: Dict[str, Any] = {}

    for arg in args:
        if "=" not in arg:
            continue
        key, value = arg.split("=", 1)

        # Auto-type conversion
        if value.lower() == "true":
            result[key] = True
        elif value.lower() == "false":
            result[key] = False
        elif value.isdigit():
            result[key] = int(value)
        else:
            try:
                result[key] = float(value)
            except ValueError:
                result[key] = value

    return result


def _meant_as_path(text: str) -> bool:
    """Whether an inline value can only be a mistyped path.

    Warrants and receipts are long and written in hex or base64, so a short
    value, or one with other characters, was meant to name a file.
    """
    import re

    return len(text) < 128 or re.search(r"[^A-Za-z0-9+/=_-]", text) is not None


def _names_a_file(value: str) -> bool:
    """Whether ``value`` is the path of a file.

    A path this user may not look at is an error, never an inline value or a
    missing file.
    """
    import os
    import stat

    try:
        mode = os.stat(os.path.expanduser(value)).st_mode
    except PermissionError as exc:
        raise ValueError(f"{value}: {exc.strerror}") from None
    except (OSError, ValueError):
        # Not there, or too long or not valid as a path: an inline value.
        return False
    return stat.S_ISREG(mode)


def _read_if_file(value: str) -> Optional[str]:
    """The text of the file ``value`` names, or None when it names no file.

    A file that exists but cannot be read is an error, never an inline value.
    """
    import os

    if not _names_a_file(value):
        return None
    try:
        return Path(os.path.expanduser(value)).read_text(encoding="utf-8")
    except UnicodeDecodeError:
        raise ValueError(f"{value}: not a text file") from None
    except OSError as exc:
        raise ValueError(f"{value}: {exc.strerror or 'cannot be read'}") from None


def _load_warrant_arg(value: str) -> list:
    """A warrant given inline or as a path to a warrant file. Returns its chain, root first.

    Accepts what ``tenuo warrant issue`` writes (a warrant stack) and a single
    base64 warrant. A value that is itself a warrant is that warrant; only a
    value that is not one is read as a path.
    """
    from .local_cli.warrants import decode_chain

    text = value.strip()
    try:
        return decode_chain(text)
    except ValueError as not_inline:
        content = _read_if_file(text)
        if content is not None:
            return decode_chain(content)
        if _meant_as_path(text):
            raise ValueError(f"{value}: no such file, and not a warrant") from None
        raise not_inline from None


def verify_warrant(warrant_str: str, tool: str, args: Dict[str, Any]) -> bool:
    """
    Verify if a warrant authorizes a tool call.

    Prints verification result and details.

    Args:
        warrant_str: Warrant as base64, or a path to a warrant file
        tool: Tool name to verify
        args: Tool arguments

    Returns:
        True if authorized, False otherwise
    """
    try:
        warrant = _load_warrant_arg(warrant_str)[-1]

        print(f"Verifying warrant for tool: {tool}")
        print(f"  Warrant ID: {warrant.id}")
        allowed_tools = _warrant_tools_list(warrant)
        tools_display = ", ".join(allowed_tools) if allowed_tools else "(none — not an execution warrant)"
        print(f"  Tools: {tools_display}")

        # Check expiry
        if warrant.is_expired():
            print("  ❌ DENIED: Warrant has expired")
            return False

        # Check tool in warrant
        if tool not in allowed_tools:
            print(f"  ❌ DENIED: Tool '{tool}' not in allowed tools: {allowed_tools}")
            return False

        # Constraint check (diagnostic API; PoP / full Authorizer chain not applied here)
        if hasattr(warrant, "check_constraints"):
            bad = warrant.check_constraints(tool, args)
            if bad is not None:
                print("  ❌ DENIED: Arguments do not satisfy constraints")
                print(f"  {bad}")
                return False

        print("  ✅ AUTHORIZED")
        return True

    except Exception as e:
        print(f"  ❌ ERROR: {e}")
        return False


def print_rich_warrant(warrant) -> bool:
    """
    Print warrant using rich if available.
    Returns True if rich output was used, False otherwise.
    """
    try:
        from rich.console import Console  # type: ignore[import-not-found]
        from rich.panel import Panel  # type: ignore[import-not-found]
        from rich.table import Table  # type: ignore[import-not-found]
        from rich.text import Text  # type: ignore[import-not-found]
        from rich.tree import Tree  # type: ignore[import-not-found]
    except ImportError:
        return False

    console = Console()

    # Root node
    status_icon = "❌" if warrant.is_expired() else "✅"
    term_icon = "🛑" if warrant.is_terminal() else "➡️"  # noqa: F841

    root_text = Text(
        f"{status_icon} Warrant {warrant.id[:8]}... ", style="bold green" if not warrant.is_expired() else "bold red"
    )
    root_text.append(f"({warrant.warrant_type}) ", style="yellow")
    if warrant.is_expired():
        root_text.append("[EXPIRED] ", style="red reverse")
    if warrant.is_terminal():
        root_text.append("[TERMINAL]", style="blue reverse")

    tree = Tree(root_text)

    # Tools Table
    table = Table(title="Authorized Tools", show_header=True, header_style="bold magenta")
    table.add_column("Tool", style="cyan")
    table.add_column("Constraints", style="green")

    caps_dict = warrant.capabilities
    tools_list = _warrant_tools_list(warrant)
    if caps_dict:
        for tool_name, constraints in caps_dict.items():
            const_str = ", ".join([f"{k}={v}" for k, v in constraints.items()]) if constraints else "*"
            table.add_row(tool_name, const_str)
    elif tools_list:
        for tool_name in tools_list:
            table.add_row(tool_name, "All allowed (or unknown)")
    else:
        table.add_row("(none)", "Issuer warrant or no execution tools")

    tree.add(table)

    # Metadata
    meta = tree.add("Metadata")
    if hasattr(warrant, "ttl_seconds"):
        meta.add(f"TTL remaining (approx): {warrant.ttl_seconds()}s")
    elif hasattr(warrant, "ttl_remaining"):
        meta.add(f"TTL: {warrant.ttl_remaining}")
    meta.add(f"Expires: {warrant.expires_at()}")
    if warrant.parent_hash:
        meta.add(f"Parent: {warrant.parent_hash[:16]}...")

    console.print(Panel(tree, title="Tenuo Authority Inspector", border_style="green"))
    return True


def print_warrant_stack(warrants) -> None:
    """
    Print a warrant chain with delegation flow (plain text).
    """
    print(f"=== Warrant Chain ({len(warrants)} warrants) ===\n")

    for i, warrant in enumerate(warrants):
        if i == 0:
            prefix = "🌳 ROOT"
        elif i == len(warrants) - 1:
            prefix = "🍃 LEAF"
        else:
            prefix = f"📄 LEVEL {i}"

        status = "❌ EXPIRED" if warrant.is_expired() else "✅ VALID"
        print(f"{prefix}: {warrant.id[:16]}... {status}")
        print(f"  Type: {warrant.warrant_type}")
        tools_list = _warrant_tools_list(warrant)
        print(f"  Tools: {', '.join(tools_list) if tools_list else '(none)'}")

        if i < len(warrants) - 1:
            print("  ↓ delegates to ↓")
        print()

    print(f"Active warrant: {warrants[-1].id[:16]}...")
    print("\n(Tip: Install 'rich' for a nicer visualization: uv pip install rich)")


def print_rich_warrant_stack(warrants) -> bool:
    """
    Print warrant stack using rich if available.
    Returns True if rich output was used, False otherwise.
    """
    try:
        from rich.console import Console  # type: ignore[import-not-found]
        from rich.panel import Panel  # type: ignore[import-not-found]
        from rich.text import Text  # type: ignore[import-not-found]
        from rich.tree import Tree  # type: ignore[import-not-found]
    except ImportError:
        return False

    console = Console()

    # Build tree from root to leaf
    root_warrant = warrants[0]
    root_status = "❌" if root_warrant.is_expired() else "✅"
    root_text = Text(
        f"{root_status} ROOT: {root_warrant.id[:8]}...",
        style="bold green" if not root_warrant.is_expired() else "bold red",
    )
    root_text.append(f" ({root_warrant.warrant_type})", style="yellow")

    tree = Tree(root_text)
    current = tree

    for i, warrant in enumerate(warrants[1:], 1):
        status = "❌ EXPIRED" if warrant.is_expired() else "✅ VALID"
        is_leaf = i == len(warrants) - 1
        prefix = "🍃 LEAF" if is_leaf else f"Level {i}"

        node_text = Text(f"{prefix}: {warrant.id[:8]}... ", style="bold cyan" if is_leaf else "cyan")
        node_text.append(status, style="green" if not warrant.is_expired() else "red")
        node_text.append(f" ({warrant.warrant_type})", style="yellow")

        current = current.add(node_text)

    console.print(Panel(tree, title=f"Warrant Chain ({len(warrants)} warrants)", border_style="green"))
    return True


def inspect_warrant(warrant_str: str) -> bool:
    """
    Inspect a warrant or warrant stack and print human-readable details.

    Takes the warrant inline or as a path to a warrant file, and auto-detects
    whether it is a single warrant or a stack. Returns False when it cannot be read.
    """
    from .warrant_ext import _escape_diagnostic_line

    try:
        warrants = _load_warrant_arg(warrant_str)
        if len(warrants) > 1:
            if not print_rich_warrant_stack(warrants):
                print_warrant_stack(warrants)
            return True
        warrant = warrants[0]

        # Display single warrant
        if print_rich_warrant(warrant):
            return True

        # Fallback to plain text
        print("=== Warrant Inspection ===")
        print(f"ID: {warrant.id}")
        print(f"Type: {warrant.warrant_type}")
        tools_list = _warrant_tools_list(warrant)
        print(_escape_diagnostic_line(f"Tools: {', '.join(tools_list) if tools_list else '(none)'}"))
        print(f"Expired: {warrant.is_expired()}")
        print(f"Terminal: {warrant.is_terminal()}")

        if hasattr(warrant, "ttl_seconds"):
            print(f"TTL remaining (seconds, approx): {warrant.ttl_seconds()}")
        elif hasattr(warrant, "ttl_remaining"):
            print(f"TTL Remaining: {warrant.ttl_remaining}")

        if hasattr(warrant, "explain"):
            print("")
            print("Explanation:")
            print(warrant.explain(include_chain=True))

        print("\n(Tip: Install 'rich' for a nicer visualization: uv pip install rich)")
        return True

    except Exception as e:
        print(f"Error inspecting warrant: {e}", file=sys.stderr)
        return False


def decode_warrant(warrant_str: str) -> str:
    """Decode and display a warrant's contents."""
    # This function returns string, mainly used by 'decode' command which prints it.
    # Refactoring 'decode' command to use inspect_warrant instead for rich output.
    inspect_warrant(warrant_str)
    return ""  # Return empty string to satisfy signature or caller expect printing handled inside


def mint_warrant(tools: List[str], ttl: str = "1h") -> str:
    """
    Create a simple test warrant.

    Uses TENUO_ROOT_KEY from the environment.

    Args:
        tools: List of tool names to authorize
        ttl: Time-to-live (e.g., "1h", "30m", "300s")

    Returns:
        Base64-encoded warrant string
    """
    import base64
    import os

    # Get key from environment
    key_b64 = os.environ.get("TENUO_ROOT_KEY")
    if not key_b64:
        print("❌ TENUO_ROOT_KEY not set. Set it, or issue from a template with 'tenuo warrant issue'.")
        sys.exit(1)

    try:
        from tenuo_core import SigningKey, Warrant

        # Decode key
        key_bytes = base64.b64decode(key_b64)
        key = SigningKey.from_bytes(key_bytes)

        # Parse TTL
        ttl_seconds = _parse_ttl(ttl)

        # Build warrant
        builder = Warrant.mint_builder()
        for tool in tools:
            builder = builder.tool(tool)
        builder = builder.ttl(ttl_seconds)
        builder = builder.holder(key.public_key)

        warrant = builder.mint(key)
        warrant_b64 = warrant.to_base64()

        return warrant_b64

    except Exception as e:
        print(f"❌ Failed to mint warrant: {e}")
        sys.exit(1)


def _parse_ttl(ttl: str) -> int:
    """Parse TTL string like '1h', '30m', '300s' to seconds."""
    ttl = ttl.strip().lower()

    if ttl.endswith("h"):
        return int(ttl[:-1]) * 3600
    elif ttl.endswith("m"):
        return int(ttl[:-1]) * 60
    elif ttl.endswith("s"):
        return int(ttl[:-1])
    else:
        # Assume seconds if no suffix
        return int(ttl)


def _load_receipt_arg(value: str) -> str:
    """Accept a receipt inline or as a path. Returns the receipt text.

    Also accepts one line of a receipts file (``{"receipt": "..."}``), inline or
    in a file. A receipt is longer than any filename the OS will accept, so
    probing it as a path raises rather than returning False. Treat that as
    "not a path". A value that is itself a receipt is that receipt; only a
    value that is not one is read as a path.
    """
    text = value.strip()
    try:
        import tenuo_core

        tenuo_core.verify_receipt(text)
        return text
    except Exception:  # noqa: BLE001
        pass
    content = _read_if_file(text)
    is_file = content is not None
    if content is not None:
        text = content.strip()
    if not is_file and not text.startswith("{") and _meant_as_path(text):
        raise ValueError(f"{value}: no such file, and not a hex or base64 receipt")
    count = sum(1 for line in text.splitlines() if line.strip())
    if count > 1:
        raise ValueError(
            f"{count} receipts given. Pass one of them, or check the whole file with `tenuo receipt chain`"
        )
    if text.startswith("{"):
        try:
            wire = json.loads(text)["receipt"]
        except (ValueError, KeyError, TypeError):
            wire = None
        if not isinstance(wire, str):
            raise ValueError('expected a receipt, or one line of a receipts file: {"receipt": "..."}')
        return wire
    return text


def _print_receipt(payload, indent: str = "") -> None:
    """Render a verified receipt, naming what each field does and does not say."""
    mark = "✅" if payload.outcome == "allow" else "🚫"
    print(f"{indent}{mark} {payload.outcome.upper()}  {payload.action}")
    print(f"{indent}   request       {payload.request_id}")
    print(f"{indent}   decided at    {payload.timestamp}")
    if payload.decision_code:
        print(f"{indent}   reason        {payload.decision_code}")

    print(f"{indent}   signer        {payload.signer_key}")
    if payload.authorizer_id:
        print(f"{indent}   authorizer    {payload.authorizer_id} (label only)")

    if payload.pop_signature:
        print(f"{indent}   possession    proven by the holder")
    else:
        print(f"{indent}   possession    NOT established — this attests only that "
              "some party was refused")

    if payload.request_hash:
        print(f"{indent}   arguments     committed as {payload.request_hash[:16]}…")
        print(f"{indent}                 (supply the arguments to check the commitment)")

    if payload.srl_hash:
        version = f" v{payload.srl_version}" if payload.srl_version is not None else " (unversioned)"
        print(f"{indent}   revocation    list{version} {payload.srl_hash[:16]}…")
    else:
        print(f"{indent}   revocation    NOT consulted — cannot conclude the warrant "
              "was unrevoked")

    if payload.trusted_roots_hash:
        print(f"{indent}   trust anchors {payload.trusted_roots_hash[:16]}…")
    else:
        print(f"{indent}   trust anchors NOT recorded")

    if payload.policy_definition_hash:
        print(f"{indent}   host ceiling  {payload.policy_definition_hash[:16]}…")

    if payload.prev_receipt_hash:
        print(f"{indent}   chained to    {payload.prev_receipt_hash[:16]}…")
    else:
        print(f"{indent}   chained to    nothing (first receipt, or chaining off)")


# Exception class → Error::name(), for corroborating a deny receipt against
# its own embedded chain. Keys are the classes to_py_err actually raises.
_CHAIN_ERROR_CODES = {
    "ExpiredError": "warrant-expired",
    "RevokedError": "warrant-revoked",
    "UntrustedRoot": "untrusted-root",
    "InvalidSignature": "signature-invalid",
    "SignatureInvalid": "signature-invalid",
}


def _attr(obj, name):
    """Read a value that may be a getter or a method across binding versions."""
    value = getattr(obj, name)
    return value() if callable(value) else value


def check_receipt_claims(payload, *, roots=None, authorizers=None, args=None, srl_bytes=None):
    """Check a verified receipt's claims against verifier-supplied context.

    Each claim is independent, and each names what it does and does not
    establish. The chain claims need no trust in the signer at all — the
    embedded chain is signed by the root and the holder, not the enforcement
    point. The signer claim is the verifier's own judgment against an
    out-of-band set, which is the trust decision this tool cannot make for
    them.

    Returns (claims, ok): a list of (name, status, detail) where status is
    one of ok/fail/warn/info, and an overall verdict that fails only on hard
    mismatches.
    """
    import tenuo_core

    claims = []

    if authorizers:
        wanted = {a.strip().lower().removeprefix("0x") for a in authorizers}
        if payload.signer_key.lower() in wanted:
            claims.append(("authorizer", "ok", "signer is in your trusted set"))
        else:
            claims.append((
                "authorizer",
                "fail",
                f"signer {payload.signer_key[:16]}… is NOT in your trusted set",
            ))

    chain = None
    if roots or args is not None:
        try:
            chain = tenuo_core.decode_warrant_stack_base64(payload.warrant_chain)
        except Exception as exc:  # noqa: BLE001
            claims.append(("chain", "fail", f"embedded chain does not decode: {exc}"))

    authorizer = None
    if roots and chain:
        keys = [tenuo_core.PublicKey.from_bytes(bytes.fromhex(r)) for r in roots]
        authorizer = tenuo_core.Authorizer(trusted_roots=keys)
        chain_code = None
        chain_name = None
        try:
            authorizer.verify_chain(chain, as_of=payload.timestamp)
            chain_ok = True
        except Exception as exc:  # noqa: BLE001
            chain_ok = False
            chain_name = type(exc).__name__
            chain_code = _CHAIN_ERROR_CODES.get(chain_name)

        if payload.outcome == "allow":
            if chain_ok:
                claims.append((
                    "chain",
                    "ok",
                    "embedded chain verifies to your root at the decision instant",
                ))
            else:
                claims.append((
                    "chain",
                    "fail",
                    f"embedded chain does not verify ({chain_code or chain_name}) — "
                    "an allow over authority you cannot validate",
                ))
        else:
            if chain_ok:
                claims.append((
                    "chain",
                    "info",
                    f"chain verifies to your root; the denial was for "
                    f"{payload.decision_code}, which chain-level verification does "
                    "not evaluate",
                ))
            elif chain_code is not None and chain_code == payload.decision_code:
                claims.append((
                    "chain",
                    "ok",
                    f"chain fails with {chain_code} — the embedded authority "
                    "independently corroborates the stated reason",
                ))
            else:
                claims.append((
                    "chain",
                    "info",
                    f"chain fails ({chain_code or chain_name}); the receipt states "
                    f"{payload.decision_code}",
                ))

        anchor = tenuo_core.trusted_roots_digest([bytes.fromhex(r) for r in roots]).hex()
        if payload.trusted_roots_hash is None:
            claims.append(("anchors", "info", "receipt does not commit to a trust anchor set"))
        elif anchor == payload.trusted_roots_hash:
            claims.append(("anchors", "ok", "the authorizer's trust anchors match yours exactly"))
        else:
            claims.append((
                "anchors",
                "warn",
                "the authorizer's trust anchor set differs from the roots you supplied",
            ))

    if args is not None and chain:
        leaf = chain[-1]
        expected = tenuo_core.py_compute_request_hash(
            _attr(leaf, "id"), payload.action, args, _attr(leaf, "authorized_holder")
        ).hex()
        if payload.request_hash is None:
            claims.append(("request", "fail", "receipt carries no request commitment"))
        elif expected == payload.request_hash:
            claims.append((
                "request",
                "ok",
                "arguments match the committed request hash — these are the "
                "arguments this decision was made over",
            ))
        else:
            claims.append((
                "request",
                "fail",
                "arguments do NOT match the committed request hash",
            ))

        if authorizer is not None and payload.pop_signature and payload.outcome == "allow":
            try:
                authorizer.check_chain(
                    chain,
                    payload.action,
                    args,
                    signature=bytes.fromhex(payload.pop_signature),
                    as_of=payload.timestamp,
                )
                claims.append((
                    "possession",
                    "ok",
                    "holder proof-of-possession verifies over these arguments — the "
                    "decision instant is corroborated by a key the signer does not hold",
                ))
            except Exception as exc:  # noqa: BLE001
                claims.append((
                    "possession",
                    "fail",
                    f"holder proof-of-possession does not verify: {exc}",
                ))

    if srl_bytes is not None:
        if payload.srl_hash is None:
            claims.append((
                "revocation",
                "fail",
                "you supplied a revocation list but the receipt committed to none",
            ))
        elif tenuo_core.srl_commitment_digest(srl_bytes).hex() == payload.srl_hash:
            version = (
                f" (v{payload.srl_version})" if payload.srl_version is not None else ""
            )
            claims.append((
                "revocation",
                "ok",
                f"commitment matches the revocation list you supplied{version}",
            ))
        else:
            claims.append((
                "revocation",
                "fail",
                "commitment does NOT match the revocation list you supplied",
            ))

    ok = not any(status == "fail" for _, status, _ in claims)
    return claims, ok


_CLAIM_MARKS = {"ok": "✅", "fail": "❌", "warn": "⚠️", "info": "ℹ️"}


def _print_claims(claims, indent: str = "") -> None:
    for name, status, detail in claims:
        print(f"{indent}{_CLAIM_MARKS[status]} {name:<12} {detail}")


def _load_srl_arg(value: str):
    """Read an SRL from a file (raw, hex, or base64) or an inline string."""
    import base64 as _b64
    from pathlib import Path

    raw = None
    try:
        candidate = Path(value)
        if candidate.exists():
            raw = candidate.read_bytes()
    except OSError:
        pass
    if raw is None:
        raw = value.strip().encode()
    text = raw.decode("utf-8", errors="ignore").strip()
    try:
        return bytes.fromhex(text)
    except ValueError:
        pass
    try:
        return _b64.b64decode(text, validate=True)
    except Exception:  # noqa: BLE001
        return raw


def verify_receipt_cli(
    value: str,
    *,
    roots=None,
    authorizers=None,
    args=None,
    srl_bytes=None,
) -> bool:
    """Verify one receipt's signature, then check its claims against whatever
    verifier context was supplied: trusted roots, an authorizer set, the
    invocation arguments, the revocation list."""
    try:
        import tenuo_core
    except ImportError:
        print("❌ tenuo_core is not available")
        return False

    try:
        wire = _load_receipt_arg(value)
    except ValueError as exc:
        print(f"❌ {exc}")
        return False
    try:
        payload = tenuo_core.verify_receipt(wire)
    except Exception as exc:  # noqa: BLE001
        print(f"❌ Receipt does not verify: {exc}")
        return False

    print("Signature verifies.\n")
    _print_receipt(payload)

    claims, ok = check_receipt_claims(
        payload,
        roots=roots,
        authorizers=authorizers,
        args=args,
        srl_bytes=srl_bytes,
    )
    if claims:
        print()
        _print_claims(claims)

    if not authorizers:
        print(
            "\nSignature and chain say what was decided and over what authority. "
            "\nWhether the signer speaks for your deployment is your judgment — "
            "\npass --authorizer with the keys you recognize."
        )
    return ok


def verify_receipt_chain(path: str, *, verbose: bool = False, authorizers=None) -> bool:
    """Walk a receipt chain and report breaks.

    Reads the JSONL a FileReceiptSink writes. Each receipt links to the one
    before it, so a link that resolves to nothing means a receipt was removed
    from the stream — which is the whole reason the link exists.
    """
    import hashlib
    import json
    from pathlib import Path

    try:
        import tenuo_core
    except ImportError:
        print("❌ tenuo_core is not available")
        return False

    try:
        lines = [line for line in Path(path).expanduser().read_text(encoding="utf-8").splitlines() if line.strip()]
    except (OSError, UnicodeDecodeError, RuntimeError) as exc:
        reason = "no such home directory" if isinstance(exc, RuntimeError) else "not a receipts file"
        print(f"❌ {path}: {getattr(exc, 'strerror', None) or reason}")
        return False
    if not lines:
        print(f"❌ No receipts in {path}")
        return False

    seen: dict = {}
    order: list = []
    for number, line in enumerate(lines, start=1):
        try:
            wire = json.loads(line)["receipt"] if line.lstrip().startswith("{") else line.strip()
            payload = tenuo_core.verify_receipt(wire)
        except Exception as exc:  # noqa: BLE001
            print(f"❌ line {number}: receipt does not verify: {exc}")
            return False
        digest = hashlib.sha256(bytes.fromhex(wire)).hexdigest()
        seen[digest] = number
        order.append((number, payload, digest))

    breaks = []
    for number, payload, _ in order:
        link = payload.prev_receipt_hash
        if link is None:
            continue
        if link not in seen:
            breaks.append((number, payload, link))

    print(f"{len(order)} receipt(s), all signatures verify.")

    if authorizers:
        wanted = {a.strip().lower().removeprefix("0x") for a in authorizers}
        strangers = [
            (number, payload)
            for number, payload, _ in order
            if payload.signer_key.lower() not in wanted
        ]
        if strangers:
            print(f"❌ {len(strangers)} receipt(s) signed by keys outside your trusted set:")
            for number, payload in strangers:
                print(f"   line {number} ({payload.request_id}) signer {payload.signer_key[:16]}…")
            return False
        print("✅ Every receipt is signed by a key in your trusted set.")
    if verbose:
        for _, payload, _ in order:
            print()
            _print_receipt(payload, indent="  ")

    if not breaks:
        first_unlinked = sum(1 for _, p, _ in order if p.prev_receipt_hash is None)
        print("✅ Chain intact — every link resolves to a receipt in this file.")
        if first_unlinked > 1:
            print(
                f"⚠️  {first_unlinked} receipts have no predecessor. Expect one per "
                "signer; more than that means separate streams were merged, or "
                "chaining was off for some of them."
            )
        return True

    print(f"\n❌ {len(breaks)} break(s) — a receipt is missing from this stream:")
    for number, payload, link in breaks:
        print(f"   line {number} ({payload.request_id}) links to {link[:16]}…, which is absent")
    return False


def _public_key_hex(value: str) -> str:
    """A public key given as hex, base64 or a path to a .pub file, as lowercase hex.

    A value that is itself a key is that key, whatever files the current
    directory holds; only a value that is not a key is read as a path.
    """
    text = value.strip()
    # Base64 can begin with 0x too, so the prefix comes off only when the value as given is not a key.
    for candidate in (text, text[2:]) if text[:2].lower() == "0x" else (text,):
        try:
            return bytes(_parse_public_key(candidate).to_bytes()).hex()
        except ValueError:
            continue
    if not _names_a_file(text):
        raise ValueError(f"not a hex or base64 public key, or a public key file: {value!r}")
    from .local_cli.files import load_public_key

    try:
        key = load_public_key(text)
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"{text}: {getattr(exc, 'strerror', None) or 'not a public key file'}") from None
    return bytes(key.to_bytes()).hex()


def _parse_public_key(value: str):
    """A public key given as hex or base64."""
    import base64
    import binascii

    from tenuo import PublicKey

    text = value.strip()
    try:
        raw = bytes.fromhex(text)
    except ValueError:
        try:
            raw = base64.b64decode(text, validate=True)
        except (binascii.Error, ValueError):
            raise ValueError(f"not a hex or base64 public key: {value!r}") from None
    try:
        return PublicKey.from_bytes(raw)
    except Exception:
        raise ValueError(f"not a public key (it must decode to 32 bytes): {value!r}") from None


def run_mcp_gateway(args) -> int:
    """``tenuo mcp gateway``: serve a verifying proxy in front of one MCP server."""
    try:
        from tenuo.mcp.gateway import create_gateway
    except ImportError as exc:
        print(f"❌ {exc}")
        return 1
    from tenuo.identity import HolderIdentity

    host, sep, port = args.listen.rpartition(":")
    if not sep or not port.isdigit():
        print(f"❌ --listen must be HOST:PORT, got {args.listen!r}")
        return 1
    replays = None
    if args.refuse_replays:
        from tenuo.nonce import NonceStore

        replays = NonceStore()
    if args.home is not None:
        if args.root or args.receipts:
            print("❌ --home reads trust from the workspace and writes receipts there; drop --root and --receipts")
            return 1
        try:
            gateway = create_gateway(args.upstream, home=args.home or True, key=args.key, nonce_store=replays)
        except Exception as exc:
            print(f"❌ {exc}")
            return 1
        from tenuo.local_cli.workspace import Workspace

        print(f"Tenuo MCP gateway on http://{host}:{port}/mcp -> {args.upstream}", file=sys.stderr)
        print(f"Trust and revocations: {Workspace(args.home or None).path} (reread on every call)", file=sys.stderr)
        gateway.run(transport="http", host=host.strip("[]"), port=int(port), path="/mcp", show_banner=False)
        return 0
    if not args.root:
        print("❌ pass --root KEY, or --home to read trusted issuers from the local workspace")
        return 1
    try:
        roots = [_parse_public_key(value) for value in args.root]
    except ValueError as exc:
        print(f"❌ {exc}")
        return 1
    if args.receipts and not args.key:
        print("❌ --receipts needs --key: receipts are signed with the gateway's own key")
        return 1

    identity = HolderIdentity.load_or_create(args.key) if args.key else None
    gateway = create_gateway(
        args.upstream, trusted_roots=roots, identity=identity, receipts=args.receipts, nonce_store=replays
    )
    print(f"Tenuo MCP gateway on http://{host}:{port}/mcp -> {args.upstream}", file=sys.stderr)
    if identity is not None:
        print(f"Receipt signer: {identity.public_key.to_bytes().hex()}", file=sys.stderr)
    gateway.run(transport="http", host=host.strip("[]"), port=int(port), path="/mcp", show_banner=False)
    return 0


def main(argv=None):
    """CLI entry point."""
    parser = argparse.ArgumentParser(
        description="Tenuo CLI Tools",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=format_cli_version_line(),
        help="Print tenuo version and exit",
    )

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # discover command
    discover_parser = subparsers.add_parser(
        "discover",
        help="Analyze audit logs and generate capability definitions",
    )
    discover_parser.add_argument(
        "--input",
        "-i",
        help="Path to audit log file (JSON lines format)",
        required=True,
    )
    discover_parser.add_argument(
        "--output",
        "-o",
        help="Output file (default: stdout)",
    )
    discover_parser.add_argument(
        "--format",
        "-f",
        choices=["yaml", "python", "template"],
        default="yaml",
        help="Output format (default: yaml). 'template' writes a YAML warrant template "
        "for `tenuo warrant issue --template`.",
    )

    # decode command
    decode_parser = subparsers.add_parser(
        "decode",
        help="Decode and inspect a warrant",
    )
    decode_parser.add_argument(
        "warrant",
        help="Warrant as base64, or a path to a warrant file",
    )

    # receipt command
    receipt_parser = subparsers.add_parser(
        "receipt",
        help="Verify signed authorization receipts",
    )
    receipt_sub = receipt_parser.add_subparsers(dest="receipt_command")
    receipt_verify = receipt_sub.add_parser(
        "verify",
        help="Verify one receipt and describe what it establishes",
    )
    receipt_verify.add_argument(
        "receipt",
        help="Receipt as hex/base64, one line of a receipts file, or a path to a file containing either",
    )
    receipt_verify.add_argument(
        "--root",
        action="append",
        default=None,
        metavar="KEY",
        help="Trusted root public key (hex, base64 or a .pub file); repeatable. "
        "Verifies the embedded chain at the decision instant — no trust in the signer required.",
    )
    receipt_verify.add_argument(
        "--authorizer",
        action="append",
        default=None,
        metavar="KEY",
        help="Enforcement-point key you recognize (hex, base64 or a .pub file); "
        "repeatable. The signer must be in this set.",
    )
    receipt_verify.add_argument(
        "--args",
        default=None,
        metavar="JSON",
        help="Invocation arguments. Checked against the request commitment, and "
        "used to verify the holder's proof-of-possession when --root is given.",
    )
    receipt_verify.add_argument(
        "--srl",
        default=None,
        metavar="PATH",
        help="Revocation list the deployment published (file: raw, hex, or "
        "base64). Checked against the receipt's commitment.",
    )
    receipt_chain = receipt_sub.add_parser(
        "chain",
        help="Walk a receipt chain and report missing receipts",
    )
    receipt_chain.add_argument(
        "path",
        help="JSONL file written by FileReceiptSink",
    )
    receipt_chain.add_argument(
        "--verbose", "-v", action="store_true", help="Print every receipt"
    )
    receipt_chain.add_argument(
        "--authorizer",
        action="append",
        default=None,
        metavar="KEY",
        help="Enforcement-point key you recognize (hex, base64 or a .pub file); "
        "repeatable. Every receipt in the stream must be signed by one.",
    )

    # mcp command
    mcp_parser = subparsers.add_parser(
        "mcp",
        help="Protect MCP servers",
    )
    mcp_sub = mcp_parser.add_subparsers(dest="mcp_command")
    mcp_gateway = mcp_sub.add_parser(
        "gateway",
        help="Verify every tool call against trusted roots, then forward it to an MCP server",
    )
    mcp_gateway.add_argument(
        "upstream",
        help="MCP server URL to forward verified calls to (keep it reachable only through the gateway)",
    )
    mcp_gateway.add_argument(
        "--root",
        action="append",
        metavar="KEY",
        help="Trusted root public key (hex or base64); repeatable.",
    )
    mcp_gateway.add_argument(
        "--home",
        nargs="?",
        const="",
        default=None,
        metavar="PATH",
        help="Read trusted issuers and revocations from the local workspace instead of --root "
        "(default workspace: TENUO_HOME or ~/.tenuo). Reread on every call.",
    )
    mcp_gateway.add_argument(
        "--listen",
        default="127.0.0.1:8080",
        metavar="HOST:PORT",
        help="Address to serve MCP on (streamable HTTP at /mcp). Default: 127.0.0.1:8080",
    )
    mcp_gateway.add_argument(
        "--receipts",
        default=None,
        metavar="PATH",
        help="Append a signed receipt for every decision to this JSONL file "
        "(check it with `tenuo receipt chain`).",
    )
    mcp_gateway.add_argument(
        "--refuse-replays",
        action="store_true",
        help="Refuse a request whose proof was already used. Two identical calls within "
        "30 seconds are refused too, so use it in front of tools that change things.",
    )
    mcp_gateway.add_argument(
        "--key",
        default=None,
        metavar="PATH",
        help="The gateway's signing key (hex file), created if missing. Required with --receipts. "
        "With --home: the name of a workspace key that signs receipts.",
    )

    # mint command
    mint_parser = subparsers.add_parser(
        "mint",
        help="Create a test warrant (uses TENUO_ROOT_KEY from env)",
    )
    mint_parser.add_argument(
        "--tool",
        "-t",
        action="append",
        dest="tools",
        required=True,
        help="Tool to authorize (repeatable)",
    )
    mint_parser.add_argument(
        "--ttl",
        default="1h",
        help="Time-to-live (default: 1h). Examples: 1h, 30m, 300s",
    )

    # validate command
    validate_parser = subparsers.add_parser(
        "validate",
        help="Check if a tool call would be authorized",
    )
    validate_parser.add_argument(
        "warrant",
        help="Warrant as base64, or a path to a warrant file",
    )
    validate_parser.add_argument(
        "--tool",
        "-t",
        required=True,
        help="Tool name to check",
    )
    validate_parser.add_argument(
        "--args",
        "-a",
        default="{}",
        help="Tool arguments as JSON (default: {})",
    )

    # init command
    # Workspace commands: init, key, trust, revocations, template, warrant
    from .local_cli.commands import WORKSPACE_COMMANDS, add_commands
    from .local_cli.commands import run as run_workspace_command

    add_commands(subparsers)

    subparsers.add_parser(
        "version",
        help="Print package and dependency versions",
    )

    subparsers.add_parser(
        "helper",
        help="Quick reference for common commands",
    )

    # doctor command
    doctor_parser = subparsers.add_parser(
        "doctor",
        help="Check Tenuo installation and configuration",
    )
    doctor_parser.add_argument(
        "--home",
        help="Workspace to check (default: TENUO_HOME or ~/.tenuo)",
    )
    doctor_parser.add_argument(
        "--verbose",
        "-v",
        action="store_true",
        help="Show detailed information",
    )
    doctor_parser.add_argument(
        "--server",
        "-s",
        help="Check a remote A2A agent at the given URL",
    )

    # constrain command (interactive constraint builder)
    constrain_parser = subparsers.add_parser(
        "constrain",
        help="Generate constraints for a tool",
    )
    constrain_parser.add_argument(
        "tool",
        help="Tool name to generate constraints for",
    )

    args = parser.parse_args(argv)

    if args.command is None:
        parser.print_help()
        print("\nRun `tenuo helper` for a quick command cheat sheet.")
        sys.exit(1)

    if args.command == "discover":
        try:
            result = discover_capabilities(
                log_file=args.input,
                output_format=args.format,
            )
        except ValueError as exc:
            print(f"❌ {exc}", file=sys.stderr)
            sys.exit(1)
        if args.output:
            Path(args.output).write_text(result)
            print(f"Wrote capabilities to {args.output}")
        else:
            print(result)

    elif args.command == "decode":
        sys.exit(0 if inspect_warrant(args.warrant) else 1)

    elif args.command == "mint":
        warrant = mint_warrant(args.tools, args.ttl)
        print(warrant)

    elif args.command == "validate":
        try:
            from tenuo.arguments import parse_strict_json

            tool_args = parse_strict_json(args.args)
        except ValueError as e:
            print(f"❌ Invalid JSON for --args: {e}")
            sys.exit(1)
        success = verify_warrant(args.warrant, args.tool, tool_args)
        sys.exit(0 if success else 1)

    elif args.command == "receipt":
        if args.receipt_command == "verify":
            call_args = None
            if args.args is not None:
                try:
                    from tenuo.arguments import parse_strict_json

                    call_args = parse_strict_json(args.args)
                except ValueError as exc:
                    print(f"❌ Invalid JSON for --args: {exc}")
                    sys.exit(1)
            srl_bytes = _load_srl_arg(args.srl) if args.srl is not None else None
            try:
                roots = [_public_key_hex(key) for key in args.root or []]
                authorizers = [_public_key_hex(key) for key in args.authorizer or []]
            except ValueError as exc:
                print(f"❌ {exc}")
                sys.exit(1)
            sys.exit(
                0
                if verify_receipt_cli(
                    args.receipt,
                    roots=roots or None,
                    authorizers=authorizers or None,
                    args=call_args,
                    srl_bytes=srl_bytes,
                )
                else 1
            )
        elif args.receipt_command == "chain":
            try:
                authorizers = [_public_key_hex(key) for key in args.authorizer or []]
            except ValueError as exc:
                print(f"❌ {exc}")
                sys.exit(1)
            sys.exit(
                0
                if verify_receipt_chain(
                    args.path, verbose=args.verbose, authorizers=authorizers or None
                )
                else 1
            )
        else:
            receipt_parser.print_help()
            sys.exit(1)

    elif args.command == "mcp":
        if args.mcp_command == "gateway":
            sys.exit(run_mcp_gateway(args))
        mcp_parser.print_help()
        sys.exit(1)

    elif args.command in WORKSPACE_COMMANDS:
        sys.exit(run_workspace_command(args))

    elif args.command == "version":
        print_cli_version_detail()

    elif args.command == "helper":
        print_cli_helper()

    elif args.command == "doctor":
        if args.server:
            doctor_server(args.server)
        else:
            from .local_cli.files import DocumentError

            try:
                doctor(verbose=args.verbose, home=args.home)
                healthy = doctor_workspace(args.home)
            except DocumentError as exc:
                print(f"❌ {exc}")
                healthy = False
            except OSError as exc:
                # A workspace this user may not look into.
                print(f"❌ {exc.filename}: {exc.strerror}" if exc.filename and exc.strerror else f"❌ {exc}")
                healthy = False
            if not healthy:
                sys.exit(1)

    elif args.command == "constrain":
        constrain_tool(args.tool)

    else:
        parser.print_help()
        print("\nRun `tenuo helper` for a quick command cheat sheet.")
        sys.exit(1)


def doctor(verbose: bool = False, home: Optional[str] = None) -> None:
    """
    Check Tenuo installation and configuration.

    Verifies:
    - Core library loaded
    - Constraints available
    - Configuration status
    - Framework integrations
    """
    import os

    print("\n🔍 Checking Tenuo configuration...\n")

    issues = []
    warnings = []

    # 1. Check tenuo_core
    try:
        import tenuo_core

        version = getattr(tenuo_core, "__version__", None)
        print(f"✅ tenuo_core: Rust extension loaded{' (v' + version + ')' if version else ''}")
    except ImportError as e:
        print("❌ tenuo_core: NOT AVAILABLE")
        issues.append(f"Rust extension not built: {e}")

    # 2. Check constraints
    print("\n📦 Constraints:")
    constraints_available = []
    constraints_missing = []

    try:
        from tenuo_core import Subpath  # noqa: F401 (availability check)

        constraints_available.append("Subpath")
        print("  ✅ Subpath (path traversal protection)")
    except ImportError:
        constraints_missing.append("Subpath")
        print("  ❌ Subpath")

    try:
        from tenuo_core import UrlSafe  # noqa: F401 (availability check)

        constraints_available.append("UrlSafe")
        print("  ✅ UrlSafe (SSRF protection)")
    except ImportError:
        constraints_missing.append("UrlSafe")
        print("  ❌ UrlSafe")

    try:
        from tenuo.constraints import Shlex  # noqa: F401 (availability check)

        constraints_available.append("Shlex")
        print("  ✅ Shlex (shell injection protection)")
    except ImportError:
        constraints_missing.append("Shlex")
        print("  ❌ Shlex")

    # 3. Check configuration
    print("\n⚙️  Configuration:")

    from .local_cli.workspace import Workspace

    workspace = Workspace(home)
    has_workspace = (workspace.path / "config.yaml").exists()
    workspace_keys = sorted(path.stem for path in (workspace.path / "keys").glob("*.key")) if has_workspace else []

    signing_var = next((name for name in ("TENUO_SIGNING_KEY", "TENUO_ROOT_KEY") if os.environ.get(name)), None)
    signing_key = signing_var is not None
    if signing_var:
        print(f"  ✅ Signing key: set in {signing_var}")
    elif workspace_keys:
        print(f"  ✅ Signing keys: {', '.join(workspace_keys)} (workspace {workspace.path})")
    elif has_workspace:
        print(f"  ⚠️  No signing key in the workspace {workspace.path} (run `{workspace.command('key new issuer')}`)")
        warnings.append("No signing key in the workspace")
    else:
        print("  ⚠️  No signing key (set TENUO_SIGNING_KEY or TENUO_ROOT_KEY)")
        warnings.append("No signing key configured")

    tenuo_env = os.environ.get("TENUO_ENV", "not set")
    print(f"  ℹ️  Environment: {tenuo_env}")

    # 4. Check framework integrations
    print("\n🔌 Framework Integrations:")

    try:
        import openai  # type: ignore[import-not-found]

        print(f"  ✅ OpenAI: v{openai.__version__}")
        try:
            from tenuo.openai import GuardBuilder  # noqa: F401 (availability check)

            print("     └─ GuardBuilder available")
        except ImportError:
            print("     └─ GuardBuilder not available")
    except ImportError:
        print("  ⚠️  OpenAI: not installed (uv pip install openai)")

    try:
        import langchain  # type: ignore[import-not-found]

        print(f"  ✅ LangChain: v{langchain.__version__}")
    except ImportError:
        print("  ⚠️  LangChain: not installed (uv pip install langchain)")

    try:
        import anthropic  # type: ignore

        print(f"  ✅ Anthropic: v{anthropic.__version__}")
    except ImportError:
        print("  ⚠️  Anthropic: not installed (uv pip install anthropic)")

    # 5. Summary
    print("\n" + "=" * 50)
    if issues:
        print("\n❌ Issues found:")
        for issue in issues:
            print(f"   • {issue}")
    elif warnings:
        print("\n⚠️  Warnings:")
        for warning in warnings:
            print(f"   • {warning}")
    else:
        print("\n✅ All checks passed!")

    # 6. Suggestions
    print("\n💡 Suggestions:")
    if not signing_key and not has_workspace and workspace.init_blocker() is None:
        print(f"   • Run `{workspace.command('init --dev')}` to create development keys in {workspace.path}")
    if "Shlex" in constraints_available:
        print("   • Add Shlex constraints to shell-related tools")
    print("   • Use `tenuo validate WARRANT_FILE --tool TOOL --args '{}'` to check a call against a warrant")
    print()


def doctor_server(url: str) -> None:
    """
    Check a remote A2A agent's health and configuration.

    Fetches the agent card and validates Tenuo extension.
    """
    import httpx

    print(f"\n🔍 Checking A2A agent at {url}...\n")

    # Normalize URL
    base_url = url.rstrip("/")
    agent_card_url = f"{base_url}/.well-known/agent.json"

    try:
        # Fetch agent card
        with httpx.Client(timeout=10.0) as client:
            response = client.get(agent_card_url)

            if response.status_code == 404:
                print(f"❌ Agent card not found at {agent_card_url}")
                print("   This may not be an A2A-compatible agent")
                return

            if response.status_code != 200:
                print(f"❌ Failed to fetch agent card: HTTP {response.status_code}")
                return

            agent_card = response.json()

    except httpx.ConnectError:
        print(f"❌ Could not connect to {url}")
        print("   Check that the server is running and accessible")
        return
    except httpx.TimeoutException:
        print(f"❌ Connection timed out to {url}")
        return
    except Exception as e:
        print(f"❌ Error fetching agent card: {e}")
        return

    # Parse agent card
    print("✅ Agent card found")

    # Basic info
    name = agent_card.get("name", "Unknown")
    version = agent_card.get("version", "unknown")
    print(f"   Name: {name}")
    print(f"   Version: {version}")

    # Check for Tenuo extension
    extensions = agent_card.get("extensions", {})
    tenuo_ext = extensions.get("tenuo", {})

    if not tenuo_ext:
        print("\n⚠️  Tenuo extension: NOT PRESENT")
        print("   This agent may not support warrant-based authorization")
        return

    print("\n✅ Tenuo extension present")

    # Tenuo extension details
    tenuo_version = tenuo_ext.get("version", "unknown")
    print(f"   Version: {tenuo_version}")

    public_key = tenuo_ext.get("public_key")
    if public_key:
        key_preview = public_key[:24] + "..." if len(public_key) > 24 else public_key
        print(f"   Public key: {key_preview}")
    else:
        print("   ⚠️  Public key: not set")

    require_warrant = tenuo_ext.get("require_warrant", True)
    print(f"   Requires warrant: {'yes' if require_warrant else 'no'}")

    require_pop = tenuo_ext.get("require_pop", False)
    if require_pop:
        print("   ⚠️  PoP required: yes (need signing_key for requests)")
    else:
        print("   PoP required: no")

    # Skills
    skills = agent_card.get("skills", [])
    if skills:
        print(f"\n📋 Skills ({len(skills)}):")
        for skill in skills[:10]:  # Limit display
            skill_id = skill.get("id", skill.get("name", "?"))
            description = skill.get("description", "")
            desc_preview = description[:40] + "..." if len(description) > 40 else description
            print(f"   • {skill_id}")
            if desc_preview:
                print(f"     {desc_preview}")

            # Show constraints if any
            constraints = skill.get("constraints", {})
            if constraints:
                for param, constraint in list(constraints.items())[:3]:
                    print(f"     └─ {param}: {constraint}")

        if len(skills) > 10:
            print(f"   ... and {len(skills) - 10} more")
    else:
        print("\n⚠️  No skills defined")

    # Summary
    print("\n" + "=" * 50)
    if public_key and skills:
        print("\n✅ Agent is ready for Tenuo A2A")
        print("\n💡 To call this agent:")
        print("   from tenuo.a2a import A2AClient")
        print(f'   async with A2AClient("{url}") as client:')
        print("       result = await client.send_task(")
        print('           message="...",')
        print("           warrant=my_warrant,")
        print(f'           skill="{skills[0].get("id", "skill_name")}",')
        print("           arguments={...}")
        print("       )")
    else:
        print("\n⚠️  Agent may not be fully configured for Tenuo A2A")
    print()


def constrain_tool(tool: str) -> None:
    """
    Interactive constraint builder for a tool.

    Guides the user through building constraints for a tool's parameters.
    """
    print(f"\n🔧 Building constraints for: {tool}\n")

    # Common parameter patterns
    param_suggestions = {
        "path": ("Subpath", "/data"),
        "file": ("Subpath", "/data"),
        "filepath": ("Subpath", "/data"),
        "url": ("UrlSafe", None),
        "endpoint": ("UrlSafe", None),
        "command": ("Shlex", ["ls", "cat", "echo"]),
        "cmd": ("Shlex", ["ls", "cat", "echo"]),
    }

    constraints = {}

    print("Enter parameter names (one per line, empty line to finish):")
    print()

    while True:
        try:
            param = input("  Parameter name: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break

        if not param:
            break

        # Check for suggestions
        suggestion = None
        for pattern, (constraint_type, default) in param_suggestions.items():
            if pattern in param.lower():
                suggestion = (constraint_type, default)
                break

        if suggestion:
            constraint_type, default = suggestion
            print(f"    Detected: {constraint_type} constraint")

            if constraint_type == "Subpath":
                try:
                    root = input(f"    Root directory [{default}]: ").strip() or default
                except (EOFError, KeyboardInterrupt):
                    root = default
                constraints[param] = f'Subpath("{root}")'

            elif constraint_type == "UrlSafe":
                try:
                    domains = input("    Allowed domains (comma-separated, empty for any): ").strip()
                except (EOFError, KeyboardInterrupt):
                    domains = ""
                if domains:
                    domain_list = [d.strip() for d in domains.split(",")]
                    constraints[param] = f"UrlSafe(allow_domains={domain_list!r})"
                else:
                    constraints[param] = "UrlSafe()"

            elif constraint_type == "Shlex":
                default_bins = default if isinstance(default, list) else ["ls", "cat", "echo"]
                try:
                    bins = input(f"    Allowed binaries [{', '.join(default_bins)}]: ").strip()
                except (EOFError, KeyboardInterrupt):
                    bins = ""
                if bins:
                    bin_list = [b.strip() for b in bins.split(",")]
                else:
                    bin_list = default_bins
                constraints[param] = f"Shlex(allow={bin_list!r})"
        else:
            print("    Select constraint type:")
            print("      [1] Subpath (file path)")
            print("      [2] UrlSafe (URL)")
            print("      [3] Shlex (shell command)")
            print("      [4] Exact (exact value)")
            print("      [5] Pattern (glob pattern)")
            print("      [6] Skip (no constraint)")

            try:
                choice = input("    > ").strip()
            except (EOFError, KeyboardInterrupt):
                choice = "6"

            if choice == "1":
                try:
                    root = input("    Root directory [/data]: ").strip() or "/data"
                except (EOFError, KeyboardInterrupt):
                    root = "/data"
                constraints[param] = f'Subpath("{root}")'
            elif choice == "2":
                constraints[param] = "UrlSafe()"
            elif choice == "3":
                try:
                    bins = input("    Allowed binaries [ls, cat]: ").strip() or "ls, cat"
                except (EOFError, KeyboardInterrupt):
                    bins = "ls, cat"
                bin_list = [b.strip() for b in bins.split(",")]
                constraints[param] = f"Shlex(allow={bin_list!r})"
            elif choice == "4":
                try:
                    value = input("    Exact value: ").strip()
                except (EOFError, KeyboardInterrupt):
                    value = ""
                constraints[param] = f'Exact("{value}")'
            elif choice == "5":
                try:
                    pattern = input("    Pattern (e.g., /data/*): ").strip()
                except (EOFError, KeyboardInterrupt):
                    pattern = "*"
                constraints[param] = f'Pattern("{pattern}")'

        print()

    # Generate output
    if constraints:
        print("\n" + "=" * 50)
        print("Generated constraints:\n")
        print("```python")
        print(f'"{tool}": {{')
        for param, constraint in constraints.items():
            print(f'    "{param}": {constraint},')
        print("}")
        print("```")

        print("\nFull GuardBuilder example:\n")
        print("```python")
        print("from tenuo.openai import GuardBuilder")
        print("from tenuo import Subpath, UrlSafe, Shlex, Exact, Pattern")
        print()
        print("client = (")
        print("    GuardBuilder(OpenAI())")
        for param, constraint in constraints.items():
            print(f'    .allow("{tool}", {param}={constraint})')
        print("    .build()")
        print(")")
        print("```")
    else:
        print("\nNo constraints defined.")

    print()


def doctor_workspace(home: Optional[str] = None) -> bool:
    """Check the local workspace, if one exists. Returns False when a check fails."""
    from .local_cli.workspace import Workspace

    workspace = Workspace(home)
    if not (workspace.path / "config.yaml").exists():
        if home is not None:
            print(f"❌ {workspace.absent()}")
            return False
        return True
    print(f"📁 Workspace: {workspace.path}")
    try:
        checks = workspace.diagnostics()
    except Exception as exc:
        print(f"  ❌ {exc}")
        return False
    marks = {"ok": "✅", "warning": "⚠️ ", "error": "❌"}
    for check in checks:
        print(f"  {marks.get(check['status'], '•')} {check['message']}")
    print()
    return not any(check["status"] == "error" for check in checks)


if __name__ == "__main__":
    main()
