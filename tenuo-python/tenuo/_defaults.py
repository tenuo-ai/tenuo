"""Tool defaults in the authorization check.

A warrant can mark an argument optional: a call may leave it out, and its
constraint applies when it is sent. If the tool has a default for it, the tool
then runs with a value the caller never sent. That default is checked against
the constraint as if the caller had sent it, so the tool cannot run with a
value the warrant refuses.

A default of ``None`` is not a value: the argument stays left out. A required
argument is not affected, because leaving it out is refused. An argument the
warrant does not name is not affected either: the caller cannot set it.
"""

from __future__ import annotations

import copy
import inspect
from typing import Any, Collection, Dict, Mapping, Optional, Sequence, Tuple


class _Computed:
    """A default the tool computes when it is called, so it cannot be read."""

    def __repr__(self) -> str:
        return "<computed at call time>"


COMPUTED = _Computed()

_PLAIN = (bool, int, float, str)


def _plain(value: Any) -> bool:
    """True for a value a caller could have sent as JSON."""
    if type(value) in _PLAIN:
        return True
    if type(value) in (list, tuple):
        return all(_plain(item) for item in value)
    if type(value) is dict:
        return all(type(key) is str and _plain(item) for key, item in value.items())
    return False


def readable_default(value: Any) -> Any:
    """``value`` as the check sees it: a plain JSON value, or :data:`COMPUTED`."""
    if value is None:
        return None
    if isinstance(value, tuple) and _plain(value):
        return list(value)
    return copy.deepcopy(value) if _plain(value) else COMPUTED


def callable_defaults(
    fn: Any,
    sent: Collection[str],
    *,
    positional: int = 0,
    skip: Collection[str] = (),
) -> Dict[str, Any]:
    """Defaults ``fn`` applies for the parameters a call leaves out.

    ``sent`` names the arguments passed by keyword and ``positional`` counts
    those passed by position. ``skip`` names parameters the framework fills in.
    """
    try:
        parameters = list(inspect.signature(fn).parameters.values())
    except (TypeError, ValueError):
        return {}
    by_position = [
        p for p in parameters
        if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]
    taken = {p.name for p in by_position[:positional]}
    found: Dict[str, Any] = {}
    for parameter in parameters:
        if parameter.kind in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD):
            continue
        name = parameter.name
        if parameter.default is inspect.Parameter.empty or name in sent or name in taken or name in skip:
            continue
        found[name] = readable_default(parameter.default)
    return found


def schema_defaults(schema: Any, sent: Collection[str], *, fn: Any = None) -> Dict[str, Any]:
    """Defaults a JSON Schema declares for the properties a call leaves out.

    A property that is neither required nor given a default is left out of
    the result: the tool receives no value for it. When ``fn`` is the function
    behind the schema, a parameter with a default the schema does not show is
    reported as :data:`COMPUTED`.
    """
    properties = schema.get("properties") if isinstance(schema, Mapping) else None
    found: Dict[str, Any] = {}
    if isinstance(properties, Mapping):
        for name, rule in properties.items():
            if name in sent or not isinstance(rule, Mapping) or "default" not in rule:
                continue
            found[str(name)] = readable_default(rule["default"])
    if fn is not None:
        shown = properties if isinstance(properties, Mapping) else {}
        for name, value in callable_defaults(fn, sent).items():
            # Parameters the schema hides (an injected context) are not arguments.
            if name in shown and name not in found:
                found[name] = COMPUTED
    return found


def _optional(warrant: Any, tool: str) -> Collection[str]:
    """Arguments the warrant lets a call leave out."""
    optional_fields = getattr(warrant, "optional_fields", None)
    if not callable(optional_fields):
        return ()
    try:
        return tuple(optional_fields(tool))
    except Exception:
        return ()


def defaults_to_check(
    warrant: Any,
    tool: str,
    sent: Mapping[str, Any],
    defaults: Optional[Mapping[str, Any]],
) -> Tuple[Dict[str, Any], Optional[Tuple[str, str]]]:
    """Pick the defaults the warrant decides for this call.

    Returns ``(values, refusal)``. ``values`` holds the default of each
    optional argument the call left out. ``refusal`` is ``(argument, reason)``
    when such a default cannot be read. A required argument needs no entry:
    leaving it out is refused whatever the tool's default is.
    """
    if not defaults:
        return {}, None
    named = _optional(warrant, tool)
    values: Dict[str, Any] = {}
    for name, value in defaults.items():
        if value is None or name not in named or name in sent:
            continue
        if value is COMPUTED:
            return {}, (
                name,
                f"The call left out '{name}' and the tool computes its default when it runs, "
                "so the warrant cannot check it. Send a value for it.",
            )
        values[name] = value
    return values, None


def default_note(argument: Optional[str], applied: Mapping[str, Any]) -> Optional[str]:
    """Say that a refused value was the tool's default, not one the caller sent."""
    if argument is None or argument not in applied:
        return None
    return (
        f"The call left out '{argument}', so the tool's default ({applied[argument]!r}) was checked. "
        "Send a value the warrant allows."
    )


def positional_defaults(fn: Any, args: Sequence[Any]) -> Dict[str, Any]:
    """Defaults ``fn`` applies when it is called with ``args`` by position."""
    return callable_defaults(fn, (), positional=len(args))


__all__ = [
    "COMPUTED",
    "readable_default",
    "callable_defaults",
    "schema_defaults",
    "positional_defaults",
    "defaults_to_check",
    "default_note",
]
