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
    if value is None or type(value) in _PLAIN:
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


def model_defaults(model: Any, sent: Collection[str]) -> Dict[str, Any]:
    """Defaults of a pydantic model for the fields a call leaves out.

    Given the model class, a field with a default factory is reported as
    :data:`COMPUTED`. Given a validated instance, each left-out field is
    reported with the value the instance holds, which is the value in use.
    """
    cls = model if isinstance(model, type) else type(model)
    fields = getattr(cls, "model_fields", None)
    if not isinstance(fields, Mapping):
        fields = getattr(cls, "__fields__", None)  # pydantic 1
    if not isinstance(fields, Mapping):
        return {}
    found: Dict[str, Any] = {}
    for name, field in fields.items():
        key = getattr(field, "alias", None) or name
        if key in sent or name in sent:
            continue
        if model is not cls:
            found[key] = readable_default(getattr(model, name, None))
            continue
        if getattr(field, "default_factory", None) is not None:
            found[key] = COMPUTED
            continue
        required = getattr(field, "is_required", None)
        if required() if callable(required) else getattr(field, "required", False):
            continue
        found[key] = readable_default(getattr(field, "default", None))
    return found


def tool_defaults(tool: Any, sent: Collection[str]) -> Dict[str, Any]:
    """Defaults a framework tool object applies for the arguments a call leaves out.

    Reads the tool's JSON Schema, then its pydantic ``args_schema`` and its
    function, so a default the schema does not show is still reported.
    """
    from ._arg_types import tool_input_schema

    found = schema_defaults(tool_input_schema(tool), sent)
    args_schema = getattr(tool, "args_schema", None)
    if isinstance(args_schema, type):
        for name, value in model_defaults(args_schema, sent).items():
            if value is COMPUTED:
                found[name] = COMPUTED
            else:
                found.setdefault(name, value)
    for attribute in ("func", "coroutine", "fn"):
        function = getattr(tool, attribute, None)
        if callable(function):
            for name, value in callable_defaults(function, sent).items():
                found.setdefault(name, value)
            break
    return found


def extracted_defaults(config: Any, tool: str, defaults: Mapping[str, Any]) -> Dict[str, Any]:
    """Rename defaults from a tool's argument names to the names a config extracts.

    With an extraction config the warrant names extracted fields, so a default
    is checked under the field its argument is read into. A default no rule
    reads keeps its own name. A default that cannot be followed along a rule's
    path (a list on the way), and a name two defaults end up sharing, are
    reported as :data:`COMPUTED`, so the call must send a value.
    """
    tool_rules = getattr(config, "tool_rules", None)
    rules = tool_rules(tool) if callable(tool_rules) else None
    if not isinstance(rules, list):
        return dict(defaults)
    found: Dict[str, Any] = {}
    read = set()
    for rule in rules:
        if not isinstance(rule, Mapping) or rule.get("source") != "body":
            continue
        path = str(rule.get("path", "")).split(".")
        field = str(rule.get("field", ""))
        if not field or path[0] not in defaults:
            continue
        read.add(path[0])
        value = defaults[path[0]]
        for segment in path[1:]:
            if value is COMPUTED or value is None:
                break
            value = value.get(segment) if isinstance(value, dict) else COMPUTED
        found[field] = COMPUTED if field in found else value
    for name, value in defaults.items():
        if name not in read:
            found[name] = COMPUTED if name in found else value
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

    ``sent`` holds the arguments the tool is handed, and ``defaults`` the
    values it will use for the rest, so the two share no argument. Returns ``(values, refusal)``. ``values``
    holds the default of each optional argument the call left out. ``refusal`` is ``(argument, reason)``
    when such a default cannot be read. A required argument needs no entry:
    leaving it out is refused whatever the tool's default is.
    """
    if not defaults:
        return {}, None
    named = _optional(warrant, tool)
    values: Dict[str, Any] = {}
    for name, value in defaults.items():
        if value is None or name not in named:
            continue
        if name in sent:
            # A default arrives here only for an argument the call left out, so
            # this one comes from another argument that is checked under the
            # same name. The sent value and the default cannot both be checked.
            return {}, (
                name,
                f"'{name}' was sent, and the tool also uses a default that is checked under that "
                "name. Send every argument for that name explicitly.",
            )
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
    "model_defaults",
    "tool_defaults",
    "extracted_defaults",
    "positional_defaults",
    "defaults_to_check",
    "default_note",
]
