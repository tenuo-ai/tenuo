"""One YAML-to-SDK parser for local warrant templates and requests.

Documents describe desired authority. Only the SDK's signed warrant grants it.
"""

from __future__ import annotations

import copy
import math
import re
from pathlib import Path

from .local_cli.files import DocumentError, check_public_material, expand, fields, load_public_key, load_yaml

# Matches tenuo-core::constraints::MAX_CONSTRAINT_DEPTH (not exported to Python).
_MAX_CONSTRAINT_DEPTH = 32

_RANGE = re.compile(r"(-?\d+(?:\.\d+)?)?\.\.(-?\d+(?:\.\d+)?)?")


def duration(value):
    """A positive whole-number duration, expressed in seconds, minutes, hours or days."""
    if not isinstance(value, str) or not re.fullmatch(r"[1-9]\d*[smhd]", value):
        raise DocumentError("duration must be positive, for example 30m or 1h")
    seconds = int(value[:-1]) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[value[-1]]
    from tenuo import MAX_WARRANT_TTL_SECS

    if seconds > MAX_WARRANT_TTL_SECS:
        raise DocumentError("duration exceeds the SDK warrant lifetime limit")
    return seconds


def _exact_number(value):
    """Whether this is a finite number a JSON reader holds exactly."""
    if type(value) is int:
        # Checked without converting: a very large int cannot become a float at all.
        return abs(value) < 1 << 53
    return type(value) is float and math.isfinite(value) and abs(value) < 1 << 53


def _number(value):
    if not _exact_number(value):
        raise DocumentError("range bounds must be finite numbers within the exact JSON integer range")
    return value


def _pinned(value):
    """Whether a template can pin this value exactly: true or false, or a finite number it holds exactly."""
    return isinstance(value, bool) or _exact_number(value)


def expanded_constraint(value, *, _depth=0):
    if _depth > _MAX_CONSTRAINT_DEPTH:
        raise DocumentError("constraint nesting exceeds 32 levels")
    if isinstance(value, (bool, int, float)):
        # A bare number or true/false is that exact value; "5" in quotes is the string.
        return {"exact": value}
    if value == "any":
        return {"wildcard": True}
    if isinstance(value, str):
        match = _RANGE.fullmatch(value)
        if match and any(match.groups()):
            return {
                "range": {
                    k: float(v) if "." in v else int(v) for k, v in zip(("min", "max"), match.groups()) if v is not None
                }
            }
        return {"exact": value}
    if isinstance(value, list):
        return {"one_of": value}
    if not isinstance(value, dict) or len(value) != 1:
        raise DocumentError(
            "constraint needs a string, a number, true or false, a list of those, or one explicit typed mapping"
        )
    kind, argument = next(iter(value.items()))
    if kind == "all" and isinstance(argument, list):
        return {kind: [expanded_constraint(child, _depth=_depth + 1) for child in argument]}
    if kind == "not":
        return {kind: expanded_constraint(argument, _depth=_depth + 1)}
    return copy.deepcopy(value)


RESERVED_ARGUMENTS = ("_optional", "_allow_unknown")


def split_optional(value):
    """Split an argument's template value into (may be left out, constraint value).

    ``{optional: <constraint>}`` marks an argument a call may omit. When the
    argument is supplied, the constraint applies as usual.
    """
    if isinstance(value, dict) and len(value) == 1 and "optional" in value:
        inner = value["optional"]
        if isinstance(inner, dict) and "optional" in inner:
            raise DocumentError("optional cannot be nested")
        return True, inner
    return False, value


def _template_syntax(constraint):
    """The template form a native constraint looks like, before checking that it means the same."""
    name = type(constraint).__name__
    if name in ("Wildcard", "AnyValue"):
        return "any"
    if name == "Exact":
        value = constraint.value
        if isinstance(value, str) and expanded_constraint(value) == {"exact": value}:
            return value
        if _pinned(value):
            return value
        return {"exact": value}
    if name == "OneOf":
        values = list(constraint.values)
        return values if all(isinstance(v, str) or _pinned(v) for v in values) else {"one_of": values}
    if name == "Subset":
        return {"subset": list(constraint.allowed)}
    if name == "Range":
        bounds = [constraint.min, constraint.max]
        if all(b is None or float(b).is_integer() for b in bounds):
            return "..".join("" if b is None else str(int(b)) for b in bounds)
        return {"range": {k: v for k, v in zip(("min", "max"), bounds) if v is not None}}
    if name == "Subpath":
        return {"subpath": constraint.root}
    keys = {"Pattern": "pattern", "Regex": "regex", "UrlPattern": "url_pattern"}
    if name in keys:
        return {keys[name]: constraint.pattern}
    return None


def constraint_document(constraint):
    """Template syntax for a native constraint, or its repr when templates can't express it.

    The template form is used only if compiling it gives back the same
    constraint. A typed exact value, a non-string list, an exclusive or
    unbounded range and a subpath with options all keep the SDK's text, so
    what is shown never grants something different when copied into a template.
    """
    try:
        candidate = _template_syntax(constraint)
        if candidate is not None and repr(compile_constraint(candidate)) == repr(constraint):
            return candidate
    except Exception:
        # Building or compiling the template form failed, so it cannot stand in for the constraint.
        pass
    return repr(constraint)


def compile_constraint(value, *, _depth=0, _allow_not=False):
    """Compile readable syntax through existing native constraint constructors."""
    from tenuo import All, Exact, Not, OneOf, Pattern, Range, Regex, Subpath, Subset, UrlPattern, Wildcard

    if _depth > _MAX_CONSTRAINT_DEPTH:
        raise DocumentError("constraint nesting exceeds 32 levels")
    # Do not deepcopy an unvalidated recursive document: Python callers can
    # supply cycles, and those must hit the depth guard before native conversion.
    document = value if isinstance(value, dict) and len(value) == 1 else expanded_constraint(value)
    kind, argument = next(iter(document.items()))
    if kind == "all":
        if not isinstance(argument, list) or not argument:
            raise DocumentError("all needs a nonempty list of constraints")
        children = [compile_constraint(child, _depth=_depth + 1, _allow_not=True) for child in argument]
        if not any(type(child).__name__ not in ("Not", "Wildcard", "AnyValue") for child in children):
            raise DocumentError("all needs a positive constraint alongside exclusions, not only not or any")
        return All(children)
    if kind == "not":
        if not _allow_not:
            raise DocumentError("not must be inside all with a positive constraint")
        return Not(compile_constraint(argument, _depth=_depth + 1))
    if kind == "wildcard" and argument is True:
        return Wildcard()
    if kind == "range":
        fields(argument, ["min", "max"], where="range")
        if not argument:
            raise DocumentError("range needs min or max")
        low = _number(argument["min"]) if "min" in argument else None
        high = _number(argument["max"]) if "max" in argument else None
        if low is not None and high is not None and low > high:
            raise DocumentError("range min must not exceed max")
        return Range(low, high)
    if kind == "subset":
        if not isinstance(argument, list) or not all(isinstance(v, str) or _pinned(v) for v in argument):
            raise DocumentError("subset needs a list of strings, numbers or true/false")
        return Subset(argument)
    if kind == "one_of":
        if not isinstance(argument, list) or not argument or not all(isinstance(v, str) or _pinned(v) for v in argument):
            raise DocumentError("one_of needs a nonempty list of strings, numbers or true/false")
        return OneOf(argument)
    if kind == "exact" and not isinstance(argument, str):
        if not _pinned(argument):
            raise DocumentError("exact needs a string, true or false, or a finite number held exactly")
        return Exact(argument)
    constructors = {"exact": Exact, "pattern": Pattern, "subpath": Subpath, "regex": Regex, "url_pattern": UrlPattern}
    if kind in constructors and isinstance(argument, str) and "\x00" not in argument:
        if kind == "subpath" and not argument.startswith("/"):
            raise DocumentError("subpath must be absolute")
        try:
            return constructors[kind](argument)
        except Exception:
            raise DocumentError(f"invalid {kind} constraint") from None
    raise DocumentError(f"unsupported or invalid constraint type: {kind}")


class WarrantTemplate:
    """A validated, immutable snapshot of a template or unsigned request."""

    def __init__(self, data, *, directory=None):
        directory = Path.cwd() if directory is None else Path(directory)
        fields(
            data,
            ["version", "name", "ttl", "capabilities", "approvals", "kind", "holder", "reason"],
            ["version", "ttl", "capabilities"],
        )
        if type(data["version"]) is not int or data["version"] != 2:
            raise DocumentError("template version must be 2")
        request = data.get("kind") == "warrant-request"
        if "kind" in data and not request:
            raise DocumentError("kind must be warrant-request")
        if request:
            if not isinstance(data.get("holder"), str) or not data["holder"].strip():
                raise DocumentError("warrant request needs a holder name or public key path")
        elif "holder" in data or "reason" in data:
            raise DocumentError("holder and reason belong in a warrant-request")
        if "name" in data and (not isinstance(data["name"], str) or not data["name"].strip()):
            raise DocumentError("name must be a nonempty string")
        if "reason" in data and not isinstance(data["reason"], str):
            raise DocumentError("reason must be a string")
        self.ttl_seconds = duration(data["ttl"])
        capabilities = data["capabilities"]
        fields(capabilities, capabilities if isinstance(capabilities, dict) else [], where="capabilities")
        if not capabilities:
            raise DocumentError("capabilities must include at least one tool")
        compiled, optional = {}, {}
        for tool, arguments in capabilities.items():
            if not isinstance(tool, str) or not tool.strip():
                raise DocumentError("tool names must be nonempty strings")
            fields(arguments, arguments if isinstance(arguments, dict) else [], where=f"capabilities.{tool}")
            compiled[tool], optional[tool] = {}, []
            for arg, value in arguments.items():
                if arg in RESERVED_ARGUMENTS:
                    raise DocumentError(f"capabilities.{tool}: {arg} is reserved; mark an argument with optional:")
                try:
                    omittable, inner = split_optional(value)
                    compiled[tool][arg] = compile_constraint(inner)
                except DocumentError as exc:
                    # Say which argument, so a long template does not have to be searched.
                    raise DocumentError(f"capabilities.{tool}.{arg}: {exc}") from None
                if omittable:
                    optional[tool].append(arg)
        self._capabilities = compiled
        # Arguments a call may leave out, per tool. The warrant signs this list.
        self._optional = {tool: names for tool, names in optional.items() if names}
        self._gates = {}
        self._approvers = []
        if "approvals" in data:
            approvals = data["approvals"]
            fields(approvals, ["keys", "required"], ["keys", "required"], "approvals")
            keys = approvals["keys"]
            if not isinstance(keys, list) or not keys or len(keys) > 128:
                raise DocumentError("approvals.keys needs 1-128 public key file paths")
            for key in keys:
                if not isinstance(key, str) or not key:
                    raise DocumentError("approvals.keys needs public key file paths")
                path = expand(key)
                self._approvers.append(load_public_key(path if path.is_absolute() else Path(directory) / path))
            if len({bytes(k.to_bytes()) for k in self._approvers}) != len(keys):
                raise DocumentError("approver keys must be distinct")
            gates = approvals["required"]
            fields(gates, compiled, where="approvals.required")
            if not gates:
                raise DocumentError("approvals.required must name a granted tool")
            for tool, gate in gates.items():
                if gate == "always":
                    self._gates[tool] = None
                else:
                    fields(gate, ["unless"], ["unless"], f"approvals.required.{tool}")
                    exempt = gate["unless"]
                    fields(exempt, compiled[tool], where=f"approvals.required.{tool}.unless")
                    if not exempt:
                        raise DocumentError("unless must contain at least one constrained argument")
                    self._gates[tool] = {}
                    for arg, value in exempt.items():
                        try:
                            self._gates[tool][arg] = {"exempt": compile_constraint(value)}
                        except DocumentError as exc:
                            raise DocumentError(f"approvals.required.{tool}.unless.{arg}: {exc}") from None
        self._data = copy.deepcopy(data)

    @classmethod
    def load(cls, path):
        path = expand(path)
        return cls(load_yaml(path), directory=path.parent)

    @property
    def document(self):
        return copy.deepcopy(self._data)

    def expanded(self):
        data = self.document
        def expand(value):
            omittable, inner = split_optional(value)
            return {"optional": expanded_constraint(inner)} if omittable else expanded_constraint(inner)

        data["capabilities"] = {
            tool: {arg: expand(value) for arg, value in arguments.items()}
            for tool, arguments in data["capabilities"].items()
        }
        return data

    def capability_arguments(self, tool):
        """The keyword arguments for a warrant builder's ``capability(tool, ...)``."""
        arguments = dict(self._capabilities[tool])
        if tool in self._optional:
            arguments["_optional"] = list(self._optional[tool])
        return arguments

    def narrow(self, assignments):
        """Return a snapshot narrowed by ``tool.argument=value`` string assignments.

        Values are literal strings, not YAML or comma-separated lists. Existing
        optional presence rules and approval policy stay unchanged. The native
        core must prove each Exact constraint narrows its template constraint.
        """
        if not isinstance(assignments, (list, tuple)):
            raise DocumentError("assignments must be a list of tool.argument=value strings")
        from tenuo.exceptions import TenuoError

        names = {}
        for tool, arguments in self._capabilities.items():
            for argument in arguments:
                names.setdefault(f"{tool}.{argument}", []).append((tool, argument))
        narrowed = copy.copy(self)
        narrowed._data = self.document
        # deepcopy preserves aliases supplied by Python callers. Assignments
        # replace entries, so each tool needs its own argument mapping as well.
        narrowed._data["capabilities"] = {
            tool: dict(arguments) for tool, arguments in narrowed._data["capabilities"].items()
        }
        narrowed._capabilities = {tool: dict(arguments) for tool, arguments in self._capabilities.items()}
        seen = set()
        for assignment in assignments:
            if not isinstance(assignment, str) or "=" not in assignment:
                raise DocumentError("--set needs tool.argument=value")
            name, value = assignment.split("=", 1)
            if name in seen:
                raise DocumentError(f"--set repeats {name}")
            seen.add(name)
            matches = names.get(name, [])
            if len(matches) != 1:
                reason = "ambiguous" if matches else "not declared in the template"
                raise DocumentError(f"--set {name}: {reason}")
            tool, argument = matches[0]
            parent = self._capabilities[tool][argument]
            if type(parent).__name__ in ("Wildcard", "AnyValue"):
                raise DocumentError(f"--set {name}: needs a bounded template constraint, not any")
            child = compile_constraint({"exact": value})
            try:
                parent.validate_attenuation(child)
            except TenuoError:
                raise DocumentError(f"--set {name}: value is not a provable narrowing of the template constraint") from None
            narrowed._capabilities[tool][argument] = child
            document = {"exact": value}
            if argument in self._optional.get(tool, []):
                document = {"optional": document}
            narrowed._data["capabilities"][tool][argument] = document
        return narrowed

    def mint(self, issuer_key, holder):
        """Issue to a public key. The issuer never needs the holder's private key."""
        from tenuo import Warrant

        check_public_material(issuer_key, [holder, *self._approvers])
        builder = Warrant.mint_builder().holder(holder).ttl(self.ttl_seconds)
        for tool in self._capabilities:
            builder = builder.capability(tool, **self.capability_arguments(tool))
        if self._gates:
            builder = builder.approval_gates(self._gates).required_approvers(self._approvers).min_approvals(1)
        return builder.mint(issuer_key)
