"""Issue and inspect native root-first warrant stacks."""

from __future__ import annotations

import base64
from pathlib import Path

from .files import (
    DocumentError,
    check_public_material,
    fingerprint,
    meant_as_path,
    name,
    publish,
    read_bytes,
    read_if_file,
)


def decode_chain(text):
    from tenuo import Warrant
    from tenuo_core import decode_warrant_stack_base64

    try:
        chain = list(decode_warrant_stack_base64(text.strip()))
    except Exception:
        try:
            chain = [Warrant.from_base64(text.strip())]
        except Exception:
            raise DocumentError("expected a native warrant stack or a legacy base64 warrant") from None
    if not chain:
        raise DocumentError("warrant chain is empty")
    return chain


def load_chain(path):
    try:
        text = read_bytes(path).decode()
    except UnicodeDecodeError:
        raise DocumentError(f"{path}: not a text file") from None
    return decode_chain(text)


def read_chain(value):
    """A warrant given as base64 or as a path to a warrant file. Returns its chain, root first.

    A value that is itself a warrant is that warrant; only a value that is not
    one is read as a path.
    """
    text = value.strip()
    try:
        return decode_chain(text)
    except DocumentError as not_inline:
        content = read_if_file(text)
        if content is not None:
            return decode_chain(content)
        if meant_as_path(text):
            raise DocumentError(f"{value}: no such file, and not a warrant") from None
        raise not_inline from None


def encode_chain(chain):
    from tenuo_core import encode_warrant_stack

    encoded = encode_warrant_stack(list(chain))
    if not encoded:
        raise DocumentError("could not encode a nonempty warrant chain")
    return encoded


def _shown(constraint, optional):
    """An argument as the template would write it, marked when a call may leave it out."""
    from tenuo.warrant_template import constraint_document

    document = constraint_document(constraint)
    if not optional:
        return document
    # Text the template cannot express stays text, so it is not mistaken for an exact string.
    return f"optional {document}" if document == repr(constraint) else {"optional": document}


def describe(chain):
    from tenuo.exceptions import TenuoError, ValidationError

    leaf = chain[-1]
    # Signed by a newer issuer with a constraint type this version does not know:
    # say so, and still show everything else.
    unknown = "unavailable: a constraint type this version of tenuo does not know"
    try:
        # An issuer warrant has no capabilities of its own; its authority is in the issuer fields below.
        capabilities = {
            tool: {arg: _shown(c, arg in leaf.optional_fields(tool)) for arg, c in args.items()}
            for tool, args in (leaf.capabilities or {}).items()
        }
    except ValidationError:
        capabilities = {tool: unknown for tool in leaf.tools or []}
    try:
        bounds = leaf.constraint_bounds_dict()
        bounds = repr(bounds) if bounds is not None else None
    except ValidationError:
        bounds = unknown
    gates = {}
    try:
        # An issuer warrant's gates are on the tools it may issue; the warrants it issues inherit them.
        for tool in capabilities or leaf.issuable_tools or []:
            inspection = leaf.inspect_approval_gate(tool)
            if inspection.is_gated():
                gates[tool] = {"kind": inspection.kind, "arguments": inspection.arguments, "message": inspection.message}
    except TenuoError:
        gates = "unavailable: approval gates this version of tenuo cannot read"
    if not gates and "tenuo.approval_gates" in leaf.extensions():
        # Gates are looked up by tool name, so one for a tool this warrant does not
        # name (any tool, under a wildcard) cannot be listed. Do not print "none".
        gates = "present, but none for the tools listed here: gates are named per tool"
    return {
        "id": str(leaf.id),
        "holder": fingerprint(leaf.holder_key),
        "issuer": fingerprint(chain[0].issuer),
        "expires_at": leaf.expires_at(),
        "expired": leaf.is_expired(),
        "chain": [str(w.id) for w in chain],
        "capabilities": capabilities,
        "approval_gates": gates,
        "approvers": [fingerprint(k) for k in (leaf.required_approvers() or [])],
        "required_signatures": leaf.approval_threshold(),
        "extensions_base64": {k: base64.b64encode(v).decode() for k, v in leaf.extensions().items()},
        "warrant_type": str(leaf.warrant_type).rsplit(".", 1)[-1].lower(),
        "session_id": leaf.session_id,
        "terminal": leaf.terminal,
        "max_depth": leaf.max_depth,
        "clearance": str(leaf.clearance) if leaf.clearance is not None else None,
        "agent_id": leaf.agent_id(),
        "issuable_tools": leaf.issuable_tools,
        "max_issue_depth": leaf.max_issue_depth,
        "constraint_bounds": bounds,
    }


def check(workspace, chain, *, strict=False):
    """Whether the chain is valid against this workspace's trust, expiry and revocations right now.

    ``describe`` only decodes, so it never claims validity; callers that ran the
    check add this to their output. With ``strict``, a workspace that cannot
    verify anything (no trust, no revocation list) raises instead of being
    reported as a fault of the warrant.
    """
    from tenuo.exceptions import ExpiredError, RevokedError, UntrustedRoot

    authorizer = None
    if strict:
        if not any((workspace.path / "trust").glob("*.pub")):
            # Trusting no one is a verdict on the warrant; a missing revocation list is a broken workspace.
            return {"verified": False, "verification_error": "issuer not in local trust"}
        authorizer = workspace.authorizer()
    try:
        (authorizer or workspace.authorizer()).verify_chain(chain)
    except ExpiredError:
        return {"verified": False, "verification_error": "expired"}
    except RevokedError:
        return {"verified": False, "verification_error": "revoked"}
    except UntrustedRoot:
        return {"verified": False, "verification_error": "issuer not in local trust"}
    except Exception:
        return {"verified": False, "verification_error": "not valid against local trust, expiry or revocations"}
    return {"verified": True}


def check_call(workspace, chain, tool, args):
    """Whether the warrant allows this call, without running anything.

    Checks expiry, the tool and its argument limits, and, when there is a
    workspace, trust and revocations. It does not check proof of possession:
    the answer is about the warrant, not about who presents it.
    """
    from tenuo.exceptions import TenuoError
    from tenuo_core import evaluate_approval_gates

    leaf = chain[-1]
    result = {"allowed": True, "tool": tool, "id": str(leaf.id)}
    # A workspace that cannot be examined raises here; it is never treated as absent.
    in_workspace = workspace.initialized
    # Checked first, so a workspace that cannot verify anything is reported as that
    # whatever the warrant and the call are.
    verification = check(workspace, chain, strict=True) if in_workspace else {}
    refusal = "expired" if leaf.is_expired() else leaf.check_constraints(tool, args)
    if refusal is None:
        refusal = verification.get("verification_error")
    if refusal is not None:
        return {**result, "allowed": False, "error": refusal, "exit_code": 3}
    try:
        gated = evaluate_approval_gates(leaf, tool, args)
    except TenuoError as exc:
        # The authorizer cannot decide this call either, so it does not go through.
        refusal = f"the approval gate cannot be evaluated for this call ({type(exc).__name__})"
        return {**result, "allowed": False, "error": refusal, "exit_code": 3}
    if gated:
        if not leaf.required_approvers():
            # No approval can be given, so the call can never go through.
            refusal = "this call needs an approval, but the warrant names no approvers"
            return {**result, "allowed": False, "error": refusal, "exit_code": 3}
        result["approval"] = "required"
    if not in_workspace:
        result["trust"] = "not checked: no workspace"
    return result


def issue(workspace, template, holder, *, issuer=None, parent=None):
    """Issue using a recipient's public key; delegate through native attenuation."""
    from tenuo.exceptions import MonotonicityError

    workspace.refuse_private_material([holder, *template._approvers])
    if parent is None:
        return [template.mint(workspace.signing_key(issuer or workspace.config["issuer"]), holder)]
    workspace.authorizer().verify_chain(parent)
    key = workspace.signing_key(issuer or "agent")
    check_public_material(key, [holder, *template._approvers])
    if bytes(key.public_key.to_bytes()) != bytes(parent[-1].holder_key.to_bytes()):
        raise DocumentError("delegation needs the parent holder's key")
    builder = parent[-1].grant_builder().holder(holder).ttl(template.ttl_seconds)
    try:
        for tool in template._capabilities:
            builder = builder.capability(tool, **template.capability_arguments(tool))
        if template._gates:
            builder = builder.approval_gates(template._gates).required_approvers(template._approvers).min_approvals(1)
        child = builder.grant(key)
    except MonotonicityError as exc:
        # The values named are the parent's and the request's own, so they are safe to show.
        detail = str(exc).removeprefix("Monotonicity violation: ")
        raise DocumentError(f"the request asks for more than the parent warrant allows: {detail}") from None
    chain = [*parent, child]
    workspace.authorizer().verify_chain(chain)
    return chain


def save(workspace, chain, *, out=None, store=True, replace=False):
    """Write the chain to the workspace store and/or ``out``.

    ``replace`` lets ``out`` swap an existing warrant file atomically: adapters
    reading that file use the new warrant on their next call. The workspace
    copy, named by warrant ID, is never replaced.
    """
    encoded = (encode_chain(chain) + "\n").encode()
    destination = workspace.path / "warrants" / (name(str(chain[-1].id)) + ".warrant")
    out = Path(out).expanduser() if out else None
    targets = ([destination] if store else []) + ([out] if out else [])
    targets = list(dict.fromkeys(targets))
    if not targets:
        raise DocumentError("--no-store requires --out")
    store_dir = (workspace.path / "warrants").resolve()
    if replace and out is not None and out.resolve().parent == store_dir:
        raise DocumentError("--replace cannot write into the workspace's warrant store; choose an --out path elsewhere")
    for path in targets:
        if path == out and replace and not path.is_symlink():
            continue
        if path.exists() or path.is_symlink():
            hint = "; pass --replace to swap it in for agents reading it" if path == out else ""
            raise DocumentError(f"{path}: already exists{hint}")
    written = []
    try:
        for path in targets:
            publish(path, encoded, replace=replace and path == out)
            written.append(path)
    except BaseException:
        # A warrant that could not be delivered must not stay behind as if it was issued.
        # Each file here was created by this call; a replaced --out is the last target.
        for path in written:
            path.unlink(missing_ok=True)
        raise
    return [str(p) for p in targets]


def reissue(workspace, previous, ttl, *, issuer=None, holder=None):
    """Copy a simple root grant, refusing claims that cannot be preserved exactly."""
    from tenuo import Warrant
    from tenuo_core import WarrantType

    if len(previous) != 1 or previous[0].depth != 0 or previous[0].parent_hash is not None:
        raise DocumentError("reissue a delegated warrant from its valid parent using warrant issue --from")
    old = previous[0]
    # A reissued warrant is a new root, so revoking the old ID would no longer cover it. Expiry is not checked:
    # renewing an expired grant is what reissue is for.
    if str(old.id) in workspace.authorizer().installed_revocation_list().revoked_ids:
        raise DocumentError(f"{old.id} is revoked; reissuing it would undo the revocation")
    key = workspace.signing_key(issuer or workspace.config["issuer"])
    check_public_material(key, [holder or old.holder_key, *(old.required_approvers() or [])])
    workspace.refuse_private_material([holder or old.holder_key, *(old.required_approvers() or [])])
    if bytes(old.issuer.to_bytes()) != bytes(key.public_key.to_bytes()) or not old.verify(key.public_key.to_bytes()):
        raise DocumentError("issuer key does not match the previous warrant")
    if (
        old.warrant_type != WarrantType.Execution
        or old.extensions()
        or old.terminal
        or old.agent_id() is not None
        or old.clearance is not None
        or old.constraint_bounds_dict() is not None
        or old.max_issue_depth is not None
        or old.issuable_tools is not None
        or old.max_depth != 64
    ):
        raise DocumentError(
            "this warrant has claims reissue cannot copy exactly; issue explicitly from its reviewed YAML template"
        )
    builder = Warrant.mint_builder().holder(holder or old.holder_key).ttl(ttl)
    for tool, constraints in old.capabilities.items():
        # The capabilities mapping holds only value constraints. The two presence
        # rules are signed separately and must be copied too.
        rules = {}
        if old.optional_fields(tool):
            rules["_optional"] = list(old.optional_fields(tool))
        if constraints and old.allows_unknown_arguments(tool):
            rules["_allow_unknown"] = True
        builder = builder.capability(tool, **constraints, **rules)
    if old.required_approvers():
        builder = builder.required_approvers(list(old.required_approvers()))
    if old.min_approvals() is not None:
        builder = builder.min_approvals(old.min_approvals())
    if old.session_id is not None:
        builder = builder.session_id(old.session_id)
    return [builder.mint(key)]
