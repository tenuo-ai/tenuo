"""Thin argparse interface over local workspace operations."""

from __future__ import annotations

import argparse
import base64
import json
import sys

import yaml

from .files import (
    DocumentError,
    expand,
    fingerprint,
    keygen,
    load_public_key,
    name,
    publish,
    update_revocations,
)
from .workspace import Workspace


WORKSPACE_COMMANDS = ("init", "key", "trust", "revocations", "template", "warrant")


def add_commands(commands, *, doctor=False):
    """Register the workspace commands on an argparse subparsers object.

    Every command takes ``--home`` and ``--json``.
    """
    shared = argparse.ArgumentParser(add_help=False)
    shared.add_argument("--home", default=argparse.SUPPRESS, help="Workspace (default: TENUO_HOME or ~/.tenuo)")
    shared.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="Print one JSON object")

    def group(title, text):
        return commands.add_parser(title, help=text).add_subparsers(dest="action", required=True)

    def leaf(parent, title, **options):
        return parent.add_parser(title, parents=[shared], **options)

    init = leaf(commands, "init", help="Create the local workspace; --dev also creates development keys")
    init.add_argument("--dev", action="store_true", help="Create issuer, agent and approver keys and trust the issuer")
    key = group("key", "List or create workspace keys")
    leaf(key, "list")
    leaf(key, "new").add_argument("name", type=name)
    trust = group("trust", "List or add trusted issuer public keys")
    leaf(trust, "list")
    add = leaf(trust, "add")
    add.add_argument("--file", required=True)
    add.add_argument("--name", type=name)
    srl = group("revocations", "Show or update the signed revocation list")
    for action in ("create", "add", "show"):
        sub = leaf(srl, action)
        sub.add_argument("--file")
        if action != "show":
            sub.add_argument("--key", help="Issuer key name or path")
        if action == "add":
            sub.add_argument("--id", required=True, action="append")
    if doctor:
        leaf(commands, "doctor")
    templates = group("template", "Create, validate or show a YAML warrant template")
    leaf(templates, "new").add_argument("--out", required=True)
    for action in ("validate", "show"):
        template = leaf(templates, action)
        template.add_argument("--file", required=True)
        if action == "show":
            template.add_argument("--expanded", action="store_true")
    warrants = group("warrant", "Issue, show, check, verify, revoke, reissue or list warrants")
    issue = leaf(warrants, "issue")
    source = issue.add_mutually_exclusive_group(required=True)
    source.add_argument("--template")
    source.add_argument("--request")
    issue.add_argument("--holder")
    issue.add_argument("--from", dest="parent")
    issue.add_argument("--key")
    issue.add_argument("--set", dest="values", action="append", default=[], metavar="TOOL.ARG=VALUE",
                       help="Narrow a declared template argument to an exact string (repeatable)")
    texts = {
        "show": "Print what a warrant or YAML template says",
        "check": "Say whether a warrant allows one tool call, without running it",
        "verify": "Check a warrant against this workspace's trust, expiry and revocations",
        "revoke": "Add a warrant to the signed revocation list",
        "reissue": "Issue a fresh copy of a root warrant with a new lifetime",
        "review": "Explain what a warrant or YAML template allows, and what gets through",
    }
    for action, text in texts.items():
        sub = leaf(warrants, action, help=text)
        source = sub.add_mutually_exclusive_group(required=True)
        source.add_argument("warrant", nargs="?", help="Warrant as base64, or a path to a warrant file")
        source.add_argument("--file", help="Path to a warrant file, or - for standard input")
        source.add_argument("--id", type=name, help="ID of a warrant in the workspace")
        if action == "check":
            sub.add_argument("--tool", "-t", required=True, help="Tool name to check")
            sub.add_argument("--args", "-a", default="{}", help="Tool arguments as JSON (default: {})")
        if action == "revoke":
            sub.add_argument("--key", help="Issuer key name or path")
        if action == "reissue":
            sub.add_argument("--ttl", required=True)
            sub.add_argument("--holder")
            sub.add_argument("--key")
            sub.add_argument("--out")
            sub.add_argument("--no-store", action="store_true")
            sub.add_argument("--replace", action="store_true", help="swap an existing --out file")
    issue.add_argument("--out")
    issue.add_argument("--no-store", action="store_true")
    issue.add_argument("--replace", action="store_true", help="swap an existing --out file")
    leaf(warrants, "list")


def parser():
    """The workspace commands on their own; ``tenuo`` registers the same commands."""
    root = argparse.ArgumentParser(prog="tenuo", description="Authorize agents locally from readable files.")
    root.add_argument("--home", default=None, help="Workspace (default: TENUO_HOME or ~/.tenuo)")
    root.add_argument("--json", action="store_true", default=False, help="Print one JSON object")
    add_commands(root.add_subparsers(dest="command", required=True), doctor=True)
    return root


def execute(opts, workspace):
    if opts.command == "warrant":
        return warrant_command(opts, workspace)
    if opts.command == "template":
        from tenuo.warrant_template import WarrantTemplate
        from .files import write_yaml

        if opts.action == "new":
            data = {
                "version": 2,
                "name": "order-lookup",
                "ttl": "30m",
                "capabilities": {"get_order": {"order_id": "A-1001"}},
            }
            write_yaml(opts.out, data)
            return {"file": opts.out, "message": "Edit the tool and argument names to match your application."}
        template = WarrantTemplate.load(opts.file)
        if opts.action == "validate":
            from .review import brief, review_template

            return {"valid": True, "file": opts.file, "review": brief(review_template(template), opts.file)}
        return {"template": template.expanded() if opts.expanded else template.document, "signed": False}
    if opts.command == "init":
        try:
            workspace.initialize(dev=opts.dev)
        except FileExistsError:
            raise DocumentError(f"{workspace.path} already exists; it was not changed") from None
        if opts.dev:
            return {
                "home": str(workspace.path),
                "message": "Local files ready. Next: issue a warrant from a YAML template.",
                "development": True,
            }
        # Without --dev there is nothing to sign or verify with yet, so say what to add.
        import shlex

        issuer_pub = shlex.quote(str(workspace.path / "keys" / "issuer.pub"))
        return {
            "home": str(workspace.path),
            "message": "Empty workspace: no keys or trusted issuers yet. Run the next commands to add them.",
            "next": [
                workspace.command("key new issuer"),
                workspace.command(f"trust add --name issuer --file {issuer_pub}"),
                workspace.command("revocations create"),
                workspace.command("key new agent"),
            ],
            "development": False,
        }
    workspace.config
    if opts.command == "key":
        if opts.action == "list":
            return {"keys": workspace.key_inventory()}
        private, public, key = keygen(workspace.path / "keys" / opts.name)
        return {"private_file": str(private), "public_file": str(public), "fingerprint": fingerprint(key)}
    if opts.command == "trust":
        if opts.action == "list":
            return {
                "roots": [
                    {"name": p.stem, "fingerprint": fingerprint(load_public_key(p))}
                    for p in sorted((workspace.path / "trust").glob("*.pub"))
                ]
            }
        key = load_public_key(opts.file)
        refuse_workspace_secret(workspace, opts.file, key)
        destination = workspace.path / "trust" / ((opts.name or fingerprint(key)) + ".pub")
        publish(destination, base64.b64encode(bytes(key.to_bytes())) + b"\n")
        return {"file": str(destination), "fingerprint": fingerprint(key)}
    if opts.command == "revocations":
        if opts.action == "show":
            signed = workspace.revocation_list(opts.file)
        else:
            signed = revoke(workspace, getattr(opts, "id", []), key=opts.key, path=opts.file, create=opts.action == "create")
        return {
            "version": signed.version,
            "issuer": fingerprint(signed.issuer),
            "revoked_ids": list(signed.revoked_ids),
        }
    if opts.command == "doctor":
        return {"checks": workspace.diagnostics()}
    raise DocumentError("unknown command")


def revoke(workspace, ids, *, key=None, path=None, create=False):
    """Sign a revocation list that also revokes ``ids``; ``create`` starts a new one."""
    path = path or workspace.path / "revocations.srl"
    if not create:
        # Names the command that creates this file when it is missing.
        workspace.revocation_list(path, key=key)
    return update_revocations(
        path,
        workspace.signing_key(key or workspace.config["issuer"]),
        ids,
        create=create,
        trusted_roots=None if create else workspace.trusted_roots(),
    )


def refuse_workspace_secret(workspace, path, key):
    """Trust files are shared as public data; never publish a workspace private key through one."""
    import os

    path = os.path.expanduser(path)
    source = os.stat(path)
    for private in sorted((workspace.path / "keys").glob("*.key")):
        if os.path.samefile(path, private) or (source.st_ino, source.st_dev) == (
            os.stat(private).st_ino,
            os.stat(private).st_dev,
        ):
            raise DocumentError("trust input is a workspace private key; use its .pub file")
    workspace.refuse_private_material([key])


def warrant_command(opts, workspace):
    from tenuo.warrant_template import WarrantTemplate, duration
    from .review import brief, review_chain, review_template
    from .files import meant_as_path, names_a_file
    from .warrants import check, check_call, decode_chain, describe, issue, load_chain, reissue, save

    if opts.action not in ("show", "review", "check"):
        workspace.config

    if opts.action == "issue":
        path = expand(opts.template or opts.request)
        template = WarrantTemplate.load(path).narrow(opts.values)
        data = template.document
        if opts.request:
            if data.get("kind") != "warrant-request" or opts.holder:
                raise DocumentError("--request needs kind: warrant-request with its own holder; do not pass --holder")
            holder = data["holder"]
            # A request names its holder relative to the request file; --holder is relative to the current directory.
            if "/" in holder or "\\" in holder or holder.endswith(".pub"):
                public_path = expand(holder)
                holder = str(public_path if public_path.is_absolute() else path.parent / public_path)
        else:
            if data.get("kind") or not opts.holder:
                raise DocumentError("--template needs --holder and a template without kind: warrant-request")
            holder = opts.holder
        chain = issue(
            workspace,
            template,
            workspace.public_key(holder),
            issuer=opts.key,
            parent=load_chain(opts.parent) if opts.parent else None,
        )
        files = save(workspace, chain, out=opts.out, store=not opts.no_store, replace=opts.replace)
        return {
            "warrant": {**describe(chain), **check(workspace, chain)},
            "files": files,
            "review": brief(review_chain(chain), files[-1]),
        }
    if opts.action == "list":
        entries, errors = [], []
        for path in sorted((workspace.path / "warrants").glob("*.warrant")):
            try:
                chain = load_chain(path)
                entries.append({**describe(chain), **check(workspace, chain)})
            except Exception:
                errors.append({"file": str(path), "error": "Could not decode warrant"})
        return {"warrants": entries, "errors": errors}
    if opts.action == "revoke" and opts.id:
        # An ID is enough to revoke: the warrant need not be in this workspace's store.
        return {"revoked": opts.id, "version": revoke(workspace, [opts.id], key=opts.key).version}
    given, chain = getattr(opts, "warrant", None), None
    if given is not None:
        if not given.strip():
            raise DocumentError("expected a warrant as base64, or a path to a warrant file")
        # A value that is itself a warrant is that warrant; anything else is read as a path.
        try:
            chain = decode_chain(given)
        except DocumentError:
            if not names_a_file(given) and not meant_as_path(given.strip()):
                raise DocumentError("expected a warrant as base64, or a path to a warrant file") from None
    path = getattr(opts, "file", None) or given or workspace.path / "warrants" / (opts.id + ".warrant")
    if chain is None and str(path) != "-":
        expand(path)
    if chain is not None:
        pass
    elif str(path) == "-":
        chain = decode_chain(sys.stdin.read(4 * 1024 * 1024 + 1))
    else:
        try:
            chain = load_chain(path)
        except FileNotFoundError:
            if not opts.id:
                raise
            raise DocumentError(f"no warrant {opts.id} in {workspace.path / 'warrants'}") from None
        except (DocumentError, UnicodeDecodeError):
            # show and review also take a YAML template, whatever the file is called.
            if opts.action not in ("show", "review"):
                raise
            try:
                template = WarrantTemplate.load(path)
            except DocumentError:
                if str(path).endswith((".yaml", ".yml")):
                    raise
                raise DocumentError(f"{path}: expected a warrant or a YAML template") from None
            if opts.action == "review":
                return {"review": review_template(template)}
            return {"request": template.document, "signed": False}
    if opts.action == "show":
        return {"warrant": describe(chain)}
    if opts.action == "review":
        return {"review": review_chain(chain)}
    if opts.action == "check":
        from tenuo.arguments import parse_strict_json

        try:
            call = parse_strict_json(opts.args)
        except ValueError:
            call = None
        if not isinstance(call, dict):
            raise DocumentError("--args: expected a JSON object, for example '{\"order_id\": \"A-1001\"}'")
        return check_call(workspace, chain, opts.tool, call)
    if opts.action == "revoke":
        wid = str(chain[-1].id)
        return {"revoked": wid, "version": revoke(workspace, [wid], key=opts.key).version}
    if opts.action == "verify":
        # A workspace that cannot verify anything is an error here, not a verdict on the warrant.
        reason = check(workspace, chain, strict=True).get("verification_error")
        if reason is not None:
            return {"valid": False, "id": str(chain[-1].id), "error": reason, "exit_code": 3}
        return {"valid": True, "id": str(chain[-1].id)}
    from .files import operator_lock

    # Revoking takes the same lock, so a revocation lands either before this
    # check or after the replacement exists, never in between.
    with operator_lock(workspace.path):
        chain = reissue(
            workspace,
            chain,
            duration(opts.ttl),
            issuer=opts.key,
            holder=workspace.public_key(opts.holder) if opts.holder else None,
        )
        files = save(workspace, chain, out=opts.out, store=not opts.no_store, replace=opts.replace)
    return {"warrant": {**describe(chain), **check(workspace, chain)}, "files": files}


def run(opts):
    """Run one parsed workspace command, print its result and return the exit status."""
    as_json = getattr(opts, "json", False)
    try:
        for option, flag in (("file", "--file"), ("out", "--out"), ("template", "--template"), ("request", "--request"), ("parent", "--from")):
            value = getattr(opts, option, None)
            if isinstance(value, str) and not value.strip():
                # An empty value would otherwise be read as "not given" and fail somewhere unrelated.
                raise DocumentError(f"{flag}: expected a path")
        result = execute(opts, Workspace(getattr(opts, "home", None)))
        status = result.pop("exit_code", 1 if any(c["status"] == "error" for c in result.get("checks", [])) else 0)
    except Exception as exc:
        # Parse/key errors may include input bytes in third-party messages. Keep
        # the CLI error bounded to our own safe messages or the exception type.
        if isinstance(exc, DocumentError):
            message = str(exc)
        elif isinstance(exc, OSError) and exc.filename and exc.strerror:
            message = f"{exc.filename}: {exc.strerror}"
        elif isinstance(exc, (FileExistsError, FileNotFoundError)):
            message = str(exc)
        else:
            message = type(exc).__name__
        result, status = {"error": message}, getattr(exc, "exit_code", 1)
    if as_json:
        print(json.dumps(result, allow_nan=False))
    elif list(result) == ["error"]:
        # One plain line: YAML would quote the message and wrap it. Names taken from
        # a warrant or a path stay on that line, whatever characters they hold.
        from tenuo.warrant_ext import _escape_diagnostic_line

        print(_escape_diagnostic_line(f"error: {result['error']}"), file=sys.stderr)
    else:
        if "warrant" in result and isinstance(result["warrant"], dict):
            opaque = result["warrant"].pop("extensions_base64", {})
            if opaque:
                result["warrant"]["additional_signed_extensions"] = list(opaque)
        print(yaml.safe_dump(result, sort_keys=False).rstrip(), file=sys.stderr if "error" in result else sys.stdout)
    return status


def main(argv=None):
    return run(parser().parse_args(argv))
