"""The local file layout and strict configuration."""

from __future__ import annotations

import os
import shlex
from copy import deepcopy
from pathlib import Path

from .files import (
    DocumentError,
    MissingFile,
    fields,
    fingerprint,
    keygen,
    load_public_key,
    load_signing_key,
    load_yaml,
    name,
    publish,
    read_revocation_list,
    update_revocations,
    write_yaml,
)

DEFAULT_CONFIG = {
    "version": 1,
    "mode": "enforce",
    "issuer": "issuer",
    "dev_roots": [],
    "audit": {"receipts": "receipts.jsonl"},
}


class Workspace:
    def __init__(self, path=None):
        # Outside the project by default, so a warrant that scopes agent file
        # tools to the project (e.g. Subpath) also keeps them away from these keys.
        chosen = path or os.environ.get("TENUO_HOME", "~/.tenuo")
        try:
            self.path = Path(chosen).expanduser().absolute()
        except RuntimeError:
            # "~user" for a user this machine does not have.
            raise DocumentError(f"{chosen}: no such home directory") from None

    @property
    def config(self):
        try:
            data = load_yaml(self.path / "config.yaml")
        except FileNotFoundError:
            raise MissingFile(self.absent()) from None
        fields(data, DEFAULT_CONFIG, DEFAULT_CONFIG, "config")
        if type(data["version"]) is not int or data["version"] != 1:
            raise DocumentError("config: version must be 1")
        if data["mode"] != "enforce":
            raise DocumentError("config: mode must be enforce")
        name(data["issuer"])
        if not isinstance(data["dev_roots"], list):
            raise DocumentError("config: dev_roots must be a list of names")
        for root in data["dev_roots"]:
            name(root)
        for section, member in (("audit", "receipts"),):
            fields(data[section], [member], [member], f"config.{section}")
            if not isinstance(data[section][member], str) or not data[section][member]:
                raise DocumentError(f"config.{section}.{member}: expected a nonempty string")
        return data

    @property
    def initialized(self):
        """Whether there is a workspace here.

        Only a workspace that is not there counts as absent. One this user may
        not look into is an error, so a caller never mistakes it for none.
        """
        import stat

        config = self.path / "config.yaml"
        try:
            mode = os.stat(config).st_mode
        except (FileNotFoundError, NotADirectoryError):
            return False
        if not stat.S_ISREG(mode):
            # Present but unusable is a broken workspace, not a missing one.
            raise DocumentError(f"{config}: not a file")
        return True

    def init_blocker(self):
        """Why ``tenuo init`` cannot create this workspace, or None when it can."""
        if self.path.exists():
            # init refuses an existing directory, so it cannot repair this one.
            return (
                f"{self.path} exists but has no config.yaml, so it is not a workspace; "
                "restore config.yaml, or use an empty path with --home"
            )
        if self.path.is_symlink():
            return (
                f"{self.path} is a link to a directory that is not there; "
                "restore its target, or use another path with --home"
            )
        # A link to nowhere counts as there: mkdir cannot create a directory through it.
        parent = next(parent for parent in self.path.parents if parent.exists() or parent.is_symlink())
        if not parent.is_dir() or not os.access(parent, os.W_OK | os.X_OK):
            return f"no workspace at {self.path}, and none can be created there: {parent} is not a writable directory"
        return None

    def absent(self):
        """Why there is no workspace here, and what would make one."""
        return self.init_blocker() or f"no workspace at {self.path}; run {self.command('init --dev')}"

    def command(self, text):
        """A ``tenuo`` command line that acts on this workspace, wherever it is.

        Only ``~/.tenuo`` goes unnamed. A workspace picked by ``TENUO_HOME`` is
        named too, because the shell the command is pasted into may not have
        that variable.
        """
        try:
            default = Path("~/.tenuo").expanduser().absolute()
        except RuntimeError:
            default = None
        return f"tenuo {text}" + ("" if self.path == default else f" --home {shlex.quote(str(self.path))}")

    def revocation_list(self, path=None, *, key=None):
        """Read a revocation list; when it is missing, name the command that creates that file.

        ``key`` is the issuer key the failed command was given, if any.
        """
        default = self.path / "revocations.srl"
        path = Path(path or default).expanduser()
        try:
            return read_revocation_list(path)
        except MissingFile:
            if path.is_symlink():
                # revocations create cannot write through a link to nowhere.
                raise MissingFile(f"{path} is a link to a file that is not there; restore its target") from None
            file = "" if path == default else f" --file {shlex.quote(str(path))}"
            file += f" --key {shlex.quote(str(key))}" if key else ""
            create = self.command("revocations create" + file)
            raise MissingFile(f"{path}: no revocation list; create it with {create}") from None

    def initialize(self, *, dev=False):
        # Refusing existing directories also prevents accidentally rotating identities.
        self.path.mkdir(mode=0o700, parents=True, exist_ok=False)
        # Protect partially initialized workspaces before generating any secret.
        publish(self.path / ".gitignore", b"*\n!.gitignore\n")
        for directory in ("keys", "trust", "warrants"):
            (self.path / directory).mkdir(mode=0o700)
        config = deepcopy(DEFAULT_CONFIG)
        config["dev_roots"] = ["issuer"] if dev else []
        if dev:
            for identity in ("issuer", "agent", "approver"):
                keygen(self.path / "keys" / identity)
            publish(self.path / "trust/issuer.pub", (self.path / "keys/issuer.pub").read_bytes())
            update_revocations(self.path / "revocations.srl", self.signing_key("issuer"), create=True)
        write_yaml(self.path / "config.yaml", config)
        return config

    def key_path(self, value, *, private=False):
        suffix = ".key" if private else ".pub"
        if isinstance(value, str) and "/" not in value and "\\" not in value and not value.endswith(suffix):
            return self.path / "keys" / (name(value) + suffix)
        return Path(value).expanduser()

    def signing_key(self, value):
        return self._key(load_signing_key, self.key_path(value, private=True))

    def public_key(self, value):
        return self._key(load_public_key, self.key_path(value))

    def _key(self, load, path):
        try:
            return load(path)
        except FileNotFoundError:
            if path.parent != self.path / "keys":
                raise MissingFile(f"{path}: no such key file") from None
            if path.is_symlink():
                raise MissingFile(f"{path} is a link to a file that is not there; restore its target") from None
            other = path.with_suffix(".pub" if path.suffix == ".key" else ".key")
            if other.exists() or other.is_symlink():
                # key new refuses to overwrite the half that is there, a dangling link included.
                raise MissingFile(
                    f"{path.name} is missing from {path.parent} but {other.name} is there; "
                    f"restore {path.name} to keep this identity"
                ) from None
            raise MissingFile(
                f"no key named {path.stem} in {path.parent}; create it with {self.command('key new ' + path.stem)}"
            ) from None

    def trusted_roots(self):
        paths = sorted((self.path / "trust").glob("*.pub"))
        if not paths:
            add = self.command("trust add --file ISSUER.pub")
            raise DocumentError(f"{self.path}/trust: no trusted issuers; run {add}")
        return [load_public_key(path) for path in paths]

    def authorizer(self):
        from tenuo import Authorizer

        self.config
        authorizer = Authorizer(trusted_roots=self.trusted_roots())
        authorizer.set_clock_tolerance(0)
        authorizer.set_revocation_list(self.revocation_list())
        return authorizer

    def diagnostics(self):
        config = self.config
        checks = []
        try:
            authorizer = self.authorizer()
            checks.append({"status": "ok", "message": "Trust and signed revocation list verified"})
            del authorizer
        except Exception as exc:
            # Our own messages say what is missing and how to add it; anything else stays generic.
            message = "Trust or revocation list invalid; check trust/*.pub and revocations.srl"
            checks.append({"status": "error", "message": str(exc) if isinstance(exc, DocumentError) else message})
        if config["dev_roots"]:
            checks.append(
                {
                    "status": "warning",
                    "message": "Local development identities: keep issuer and approver keys out of the agent's reach",
                }
            )
        for identity in (config["issuer"], "approver"):
            path = self.key_path(identity, private=True)
            if os.access(path, os.R_OK):
                checks.append(
                    {
                        "status": "warning",
                        "message": f"This user can read {identity}.key; separate files under one user are not process isolation",
                    }
                )
        for path in sorted((self.path / "keys").glob("*.key")):
            if path.stat().st_mode & 0o077:
                checks.append({"status": "error", "message": f"Private key permissions too broad: chmod 600 {path}"})
            public = path.with_suffix(".pub")
            if public.exists():
                try:
                    if bytes(load_signing_key(path).public_key.to_bytes()) != bytes(load_public_key(public).to_bytes()):
                        raise ValueError
                except Exception:
                    checks.append({"status": "error", "message": f"Key pair {path.stem} is invalid or mismatched; restore its matching public key or create a new identity"})
        return checks

    def refuse_private_material(self, public_keys):
        """Refuse public inputs whose bytes are a private key of this workspace.

        A holder, approver or trust file is published in a signed artifact, so
        a seed copied or linked under a public name must not get that far.
        Keys this user cannot read are skipped: they cannot be compared.
        """
        from .files import check_public_material, load_signing_key

        public_keys = list(public_keys)
        for private in sorted((self.path / "keys").glob("*.key")):
            try:
                signer = load_signing_key(private)
            except (OSError, ValueError):
                continue
            check_public_material(signer, public_keys)

    def key_inventory(self):
        return [
            {"name": p.stem, "fingerprint": fingerprint(load_public_key(p))}
            for p in sorted((self.path / "keys").glob("*.pub"))
        ]
