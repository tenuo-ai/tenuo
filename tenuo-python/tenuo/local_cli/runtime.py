"""Read local authority before each protected call, without a signing service."""

from __future__ import annotations

import logging
import sys
import threading
from contextlib import contextmanager
from dataclasses import dataclass

from .files import DocumentError, publish, read_revocation_list
from .workspace import Workspace


@dataclass
class Snapshot:
    roots: list
    srl: object
    authorizer: object
    chain: list
    key: object


class LocalAuthority:
    """One explicit warrant file, independent public trust, and an agent key.

    The controller's and approver's private keys are never read here. A malformed
    configured file denies the current call rather than retaining old authority.
    """

    def __init__(self, *, path=None, warrant=None, key="agent"):
        from pathlib import Path

        self.workspace = Workspace(path)
        self.warrant = Path(warrant).expanduser() if warrant is not None else None
        self.key_name = key
        self._last_srl = None
        self._lock = threading.Lock()
        snapshot = self.snapshot()
        label = str(snapshot.chain[-1].id) if snapshot.chain else "inbound verification"
        dev = " (development identities)" if self.workspace.config["dev_roots"] else ""
        print(
            f"Tenuo: enforce · {label} · trusts {len(snapshot.roots)} root(s){dev} · revocations v{snapshot.srl.version}",
            file=sys.stderr,
        )

    def snapshot(self):
        from tenuo import Authorizer
        from .warrants import load_chain

        config = self.workspace.config
        if config["mode"] != "enforce":
            raise DocumentError("local file adapters currently require mode: enforce")
        with self._lock:
            roots = self.workspace.trusted_roots()
            candidate = read_revocation_list(self.workspace.path / "revocations.srl")
            authorizer = Authorizer(trusted_roots=roots)
            authorizer.set_clock_tolerance(0)
            authorizer.set_revocation_list(candidate)
            if self._last_srl is not None:
                # The cached issuer may have been rotated out. It is used only
                # to check the version floor, never as a live warrant root.
                floor = Authorizer(trusted_roots=[*roots, self._last_srl.issuer])
                floor.set_revocation_list(self._last_srl)
                floor.set_revocation_list(candidate)
            self._last_srl = candidate
        chain = load_chain(self.warrant) if self.warrant is not None else []
        if chain:
            authorizer.verify_chain(chain)
        key = self.workspace.signing_key(self.key_name) if self.key_name is not None else None
        if chain and (key is None or bytes(key.public_key.to_bytes()) != bytes(chain[-1].holder_key.to_bytes())):
            raise DocumentError("selected warrant does not match the configured agent key")
        return Snapshot(roots, candidate, authorizer, chain, key)

    @contextmanager
    def scope(self):
        """Bind freshly loaded authority for one call.

        The warrant, holder key, parent chain and runtime are set in the SDK's
        context, so an adapter's own enforcement path checks the call.
        """
        from tenuo import HolderIdentity, Runtime
        from tenuo.receipts import FileReceiptSink

        snapshot = self.snapshot()
        if snapshot.key is None:
            yield snapshot
            return
        runtime = Runtime(
            HolderIdentity(snapshot.key), trusted_roots=snapshot.roots, revocation_list=snapshot.srl, receipts="collect"
        )
        receipt_path = self.workspace.path / self.workspace.config["audit"]["receipts"]
        if not receipt_path.exists():
            try:
                publish(receipt_path, b"")
            except FileExistsError:
                pass
        sink = FileReceiptSink(receipt_path)
        try:
            if snapshot.chain:
                with runtime.session_scope(runtime.session_from_wire(snapshot.chain)):
                    yield snapshot
            else:
                with runtime.bind():
                    yield snapshot
        finally:
            receipts = runtime.drain_receipts()
            try:
                for receipt in receipts:
                    sink.handle(receipt)
            except Exception:
                # Never turn a completed effect into a retry because audit I/O
                # failed, or mask an original authorization/tool exception.
                logging.getLogger(__name__).warning("Local receipt persistence failed", exc_info=True)
            else:
                runtime.acknowledge_receipts(len(receipts))
