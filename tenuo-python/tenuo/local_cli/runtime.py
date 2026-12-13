"""Read local authority before each protected call, without a signing service."""

from __future__ import annotations

import logging
import sys
import threading
from contextlib import contextmanager
from dataclasses import dataclass

from .files import DocumentError, expand, publish
from .workspace import Workspace


@dataclass
class Snapshot:
    roots: list
    srl: object
    authorizer: object
    chain: list
    key: object
    # Why the selected warrant is not valid right now (revoked, expired, issuer
    # no longer trusted), when the caller asked for that instead of an exception.
    refusal: object = None
    # The Runtime this snapshot's call is bound to, once a scope has bound one.
    runtime: object = None


class LocalAuthority:
    """One explicit warrant file, independent public trust, and an agent key.

    The issuer's and approver's private keys are never read here. A malformed
    configured file denies the current call rather than retaining old authority.
    """

    def __init__(self, *, path=None, warrant=None, key="agent", defer_receipts=False):

        self.workspace = Workspace(path)
        self.warrant = expand(warrant) if warrant is not None else None
        self.key_name = key
        # When set, a call leaves its receipts pending and the caller writes
        # them with flush(), for instance from a worker thread.
        self.defer_receipts = defer_receipts
        # Runtimes that were replaced while they still held unwritten receipts.
        self._retired = []
        # Serialises receipt writing. It is separate from _lock so that a slow
        # write never holds up a call that is loading the workspace.
        self._writing = threading.Lock()
        self._last_srl = None
        self._lock = threading.Lock()
        # One Runtime per holder key and trust set, so this process's receipts
        # form one chain: the receipt signer links each receipt to the last.
        self._runtime = None
        self._runtime_for = None
        snapshot = self.snapshot()
        label = str(snapshot.chain[-1].id) if snapshot.chain else "inbound verification"
        dev = " (development identities)" if self.workspace.config["dev_roots"] else ""
        print(
            f"Tenuo: enforce · {label} · trusts {len(snapshot.roots)} root(s){dev} · revocations v{snapshot.srl.version}",
            file=sys.stderr,
        )

    def snapshot(self, *, raise_refusal=True):
        from tenuo import Authorizer
        from tenuo.exceptions import TenuoError
        from .warrants import load_chain

        self.workspace.config
        with self._lock:
            roots = self.workspace.trusted_roots()
            candidate = self.workspace.revocation_list()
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
        refusal = None
        if chain:
            try:
                authorizer.verify_chain(chain)
            except TenuoError as exc:
                if raise_refusal:
                    raise
                refusal = exc
        key = self.workspace.signing_key(self.key_name) if self.key_name is not None else None
        if chain and (key is None or bytes(key.public_key.to_bytes()) != bytes(chain[-1].holder_key.to_bytes())):
            raise DocumentError("selected warrant does not match the configured agent key")
        return Snapshot(roots, candidate, authorizer, chain, key, refusal)

    @contextmanager
    def scope(self, tool=None, arguments=None):
        """Bind freshly loaded authority for one call.

        The warrant, holder key, parent chain and runtime are set in the SDK's
        context, so an adapter's own enforcement path checks the call. The
        scope always enforces: an ambient observe mode or passthrough setting
        does not apply to a workspace-backed adapter.

        With ``tool`` and ``arguments``, a call refused here because the warrant
        is no longer valid leaves a receipt, as a call refused by the SDK does.
        """
        from dataclasses import replace

        from tenuo.config import EnforcementMode, _config_context, get_config

        token = _config_context.set(replace(get_config(), mode=EnforcementMode.ENFORCE, allow_passthrough=False))
        try:
            with self._bound(tool, arguments) as snapshot:
                yield snapshot
        finally:
            _config_context.reset(token)

    def record_refusal(self, snapshot, tool, arguments, error_type):
        """Sign a receipt for a call this adapter stopped before the SDK recorded one.

        Best effort, like every receipt: it never raises, so it cannot replace
        the refusal the caller is about to see. The receipt is written when the
        call's scope ends, or by the caller when the refusal came before it.
        """
        from types import SimpleNamespace

        if snapshot.key is None or not snapshot.chain:
            return None
        try:
            # The scope's own runtime, so the receipt is written when that scope ends
            # even if another call replaced the authority's runtime meanwhile. One is
            # selected here only for a refusal that comes before a scope is bound.
            runtime = snapshot.runtime or self._runtime_with(snapshot)
            runtime.collect_result(
                SimpleNamespace(
                    tool=tool,
                    allowed=False,
                    observed=False,
                    error_type=error_type,
                    presented_chain=list(snapshot.chain),
                    arguments=dict(arguments or {}),
                    authorizer=snapshot.authorizer,
                    request_id=None,
                    chain_result=None,
                    verified_pop=None,
                )
            )
            return runtime
        except Exception:
            logging.getLogger(__name__).warning("Could not record a refusal receipt for %r", tool, exc_info=True)
            return None

    def _runtime_with(self, snapshot):
        """This authority's Runtime, with the snapshot's revocations unless it already has newer ones."""
        from tenuo import HolderIdentity, Runtime

        identity = (bytes(snapshot.key.public_key.to_bytes()), tuple(bytes(r.to_bytes()) for r in snapshot.roots))
        with self._lock:
            if self._runtime_for != identity:
                class SerialRuntime(Runtime):
                    """Runtime whose receipt signing runs one call at a time.

                    Calls share it, and signing binds the call's authorizer, signs and
                    queues the receipt. Done together under one lock, a receipt always
                    carries its own call's revocation-list commitment and is queued
                    after the receipt it links to.
                    """

                    _signing = threading.Lock()

                    def collect_result(self, *args, **kwargs):
                        with self._signing:
                            return super().collect_result(*args, **kwargs)

                if self._runtime is not None and self._runtime.peek_receipts():
                    # Its unwritten receipts are still owed; keep it until they are written.
                    self._retired.append(self._runtime)
                self._runtime = SerialRuntime(
                    HolderIdentity(snapshot.key), trusted_roots=snapshot.roots, receipts="collect"
                )
                self._runtime_for = identity
            runtime = self._runtime
            installed = runtime.revocation_list
            # Calls overlap; one that read an older list must not replace a newer one.
            if installed is None or snapshot.srl.version >= installed.version:
                runtime.apply_revocation_list(snapshot.srl)
        return runtime

    def _persist(self, runtime):
        """Write pending receipts in order and acknowledge exactly those written.

        Best effort, as for every receipt sink: a failure here is logged and
        never raised, so it cannot stop an authorized call or hide its result.
        A receipt that could not be written stays in its Runtime's outbox and is
        retried with the next call; the ones before it are not written twice. A
        Runtime replaced after a trust or key change is drained first, so its
        receipts are neither lost nor written after newer ones.
        """
        from tenuo.receipts import deliver

        with self._writing:
            with self._lock:
                owed = [*self._retired, runtime]
            if not any(pending.peek_receipts() for pending in owed):
                return
            try:
                sink = self._sink()
            except OSError:
                logging.getLogger(__name__).warning(
                    "Local receipt file unavailable; receipts stay pending and are retried", exc_info=True
                )
                return
            for pending in owed:
                stored, complete = 0, True
                for receipt in pending.drain_receipts():
                    if not deliver(sink, receipt):
                        complete = False
                        break
                    stored += 1
                pending.acknowledge_receipts(stored)
                if not complete:
                    break
            with self._lock:
                self._retired = [old for old in self._retired if old.peek_receipts()]

    def _sink(self):
        from tenuo.receipts import FileReceiptSink

        receipt_path = self.workspace.path / self.workspace.config["audit"]["receipts"]
        if not receipt_path.exists():
            try:
                publish(receipt_path, b"")
            except FileExistsError:
                pass
        return FileReceiptSink(receipt_path)

    def flush(self):
        """Write receipts still pending. Safe to call from another thread."""
        with self._lock:
            runtime = self._runtime
        if runtime is not None:
            self._persist(runtime)

    @contextmanager
    def _bound(self, tool=None, arguments=None):
        snapshot = self.snapshot(raise_refusal=False)
        if snapshot.refusal is not None:
            # Revoked, expired or no longer trusted since the last call: refuse, and say so in the receipts.
            if tool is not None:
                runtime = self.record_refusal(snapshot, tool, arguments, getattr(snapshot.refusal, "error_code", None))
                if runtime is not None and not self.defer_receipts:
                    self._persist(runtime)
            raise snapshot.refusal
        if snapshot.key is None:
            yield snapshot
            return
        runtime = snapshot.runtime = self._runtime_with(snapshot)
        try:
            if snapshot.chain:
                with runtime.session_scope(runtime.session_from_wire(snapshot.chain)):
                    yield snapshot
            else:
                with runtime.bind():
                    yield snapshot
        finally:
            if not self.defer_receipts:
                self._persist(runtime)
