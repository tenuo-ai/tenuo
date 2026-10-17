"""Optional framework factories; imports happen only for the selected adapter."""


def local_langchain_tool(tool, *, path=None, warrant, key="agent", **kwargs):
    from contextvars import ContextVar

    from tenuo.langchain import TenuoTool
    from .files import DocumentError
    from .runtime import LocalAuthority

    if {"bound_warrant", "trusted_roots", "warrant_chain"}.intersection(kwargs):
        raise DocumentError("a local tool loads its warrant, chain and trust from the workspace")
    authority = LocalAuthority(path=path, warrant=warrant, key=key)
    current = ContextVar("tenuo_local_langchain_snapshot")

    class LocalTool(TenuoTool):
        """TenuoTool whose warrant, key and trust are reloaded before each call."""

        def _enforcement_roots(self):
            return list(current.get().roots)

        def _check_authorization(self, arguments):
            with authority.scope() as snapshot:
                token = current.set(snapshot)
                try:
                    super()._check_authorization(arguments)
                finally:
                    current.reset(token)

        async def _acheck_authorization(self, arguments):
            with authority.scope() as snapshot:
                token = current.set(snapshot)
                try:
                    await super()._acheck_authorization(arguments)
                finally:
                    current.reset(token)

    return LocalTool(tool, **kwargs)
