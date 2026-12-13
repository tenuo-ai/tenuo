"""
Warrant builders with fluent API support.

Provides two builders:
- WarrantBuilder: Create new root warrants (execution or issuer)
- AttenuationBuilder: Attenuate existing warrants with diff support

The Rust core handles all validation and cryptographic operations.
These Python wrappers add:
- Fluent API for better DX
- Receipt storage (keyed by warrant ID)
- Type hints and documentation
"""

from typing import Any, Dict, List, Optional, Union

from tenuo_core import (
    AttenuationBuilder as RustAttenuationBuilder,
)
from tenuo_core import (  # type: ignore[import-untyped]
    Clearance,
    PublicKey,
    SigningKey,
    Warrant,
)
from tenuo_core import (
    DelegationDiff as RustDelegationDiff,
)

from ._native_patch import patch_native


def _validate_extension(key: str, value: bytes) -> None:
    if not isinstance(key, str):
        raise TypeError("extension key must be str")
    if not isinstance(value, bytes):
        raise TypeError("extension value must be bytes")
    if key.startswith("tenuo."):
        from .exceptions import ValidationError

        raise ValidationError("tenuo.* extensions are reserved; use approval_gates() for approval gates")


class MintBuilder:
    """Fluent builder for creating new root warrants.

    Provides a Pythonic alternative to Warrant.issue() with method chaining.

    Example - Execution Warrant:
        warrant = (Warrant.mint_builder()
            .tools(["read_file", "write_file"])
            .constraint("path", Pattern("/data/*"))
            .constraint("max_size", Range(0, 1000000))
            .clearance(Clearance.System)
            .ttl(3600)
            .mint(keypair))

    Example - Issuer Warrant:
        issuer = (Warrant.mint_builder()
            .issuer()  # Switch to issuer mode
            .issuable_tools(["read_file", "write_file"])
            .clearance(Clearance.Privileged)
            .constraint_bound("path", Pattern("/data/*"))
            .max_issue_depth(3)
            .mint(keypair))

    Note:
        This builder is for creating NEW root warrants.
        To attenuate an existing warrant, use warrant.grant_builder().
    """

    def __init__(self):
        """Initialize a new warrant builder."""
        """Initialize a new warrant builder."""
        self._extensions: Dict[str, bytes] = {}
        self._capabilities: Dict[str, Dict[str, Any]] = {}
        # Legacy support/Implicit mode fields
        self._tools: Optional[Union[str, List[str]]] = None
        self._constraints: Dict[str, Any] = {}

        self._ttl_seconds: int = 3600  # Default 1 hour
        self._max_depth: Optional[int] = None
        self._holder: Optional[PublicKey] = None
        self._session_id: Optional[str] = None
        self._clearance: Optional[Clearance] = None

        # Issuer-specific fields
        self._is_issuer: bool = False
        self._issuable_tools: Optional[List[str]] = None
        self._constraint_bounds: Dict[str, Any] = {}
        self._max_issue_depth: Optional[int] = None

        # Multi-sig fields
        self._required_approvers: Optional[List[PublicKey]] = None
        self._min_approvals: Optional[int] = None

    def extension(self, key: str, value: bytes) -> "MintBuilder":
        """Set signed application metadata, using an ``<integration>.<name>`` key.

        Metadata never grants authority. ``tenuo.*`` keys are reserved; use
        :meth:`approval_gates` for approval gates. Repeated keys replace values.
        """
        _validate_extension(key, value)
        self._extensions[key] = value
        return self

    def issuer(self) -> "MintBuilder":
        """Switch to issuer warrant mode.

        Issuer warrants can delegate to other warrants but cannot
        execute tools directly.
        """
        self._is_issuer = True
        return self

    def tools(self, tools: Union[str, List[str]]) -> "MintBuilder":
        """Set the tools this warrant authorizes (execution warrants).

        Args:
            tools: Single tool name or list of tool names
        """
        self._tools = tools
        return self

    def tool(self, tool: str) -> "MintBuilder":
        """Add a single tool (accumulates).

        Args:
            tool: Tool name
        """
        if self._tools is None:
            self._tools = [tool]
        elif isinstance(self._tools, str):
            self._tools = [self._tools, tool]
        else:
            self._tools.append(tool)
        return self

    def constraint(self, field: str, value: Any) -> "MintBuilder":
        """Add a constraint (execution warrants).

        Args:
            field: Constraint field name (e.g., "path", "amount")
            value: Constraint value (Pattern, Range, Exact, etc.)
        """
        self._constraints[field] = value
        return self

    def constraints(self, constraints: Dict[str, Any]) -> "MintBuilder":
        """Set all constraints at once (execution warrants).

        Args:
            constraints: Dict mapping field names to constraint values
        """
        self._constraints = constraints
        return self

    def capability(self, tool: str, constraints: Optional[Dict[str, Any]] = None, **kwargs: Any) -> "MintBuilder":
        """Add a capability (tool + constraints).

        Args:
            tool: Tool name
            constraints: Dict of constraints (optional if using kwargs)
            **kwargs: Constraints as keyword arguments

        Examples:
            # Using kwargs (preferred)
            .capability("read_file", path=Pattern("/data/*"))

            # Using dict
            .capability("read_file", {"path": Pattern("/data/*")})
        """
        if constraints is not None and kwargs:
            raise ValueError("Cannot specify both constraints dict and keyword arguments")
        self._capabilities[tool] = constraints if constraints is not None else kwargs
        return self

    def ttl(self, seconds: int) -> "MintBuilder":
        """Set time-to-live in seconds.

        Args:
            seconds: TTL in seconds (default: 3600)
        """
        self._ttl_seconds = seconds
        return self

    def max_depth(self, depth: int) -> "MintBuilder":
        """Set the root warrant's delegation ceiling (0 makes it terminal).

        This is distinct from an issuer warrant's maximum issuance depth.
        The native builder validates the protocol limit when minting.
        """
        if isinstance(depth, bool) or not isinstance(depth, int) or depth < 0:
            raise ValueError("max_depth must be a non-negative integer")
        self._max_depth = depth
        return self

    def holder(self, public_key: PublicKey) -> "MintBuilder":
        """Set the authorized holder's public key.

        If not set, defaults to the issuer (self-signed).

        Args:
            public_key: The holder's public key
        """
        self._holder = public_key
        return self

    def session_id(self, session_id: str) -> "MintBuilder":
        """Set an optional session identifier.

        Args:
            session_id: Session ID for tracking
        """
        self._session_id = session_id
        return self

    def clearance(self, level: Clearance) -> "MintBuilder":
        """Set the clearance level.

        Args:
            level: Clearance enum value
        """
        self._clearance = level
        return self

    # =========================================================================
    # Issuer-specific methods
    # =========================================================================

    def issuable_tools(self, tools: List[str]) -> "MintBuilder":
        """Set tools this issuer can delegate (issuer warrants only).

        Args:
            tools: List of tool names that can be issued
        """
        self._is_issuer = True
        self._issuable_tools = tools
        return self

    def constraint_bound(self, field: str, value: Any) -> "MintBuilder":
        """Add a constraint bound (issuer warrants only).

        Constraint bounds limit what constraints child warrants can have.

        Args:
            field: Constraint field name
            value: Maximum bound for this constraint
        """
        self._constraint_bounds[field] = value
        return self

    def constraint_bounds(self, bounds: Dict[str, Any]) -> "MintBuilder":
        """Set all constraint bounds at once (issuer warrants only).

        Args:
            bounds: Dict mapping field names to constraint bounds
        """
        self._constraint_bounds = bounds
        return self

    def max_issue_depth(self, depth: int) -> "MintBuilder":
        """Set maximum delegation depth (issuer warrants only).

        Args:
            depth: Maximum depth of delegation chain
        """
        self._max_issue_depth = depth
        return self

    # =========================================================================
    # Multi-sig methods
    # =========================================================================

    def required_approvers(self, approvers: List[PublicKey]) -> "MintBuilder":
        """Set required approvers for multi-sig warrants.

        When set, this warrant requires cryptographic approvals from the
        specified keys before authorization succeeds.

        Args:
            approvers: List of approver public keys
        """
        self._required_approvers = approvers
        return self

    def min_approvals(self, count: int) -> "MintBuilder":
        """Set minimum number of approvals required.

        If not set but required_approvers is set, defaults to len(required_approvers).

        Args:
            count: Minimum number of approvals needed
        """
        self._min_approvals = count
        return self

    def approval_gates(self, approval_gate_map: Dict[str, Any]) -> "MintBuilder":
        """Add approval gates to the warrant.

        Keys are tool names. Values are ``None`` (whole-tool gate), a dict of
        per-argument gate specifications, or
        ``{"args": None | {...}, "message": "..."}`` for an optional display
        message (copied onto approval errors; not part of ``request_hash``).
        """
        self._approval_gates = approval_gate_map
        return self

    # =========================================================================
    # Build methods
    # =========================================================================

    def mint(self, key: SigningKey) -> Warrant:
        """Build and sign the warrant.

        Args:
            key: The signing key to sign the warrant

        Returns:
            The newly created Warrant

        Raises:
            ValidationError: If required fields are missing
            TenuoError: If warrant creation fails
        """
        if self._is_issuer:
            return self._issue_issuer(key)
        else:
            return self._issue_execution(key)

    def _issue_execution(self, key: SigningKey) -> Warrant:
        """Issue an execution warrant."""
        # Convert legacy tools/constraints to capabilities
        capabilities = self._capabilities.copy()

        if self._tools:
            tools_list = [self._tools] if isinstance(self._tools, str) else self._tools
            for t in tools_list:
                # If tool not already in capabilities (or merge?), overwrite/set default constraints
                if t not in capabilities:
                    capabilities[t] = self._constraints.copy()

        if not capabilities:
            from .exceptions import ValidationError

            raise ValidationError("capabilities (or tools) are required for execution warrants")

        return Warrant.issue(
            keypair=key,
            capabilities=capabilities,
            ttl_seconds=self._ttl_seconds,
            max_depth=self._max_depth,
            holder=self._holder,
            session_id=self._session_id,
            clearance=self._clearance,
            required_approvers=self._required_approvers,
            min_approvals=self._min_approvals,
            approval_gates=getattr(self, "_approval_gates", None),
            extensions=self._extensions,
        )

    def _issue_issuer(self, key: SigningKey) -> Warrant:
        """Issue an issuer warrant."""
        if self._issuable_tools is None:
            from .exceptions import ValidationError

            raise ValidationError("issuable_tools are required for issuer warrants")

        return Warrant.issue_issuer(
            issuable_tools=self._issuable_tools,
            keypair=key,
            constraint_bounds=self._constraint_bounds if self._constraint_bounds else None,
            max_issue_depth=self._max_issue_depth,
            ttl_seconds=self._ttl_seconds,
            max_depth=self._max_depth,
            holder=self._holder,
            session_id=self._session_id,
            clearance=self._clearance,
            required_approvers=self._required_approvers,
            min_approvals=self._min_approvals,
            approval_gates=getattr(self, "_approval_gates", None),
            extensions=self._extensions,
        )

    def preview(self) -> Dict[str, Any]:
        """Preview the warrant configuration before building.

        Returns:
            Dict with all configured values
        """
        if self._is_issuer:
            return {
                "type": "issuer",
                "issuable_tools": self._issuable_tools,
                "clearance": self._clearance,
                "constraint_bounds": self._constraint_bounds,
                "max_issue_depth": self._max_issue_depth,
                "ttl_seconds": self._ttl_seconds,
                "max_depth": self._max_depth,
                "holder": self._holder,
                "session_id": self._session_id,
                "extensions": dict(self._extensions),
            }
        else:
            return {
                "type": "execution",
                "tools": self._tools,
                "constraints": self._constraints,
                "ttl_seconds": self._ttl_seconds,
                "max_depth": self._max_depth,
                "holder": self._holder,
                "session_id": self._session_id,
                "extensions": dict(self._extensions),
                "clearance": self._clearance,
            }


# Add builder() class method to Warrant
def _mint_builder_impl() -> "MintBuilder":
    """Create a fluent builder for minting new warrants.

    Example:
        warrant = (Warrant.mint_builder()
            .tools(["read_file"])
            .constraint("path", Pattern("/data/*"))
            .ttl(3600)
            .mint(keypair))

    Returns:
        MintBuilder instance
    """
    return MintBuilder()


def _add_builder_to_warrant():
    """Add the mint_builder() class method to Warrant."""
    # Only add if not already present. Use staticmethod since we don't need cls.
    patch_native(Warrant, "mint_builder", staticmethod(_mint_builder_impl), if_missing=True)


# Initialize on module load
_add_builder_to_warrant()


class GrantBuilder:
    """Builder for attenuating warrants with diff support.

    This wraps the Rust AttenuationBuilder and provides:
    - diff() - Human-readable diff preview (from Rust)
    - diff_structured() - Structured diff for programmatic use (from Rust)
    - delegate() - Creates child warrant with attached receipt

    All setter methods use a dual-purpose pattern:
    - Called with argument: sets value, returns self for chaining
    - Called without argument: returns current value (getter)

    Example:
        child = (parent.attenuate()
            .capability("read", {"path": Pattern("/data/*")})
            .holder(worker_kp.public_key)
            .ttl(300)
            .grant(keypair))

        # Reading configured values
        print(builder.holder())   # Returns configured holder or None
        print(builder.ttl())      # Returns configured TTL or None
    """

    # Sentinel for detecting "no argument passed"
    _NOT_SET = object()

    def __init__(
        self,
        parent: Warrant,
        _rust_builder: Optional[RustAttenuationBuilder] = None,
    ):
        """Initialize builder with parent warrant.

        Args:
            parent: The parent warrant to attenuate
            _rust_builder: Internal - Rust builder if already created
        """
        self._parent = parent
        # Use provided Rust builder or create new one
        if _rust_builder is not None:
            self._rust_builder = _rust_builder
        else:
            # Get Rust builder directly from warrant (bypass Python wrapper)
            from .warrant_ext import _original_attenuate_builder

            self._rust_builder = _original_attenuate_builder(parent)

    def parent(self) -> Warrant:
        """Get the parent warrant."""
        return self._parent

    def ttl(self, seconds: Any = _NOT_SET) -> Union["GrantBuilder", Optional[int]]:
        """Get or set TTL in seconds.

        Args:
            seconds: TTL in seconds (omit to get current value)

        Returns:
            Self for chaining (if setting), or current TTL (if getting)
        """
        if seconds is self._NOT_SET:
            return self._rust_builder.ttl_seconds
        self._rust_builder.with_ttl(seconds)
        return self

    def _ttl_capped_to_parent(self, seconds: int) -> "GrantBuilder":
        """Set TTL with atomic parent-expiry clamping in the Rust core."""
        self._rust_builder.with_ttl_capped_to_parent(seconds)
        return self

    def holder(self, public_key: Any = _NOT_SET) -> Union["GrantBuilder", Optional[PublicKey]]:
        """Get or set the authorized holder.

        Args:
            public_key: The holder's public key (omit to get current value)

        Returns:
            Self for chaining (if setting), or current holder (if getting)
        """
        if public_key is self._NOT_SET:
            return self._rust_builder.holder
        self._rust_builder.with_holder(public_key)
        return self

    def clearance(self, level: Any = _NOT_SET) -> Union["GrantBuilder", Optional[Clearance]]:
        """Get or set clearance level.

        Args:
            level: Clearance value (omit to get current value)

        Returns:
            Self for chaining (if setting), or current clearance level (if getting)
        """
        if level is self._NOT_SET:
            return self._rust_builder.clearance
        self._rust_builder.with_clearance(level)
        return self

    def intent(self, text: Any = _NOT_SET) -> Union["GrantBuilder", Optional[str]]:
        """Get or set human-readable intent for this delegation.

        Args:
            text: Intent description (omit to get current value)

        Returns:
            Self for chaining (if setting), or current intent (if getting)
        """
        if text is self._NOT_SET:
            return self._rust_builder.intent
        self._rust_builder.with_intent(text)
        return self

    @property
    def capabilities(self) -> Dict[str, Dict[str, Any]]:
        """Get the configured capabilities as a dict (read-only)."""
        return self._rust_builder.capabilities

    def capability(self, tool: str, constraints: Optional[Dict[str, Any]] = None, **kwargs: Any) -> "GrantBuilder":
        """Add a capability (tool + constraints).

        **POLA**: You must explicitly add each capability you want. Only tools
        specified via this method will be in the child warrant.

        Args:
            tool: Tool name
            constraints: Dict of field -> constraint mappings (optional if using kwargs)
            **kwargs: Constraints as keyword arguments

        Returns:
            Self for chaining

        Examples:
            # Using kwargs (preferred)
            .capability("read_file", path=Pattern("/data/*"))

            # Using dict
            .capability("read_file", {"path": Pattern("/data/*")})
        """
        if constraints is not None and kwargs:
            raise ValueError("Cannot specify both constraints dict and keyword arguments")
        self._rust_builder.with_capability(tool, constraints if constraints is not None else kwargs)
        return self

    def inherit_all(self) -> "GrantBuilder":
        """Inherit all capabilities from the parent warrant.

        This is an **explicit opt-in** to full inheritance. Use this when you
        want to start with all parent capabilities and then narrow specific ones.

        Without this, the builder follows POLA (Principle of Least Authority)
        and starts with NO capabilities.

        Example:
            # Keep all parent capabilities but reduce TTL
            child = (parent.attenuate()
                .inherit_all()
                .ttl(300)
                .grant(kp))
        """
        self._rust_builder.inherit_all()
        return self

    def tool(self, name: str) -> "GrantBuilder":
        """Add one tool, inheriting its parent constraints.

        The specified tool must be in the parent warrant's tools.
        Previously selected capabilities are preserved, including a narrower
        ``capability()`` for the same tool: ``tool()`` never widens a
        selection. Use ``capability()`` when you need to narrow the inherited
        constraints.

        After ``inherit_all()`` every parent tool is already selected, so this
        call raises ``ValidationError`` instead of silently keeping them all;
        use ``retain_tool()`` / ``retain_tools()`` to narrow that selection.

        Execution warrants only. For ISSUER warrants use ``issuable_tool()``.

        Args:
            name: The tool name to add

        Returns:
            Self for method chaining

        Example:
            # Parent has ["read_file", "send_email", "query_db"]
            child = (parent.attenuate()
                .tool("read_file")  # Select read_file with parent constraints
                .holder(worker_key)
                .grant(kp))
        """
        self._rust_builder.with_tool(name)
        return self

    def tools(self, names: List[str]) -> "GrantBuilder":
        """Add tools, inheriting each tool's parent constraints.

        The specified tools must all be in the parent warrant's tools; one
        missing name adds nothing. Previously selected capabilities are
        preserved and never widened. After ``inherit_all()`` this raises
        ``ValidationError``; use ``retain_tools()`` to narrow that selection.

        Execution warrants only. For ISSUER warrants use ``issuable_tools()``.

        Args:
            names: List of tool names to add

        Returns:
            Self for method chaining
        """
        self._rust_builder.with_tools(names)
        return self

    def retain_tool(self, name: str) -> "GrantBuilder":
        """Keep only one capability from the current builder selection.

        This is useful after ``inherit_all()``. Unlike ``tool()``, it does not
        add a capability that has not already been selected.
        """
        self._rust_builder.retain_tool(name)
        return self

    def retain_tools(self, names: List[str]) -> "GrantBuilder":
        """Keep only the named capabilities from the current selection.

        This is useful after ``inherit_all()``. Unlike ``tools()``, it does not
        add capabilities that have not already been selected.
        """
        self._rust_builder.retain_tools(names)
        return self

    def issuable_tool(self, name: str) -> "GrantBuilder":
        """Set a single issuable tool (for ISSUER warrants only).

        For EXECUTION warrants, use tool() instead.
        """
        self._rust_builder.with_issuable_tool(name)
        return self

    def issuable_tools(self, names: List[str]) -> "GrantBuilder":
        """Set issuable tools (for ISSUER warrants only).

        For EXECUTION warrants, use tools() instead.
        """
        self._rust_builder.with_issuable_tools(names)
        return self

    def drop_tools(self, names: List[str]) -> "GrantBuilder":
        """Drop tools from issuable_tools (for issuer warrants only)."""
        self._rust_builder.drop_tools(names)
        return self

    def terminal(self) -> "GrantBuilder":
        """Make this warrant terminal (cannot be delegated further)."""
        self._rust_builder.terminal()
        return self

    def add_approvers(self, approvers: List[PublicKey]) -> "GrantBuilder":
        """Add approvers to the inherited set; duplicates have no effect.

        The Rust builder checks threshold monotonicity when granting.
        """
        self._rust_builder.add_approvers(approvers)
        return self

    def raise_min_approvals(self, count: int) -> "GrantBuilder":
        """Raise the approval threshold; a smaller count cannot lower it."""
        self._rust_builder.raise_min_approvals(count)
        return self

    def extension(self, key: str, value: bytes) -> "GrantBuilder":
        """Set metadata signed by this child's issuer, never additional authority.

        Use ``<integration>.<name>`` keys; ``tenuo.*`` is reserved. Custom parent
        metadata is not inherited automatically. Repeated keys replace values.
        """
        _validate_extension(key, value)
        self._rust_builder.with_extension(key, value)
        return self

    def approval_gates(self, approval_gate_map: Dict[str, Any]) -> "GrantBuilder":
        """Add or merge approval gates into the attenuated warrant.

        Keys are tool names. Values are ``None`` (whole-tool gate), a dict of
        per-argument gate specifications, or
        ``{"args": None | {...}, "message": "..."}``. Gates merge with any
        inherited from the parent. Display ``message`` is not a security
        property: child text wins when set, otherwise the parent text is kept.
        """
        self._rust_builder.with_approval_gates(approval_gate_map)
        return self

    # =========================================================================
    # Diff and build methods
    # =========================================================================

    def diff(self) -> str:
        """Get human-readable diff preview.

        This calls the Rust diff computation.
        """
        return self._rust_builder.diff()

    def diff_structured(self) -> RustDelegationDiff:
        """Get structured diff for programmatic use.

        Returns the Rust DelegationDiff type with full functionality:
        - to_json() - JSON serialization
        - to_human() - Human-readable output
        - to_siem_json() - SIEM-compatible JSON
        """
        return self._rust_builder.diff_structured()

    def grant(self, key: SigningKey) -> Warrant:
        """Create the attenuated child warrant.

        The signing key must belong to the holder of the parent warrant (the delegator).
        This enforces the delegation authority rule: you can only delegate what you hold.

        Args:
            key: The signing key of the parent warrant's holder

        Returns:
            The newly created child warrant with attached receipt

        Raises:
            DelegationAuthorityError: If key doesn't match parent's holder
        """
        # Use Rust's delegate_with_receipt for atomic creation
        child, receipt = self._rust_builder.delegate_with_receipt(key)

        # Store receipt in module-level dict (Rust objects don't allow Python attributes)
        from .warrant_ext import _delegation_receipts

        _delegation_receipts[child.id] = receipt

        return child

    def grant_with_receipt(self, key: SigningKey) -> tuple:
        """Create the attenuated child warrant and return both warrant and receipt.

        The signing key must belong to the holder of the parent warrant.

        Args:
            key: The signing key of the parent warrant's holder

        Returns:
            Tuple of (child_warrant, delegation_receipt)

        Raises:
            DelegationAuthorityError: If key doesn't match parent's holder
        """
        child, receipt = self._rust_builder.delegate_with_receipt(key)

        # Also store receipt for later access via child.delegation_receipt
        from .warrant_ext import _delegation_receipts

        _delegation_receipts[child.id] = receipt

        return child, receipt

    # =========================================================================
    # Legacy property aliases (for backward compatibility with tests)
    # =========================================================================

    @property
    def ttl_seconds(self) -> Optional[int]:
        """Deprecated: Use ttl() instead."""
        return self.ttl()  # type: ignore[return-value]


def wrap_rust_builder(rust_builder: RustAttenuationBuilder) -> GrantBuilder:
    """Wrap a Rust AttenuationBuilder in Python AttenuationBuilder.

    This is used when getting a builder from Warrant.grant_builder().
    """
    parent = rust_builder.parent
    return GrantBuilder(parent, _rust_builder=rust_builder)


class IssuanceBuilder:
    """Builder for issuing execution warrants from issuer warrants.

    This wraps the Rust IssuanceBuilder and provides dual-purpose methods:
    - Called with argument: sets value, returns self for chaining
    - Called without argument: returns current value (getter)

    Example:
        exec_warrant = (issuer_warrant.issue_execution()
            .tool("read_file")
            .capability("read_file", {"path": Pattern("/data/*")})
            .holder(worker_kp.public_key)
            .ttl(300)
            .build(issuer_kp))

        # Reading configured values
        print(builder.holder())   # Returns configured holder or None
        print(builder.ttl())      # Returns configured TTL or None
    """

    # Sentinel for detecting "no argument passed"
    _NOT_SET = object()

    def __init__(self, rust_builder):
        """Initialize builder with Rust IssuanceBuilder.

        Args:
            rust_builder: The Rust IssuanceBuilder from issue_execution()
        """
        self._rust_builder = rust_builder

    @property
    def issuer(self) -> Warrant:
        """Get the issuer warrant."""
        return self._rust_builder.issuer

    def ttl(self, seconds: Any = _NOT_SET) -> Union["IssuanceBuilder", Optional[int]]:
        """Get or set TTL in seconds.

        Args:
            seconds: TTL in seconds (omit to get current value)

        Returns:
            Self for chaining (if setting), or current TTL (if getting)
        """
        if seconds is self._NOT_SET:
            return self._rust_builder.ttl_seconds
        self._rust_builder.with_ttl(seconds)
        return self

    def holder(self, public_key: Any = _NOT_SET) -> Union["IssuanceBuilder", Optional[PublicKey]]:
        """Get or set the authorized holder.

        Args:
            public_key: The holder's public key (omit to get current value)

        Returns:
            Self for chaining (if setting), or current holder (if getting)
        """
        if public_key is self._NOT_SET:
            return self._rust_builder.holder
        self._rust_builder.with_holder(public_key)
        return self

    def clearance(self, level: Any = _NOT_SET) -> Union["IssuanceBuilder", Optional[Clearance]]:
        """Get or set clearance level.

        Args:
            level: Clearance level (omit to get current value)

        Returns:
            Self for chaining (if setting), or current clearance level (if getting)
        """
        if level is self._NOT_SET:
            return self._rust_builder.clearance
        self._rust_builder.with_clearance(level)
        return self

    def intent(self, value: Any = _NOT_SET) -> Union["IssuanceBuilder", Optional[str]]:
        """Get or set intent/purpose.

        Args:
            value: Intent string (omit to get current value)

        Returns:
            Self for chaining (if setting), or current intent (if getting)
        """
        if value is self._NOT_SET:
            return self._rust_builder.intent
        self._rust_builder.with_intent(value)
        return self

    def tool(self, name: str) -> "IssuanceBuilder":
        """Add a single tool with empty constraints.

        Args:
            name: Tool name to add

        Returns:
            Self for chaining
        """
        self._rust_builder.with_tool(name)
        return self

    def tools(self, names: List[str]) -> "IssuanceBuilder":
        """Get configured tools or set multiple tools.

        When called without arguments, returns list of configured tools.
        When called with names, adds all specified tools.

        Args:
            names: List of tool names to add

        Returns:
            Self for chaining (if setting), or list of tools (if getting)
        """
        for name in names:
            self._rust_builder.with_tool(name)
        return self

    @property
    def configured_tools(self) -> Optional[List[str]]:
        """Get configured tools list."""
        return self._rust_builder.tools

    def capability(self, tool: str, constraints: Optional[Dict[str, Any]] = None, **kwargs: Any) -> "IssuanceBuilder":
        """Add a capability (tool + constraints).

        Args:
            tool: Tool name
            constraints: Dict of field->constraint mappings (optional if using kwargs)
            **kwargs: Constraints as keyword arguments

        Returns:
            Self for chaining

        Examples:
            # Using kwargs (preferred)
            .capability("read_file", path=Pattern("/data/*"))

            # Using dict
            .capability("read_file", {"path": Pattern("/data/*")})
        """
        if constraints is not None and kwargs:
            raise ValueError("Cannot specify both constraints dict and keyword arguments")
        self._rust_builder.with_capability(tool, constraints if constraints is not None else kwargs)
        return self

    def max_depth(self, depth: int) -> "IssuanceBuilder":
        """Set maximum delegation depth.

        Args:
            depth: Maximum delegation depth

        Returns:
            Self for chaining
        """
        self._rust_builder.with_max_depth(depth)
        return self

    def session_id(self, value: str) -> "IssuanceBuilder":
        """Set session ID.

        Args:
            value: Session ID string

        Returns:
            Self for chaining
        """
        self._rust_builder.with_session_id(value)
        return self

    def agent_id(self, value: str) -> "IssuanceBuilder":
        """Set agent ID.

        Args:
            value: Agent ID string

        Returns:
            Self for chaining
        """
        self._rust_builder.with_agent_id(value)
        return self

    def required_approvers(self, approvers: List[PublicKey]) -> "IssuanceBuilder":
        """Set required approvers.

        Args:
            approvers: List of approver public keys

        Returns:
            Self for chaining
        """
        self._rust_builder.with_required_approvers(approvers)
        return self

    def min_approvals(self, count: int) -> "IssuanceBuilder":
        """Set minimum approvals required.

        Args:
            count: Minimum number of approvals

        Returns:
            Self for chaining
        """
        self._rust_builder.with_min_approvals(count)
        return self

    def terminal(self) -> "IssuanceBuilder":
        """Make warrant terminal (cannot delegate further).

        Returns:
            Self for chaining
        """
        self._rust_builder.terminal()
        return self

    def approval_gates(self, approval_gate_map: Dict[str, Any]) -> "IssuanceBuilder":
        """Add or merge approval gates into the issued execution warrant.

        Keys are tool names. Values are ``None`` (whole-tool gate), a dict of
        per-argument gate specifications, or
        ``{"args": None | {...}, "message": "..."}``. Gates merge with any
        inherited from the issuer warrant.
        """
        self._rust_builder.with_approval_gates(approval_gate_map)
        return self

    def build(self, key: SigningKey) -> Warrant:
        """Build and sign the execution warrant.

        The signing key must belong to the holder of the issuer warrant.

        Args:
            key: The signing key of the issuer warrant's holder

        Returns:
            The newly created execution warrant
        """
        return self._rust_builder.build(key)

    def issue(self, key: SigningKey) -> Warrant:
        """Issue the execution warrant (alias for build).

        Semantically preferred name when issuing execution warrants from an issuer warrant.

        Args:
            key: The signing key of the issuer warrant's holder

        Returns:
            The newly created execution warrant
        """
        return self.build(key)


def wrap_rust_issuance_builder(rust_builder) -> IssuanceBuilder:
    """Wrap a Rust IssuanceBuilder in Python IssuanceBuilder.

    This is used when getting a builder from Warrant.issue_execution().
    """
    return IssuanceBuilder(rust_builder)
