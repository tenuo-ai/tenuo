# Tenuo Protocol Specification

**Version:** 1.0  
**Status:** Normative  
**Date:** 2026-01-01  

**Documentation Revision:** 6 (2026-12-07)

**Authors:** Niki Aimable Niyikiza

**Related Documents:**
- [wire-format-v1.md](wire-format-v1.md) - Wire Format Specification (CBOR encoding, field IDs)
- [test-vectors.md](test-vectors.md) - Byte-exact test vectors for validation

---

## Revision History

- **Rev 6** (2026-12-07): Assigned post-quantum signature algorithm wire IDs for NIST FIPS 204 ML-DSA (`3` = `ML-DSA-44`, `4` = `ML-DSA-65`, `5` = `ML-DSA-87`) and reserved ranges for FN-DSA (`6–7`) and PQ/traditional composites (`8–15`) in §13. Updated §7 PoP verification to dispatch on the holder's permitted algorithm, clarified empty native context (`ctx = b""`) for context-capable algorithms in §8.5, added verifier algorithm allowlist and mixed-algorithm chain rules in §13.2, and updated §12.1 and §13 quantum threat guidance. No existing Ed25519 wire bytes changed.
- **Rev 5** (2026-11-29): Aligned with the reference implementation at v0.3.9. Corrected the proof-of-possession signed message and warrant ID form (§7), the revocation list fields and signed messages (§11), the constraint value shapes and examples (§2, §3), and the expiry boundary (§6, §10). Added the `*` tool entry (§2.3.2), warrant type transitions and approval rules for delegation (§4.7, §4.8), the complete link checks in the chain verification algorithm (§5.2), argument matching (§6.1) and approval gates (§6.2). Stated the 90-day lifetime limit as a rule for issuers (§4.4, §9). Recorded changes made since Rev 4 without an entry: the Shlex constraint (2026-03-11), approval gate evaluation in §6 (2026-07-01) and the behaviour of an empty `trusted_roots` in §12.4 (2026-10-10). No wire bytes changed.
- **Rev 4** (2026-03-06): Clarified `pop_failed` error description to "outside replay window".
- **Rev 3** (2026-01-21): Verification and enforcement. Confirmed normative invariants (I1-I6) against codebase and test vectors.
- **Rev 2** (2026-01-10): Reconciled with v1.0 wire format.
- **Rev 1** (2026-01-01): Initial release.

---

## Abstract

Tenuo is a capability-based authorization protocol for AI agent systems. It enables secure delegation of authority through cryptographically signed tokens called *warrants*, ensuring that compromised or misbehaving agents cannot exceed their granted permissions. Warrants support *attenuation* (authority can only shrink, never expand) and *proof-of-possession* (stolen tokens are useless without the holder's private key).

> **Normative Precedence:** In case of conflict between this document and [wire-format-v1.md](wire-format-v1.md), the wire format specification is authoritative for encoding details.

---

## Terminology

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in [RFC 2119].

| Term | Definition |
|------|------------|
| **Warrant** | A signed capability token granting specific permissions to a holder |
| **Issuer** | The entity whose signature authorizes a warrant |
| **Holder** | The entity authorized to use a warrant (bound via public key) |
| **Verifier** | The entity validating the warrant chain and PoP (e.g., the Authorizer) |
| **Attenuation** | The process of creating a child warrant with reduced authority |
| **Delegation** | Granting authority to another entity via attenuation |
| **Proof-of-Possession (PoP)** | Cryptographic proof that the presenter controls the holder's private key |
| **Constraint** | A restriction on argument values (e.g., `Pattern("/data/*.pdf")`) |
| **Clearance** | A monotonic trust level (0-255) used to enforce provenance requirements |
| **Terminal** | A warrant state where `depth >= max_depth`, prohibiting further delegation |
| **Envelope** | The outer CBOR structure containing the payload and signature |
| **WarrantStack** | An ordered array of warrants from root to leaf for chain verification |
| **Control Plane** | The trusted root authority that issues initial warrants |
| **Trusted Root** | A public key the verifier trusts as a chain anchor |

---

## 1. Threat Model

### 1.1 Protected Threats

| Threat | Mitigation |
|--------|------------|
| **Prompt injection** | Warrants constrain what tools/args are allowed regardless of agent intent |
| **Stolen warrant** | Proof-of-Possession requires holder's private key |
| **Privilege escalation** | Attenuation ensures child ⊆ parent authority |
| **Confused deputy** | PoP binds (warrant, tool, args) tuple to specific invocation |
| **Replay attack** | Time-windowed PoP signatures (~2 min validity) |
| **Chain forgery** | Cryptographic signatures at every delegation link |
| **Unbounded delegation** | MAX_DELEGATION_DEPTH (64) enforced |

### 1.2 Out of Scope

| Threat | Reason |
|--------|--------|
| **Key compromise** | Tenuo assumes holder keys are secure; revocation is optional |
| **Denial of service** | Rate limiting is application-layer concern |
| **Side channels** | Tenuo is a protocol, not an implementation |
| **Malicious Control Plane** | Root of trust; if compromised, all warrants are suspect |

### 1.3 Trust Assumptions

1. The Control Plane is trusted and issues only valid warrants
2. Cryptographic primitives (configured signature algorithms per §13, SHA-256) are secure
3. Clocks are synchronized within ±30 seconds
4. Private keys are protected by their holders

### 1.4 Invariants Summary

The protocol enforces six invariants during chain verification and authorization:

| ID | Name | Rule |
|----|------|------|
| I1 | Delegation Authority | `child.issuer == parent.holder` |
| I2 | Depth Monotonicity | `child.depth == parent.depth + 1` |
| I3 | TTL Monotonicity | `child.expires_at ≤ parent.expires_at` |
| I4 | Capability Monotonicity | `child.capabilities ⊆ parent.capabilities` |
| I5 | Cryptographic Linkage | `child.parent_hash == SHA256(parent.payload_bytes)` |
| I6 | Proof-of-Possession | PoP signature verifies under `warrant.holder` |

---

## 2. Warrant Model

### 2.1 Structure

A warrant is a signed envelope containing a payload:

```
SignedWarrant {
    envelope_version: u8,       // Currently 1
    payload: bytes,             // CBOR-encoded WarrantPayload
    signature: Signature,       // Over b"tenuo-warrant-v1" || envelope_version || payload
}
```

### 2.2 Warrant Types

| Type | Purpose | Use Case |
|------|---------|----------|
| **Execution** | Invoke specific tools with constraints | Worker agents |
| **Issuer** | Grant execution warrants to others | Orchestrators, planners |

### 2.3 Fields

#### 2.3.1 Common Fields

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `version` | u8 | Yes | Payload version (currently 1) |
| `id` | bytes[16] | Yes | UUIDv7 warrant identifier |
| `warrant_type` | u8 | Yes | 0 = Execution, 1 = Issuer |
| `holder` | PublicKey | Yes | Authorized user of this warrant |
| `issuer` | PublicKey | Yes | Signer of this warrant |
| `issued_at` | u64 | Yes | Unix timestamp (seconds) |
| `expires_at` | u64 | Yes | Unix timestamp (seconds) |
| `depth` | u32 | Yes | Current delegation depth (0 = root) |
| `max_depth` | u8 | Yes | Maximum allowed depth (ceiling) |
| `parent_hash` | bytes[32] | No | SHA-256 of parent's payload_bytes (null for root) |
| `clearance` | u8 | No | Privilege level (higher = more access) |
| `required_approvers` | array\<PublicKey\> | No | Keys that may approve a call selected by an approval gate (§6.2) |
| `min_approvals` | u32 | No | Threshold (default: all required_approvers) |
| `extensions` | map | No | Extension map. Keys under `tenuo.` are reserved (wire-format-v1.md §8) |

> **Note:** Approvals are single-layer signatures. Unlike warrants, approvers cannot delegate their approval authority to sub-approvers. Each approval MUST be signed directly by a key in `required_approvers`.

> **Note:** `depth` is semantically bounded to `[0, 64]` regardless of wire width. Verifiers MUST reject warrants with `depth > MAX_DELEGATION_DEPTH (64)`.

#### 2.3.2 Execution Warrant Fields

| Field | Type | Description |
|-------|------|-------------|
| `tools` | map\<string, ConstraintSet\> | Tool name to argument constraints |

> **Note:** A `tools` entry named `*` applies to every tool that has no entry of its own. A tool that has its own entry is governed by that entry alone. `issuable_tools` may contain `*` with the same meaning.

#### 2.3.3 Issuer Warrant Fields

| Field | Type | Description |
|-------|------|-------------|
| `issuable_tools` | array\<string\> | Tools this issuer can grant |
| `max_issue_depth` | u32 | Max depth for issued warrants |
| `constraint_bounds` | ConstraintSet | Limits on issued constraints |

> **Note:** `max_depth` is `u8` because MAX_DELEGATION_DEPTH is 64. The `depth` and `max_issue_depth` fields are `u32` for wire compatibility but are semantically bounded to [0, 64]. Verifiers MUST reject warrants with `depth > 64`.

### 2.4 Issuer Warrant Rules

- Issuer warrants MUST have an empty `tools` map
- `constraint_bounds` limits what constraints can be granted to issued warrants
- `max_issue_depth` limits the `max_depth` of issued warrants (not their `depth`). Verifiers MUST reject an execution warrant whose `max_depth` exceeds its issuer warrant's `max_issue_depth`
- Issuer warrants can be attenuated to other issuer warrants (same rules apply). A child issuer warrant MUST carry a `max_issue_depth` no greater than its parent's when the parent has one

**Example:** An issuer warrant with:
```json
"constraint_bounds": {"constraints": {"path": [2, {"pattern": "/data/*"}]}}
```
can only issue execution warrants where `path` is *narrower* than `/data/*`:
- `Pattern("/data/reports/*")` - valid (subset of `/data/*`)
- `Exact("/data/q3.pdf")` - valid (single file within `/data/`)
- `Pattern("/logs/*")` - REJECTED (not within bounds)
- `Wildcard` - REJECTED (broader than bounds)
 
> **Enforcement:** Verifiers MUST reject any child warrant that exceeds the constraint bounds or depth limits defined by its parent Issuer warrant.


### 2.5 Example

```json
{
  "id": "01942b4e-7dec-7123-a765-00a0c91e6bf6",
  "warrant_type": 0,
  "tools": {
    "read_file": {"constraints": {"path": [1, {"value": "/data/q3.pdf"}]}}
  },
  "holder": [1, "abc..."],
  "issuer": [1, "xyz..."],
  "issued_at": 1736400000,
  "expires_at": 1736500000,
  "depth": 1,
  "max_depth": 3
}
```

---

## 3. Constraints

### 3.1 Constraint Types

| Type | ID | Wire Value | Description | Example |
|------|-----|------------|-------------|---------|
| Exact | 1 | `{value: any}` | Exact value match | `Exact("/data/report.pdf")` |
| Pattern | 2 | `{pattern: string}` | Glob pattern | `Pattern("/data/*.pdf")` |
| Range | 3 | `{min, max, min_inclusive, max_inclusive}` | Numeric bounds | `Range(min=0, max=1000)` |
| OneOf | 4 | `{values: [any]}` | Set membership | `OneOf(["dev", "staging"])` |
| Regex | 5 | `{pattern: string}` | Regular expression | `Regex("^[a-z]+\\.pdf$")` |
| *Reserved* | 6 | - | Future IntRange (i64) | - |
| NotOneOf | 7 | `{excluded: [any]}` | Set exclusion | `NotOneOf(["prod"])` |
| Cidr | 8 | `string` | IP range | `Cidr("10.0.0.0/8")` |
| UrlPattern | 9 | `string` | URL matching | `UrlPattern("https://*.example.com/*")` |
| Contains | 10 | `{required: [any]}` | List contains values | `Contains(["admin"])` |
| Subset | 11 | `{allowed: [any]}` | Array subset | `Subset(["read", "write"])` |
| All | 12 | `{constraints: [C]}` | Logical AND | `All([...])` |
| Any | 13 | `{constraints: [C]}` | Logical OR | `Any([...])` |
| Not | 14 | `{constraint: C}` | Logical NOT | `Not(Pattern("*.exe"))` |
| Cel | 15 | `{expression: string}` | CEL expression | `Cel("size < 1000000")` |
| Wildcard | 16 | `null` | Any value | `Wildcard()` |
| Subpath | 17 | `{root: string, ...}` | Path containment | `Subpath("/data")` |
| UrlSafe | 18 | `{schemes: ["https"], ...}` | SSRF protection | `UrlSafe()` |

**Extension constraints (128-255):**

| Name | ID | Value Format | Description | Example |
|------|----|-------------|-------------|---------|
| Shlex | 128 | `{allow: ["npm"]}` | Shell command safety | `Shlex(allow=["npm"])` |

> **Security Note (CEL):** CEL expressions execute in a sandbox with limited functions. Implementations SHOULD enforce execution timeouts (recommended: 10ms) and memory limits to prevent resource exhaustion attacks.

> **Security Note (Regex):** Regex patterns are vulnerable to ReDoS (catastrophic backtracking). Implementations SHOULD use bounded regex engines with backtrack limits or enforce execution timeouts.

### 3.2 Constraint Lattice

Constraints form a partial order. Attenuation moves toward more restrictive types:

```
                        Wildcard (⊤)
                             │
        ┌────────────────────┼────────────────────┐
        │                    │                    │
     Pattern              Range               OneOf             Subpath           UrlSafe
        │                    │                    │                    │                 │
        └────────────────────┼────────────────────┼────────────────────┼─────────────────┘
                             │
                          Exact (⊥)
```

**Validity rule:** A child constraint C_child is valid iff for all v: C_child(v) implies C_parent(v)

### 3.3 Serialization

Constraints are CBOR arrays: `[type_id, value]`

The `value` is a map of the type's members. The exceptions are `Cidr` and `UrlPattern`, whose value is a text string, and `Wildcard`, whose value is `null`. Encoders write every member of a type, with `null` for an unset bound or list. The one exception is `Cel`, which omits `parent_expression` when it is unset. wire-format-v1.md §6 lists every shape.

```
Exact(1):       [1, {"value": "/data/q3.pdf"}]
Pattern(2):     [2, {"pattern": "/data/*.pdf"}]
Range(3):       [3, {"min": 0.0, "max": 1000.0, "min_inclusive": true, "max_inclusive": true}]
OneOf(4):       [4, {"values": ["dev", "staging"]}]
Cidr(8):        [8, "10.0.0.0/8"]             // Text string
UrlPattern(9):  [9, "https://*.example.com/*"] // Text string
Wildcard(16):   [16, null]                    // No value needed
Subpath(17):    [17, {"root": "/data", "case_sensitive": true, "allow_equal": true}]
Shlex(128):     [128, {"allow": ["npm", "docker"]}]  // Extension constraint
```

### 3.4 Unknown Handling

| Location | Unknown Data | Behavior |
|----------|--------------|----------|
| Payload fields | Unknown CBOR keys | **REJECT** |
| Constraint type IDs | Unrecognized ID | Deserialize to Unknown, **FAIL** at authorization |
| Extension keys (`tenuo.*`) | Key not defined by Tenuo | See wire-format-v1.md §8 |
| Extension keys (user-defined) | Any other key | **PRESERVE** (passthrough) |

If a constraint wire value is not of the expected CBOR type, it MUST be rejected.

Unknown constraints participate in attenuation checks as opaque values and MUST NOT be removed or weakened.

### 3.5 Constraint Type Registry

| Range | Allocation |
|-------|------------|
| 1-18 | Core (this spec) |
| 19-127 | Reserved (future specs) |
| 128-255 | Experimental (fail closed) |

---

## 4. Attenuation
 
> **Enforcement Lifecycle:**
> *   **At Attenuation (Issuer):** The issuer MUST ensure all generated child warrants satisfy these invariants.
> *   **At Verification (Verifier):** The verifier MUST strictly enforce all invariants defined below (I1-I5). Any violation MUST result in chain rejection.


### 4.1 Delegation Authority (Invariant I1)

```
child.issuer == parent.holder
```

The parent's holder is the only entity authorized to delegate. This establishes an unambiguous audit trail.

### 4.2 Monotonicity Invariant (I4)

Every dimension MUST satisfy: **child ⊆ parent**

| Dimension | Rule | Violation |
|-----------|------|-----------|
| Capabilities | child_caps ⊆ parent_caps | Cannot add tools or widen constraints |
| TTL | child_expires ≤ parent_expires | Cannot extend |
| Depth | child_depth == parent_depth + 1 | Must increment exactly |
| Clearance | child_clearance ≤ parent_clearance | Cannot escalate privilege |

**Clearance semantics:**
- Single global scalar per warrant (not tool-scoped)
- Default value is 0 if absent
- A child MUST NOT carry a clearance when its parent has none
- Higher numbers mean more privilege
- Tool requirements compare against it monotonically

### 4.3 Depth Limits (Invariant I2)

```
child.depth == parent.depth + 1
child.depth <= MAX_DELEGATION_DEPTH (64)
child.depth <= parent.max_depth
child.depth <= child.max_depth
child.max_depth <= parent.max_depth
```

**Note:** `max_depth` is an absolute ceiling, not a remaining count. A warrant is terminal when `depth >= max_depth`.

### 4.4 TTL Monotonicity (Invariant I3)

```
child.expires_at <= parent.expires_at
child.issued_at >= parent.issued_at
```

An issuer MUST NOT sign a warrant whose lifetime (`expires_at - issued_at`) is above `MAX_WARRANT_TTL_SECS` (90 days). This limit binds the issuer. A verifier MAY apply a lifetime ceiling of its own to every warrant in a chain, as deployment policy.

### 4.5 Required Narrowing

Every delegation SHOULD narrow at least one dimension:
- `tools` set is a strict subset, OR
- Any constraint becomes strictly stronger, OR
- `expires_at` decreases, OR
- `clearance` decreases

This is guidance, not a verifier invariant.

### 4.6 Cryptographic Linkage (Invariant I5)

```
child.parent_hash == SHA256(parent.payload_bytes)
```

Every child warrant is cryptographically bound to its parent via hash of the parent's payload. This prevents **chain splicing attacks**, where an attacker attempts to "reparent" a valid child warrant to a different, less restrictive parent warrant (e.g., swapping a production parent for a staging parent) to bypass attenuation or context restrictions.

### 4.7 Warrant Type Transitions

| Parent | Child | Status | Checks |
|--------|-------|--------|--------|
| Execution | Execution | ALLOWED | `tools` attenuation (I4), clearance |
| Issuer | Issuer | ALLOWED | `issuable_tools` subset, `constraint_bounds` attenuation, clearance |
| Issuer | Execution | ALLOWED | Issuance rules (§2.4), clearance, holder separation (below) |
| Execution | Issuer | REJECTED | An execution warrant cannot grant issuing authority |

**Holder separation:** For Issuer → Execution, the child's `holder` MUST differ from the parent's `holder` and from the parent's `issuer`.

For `tools`, a child entry is checked against the parent entry of the same name, or against the parent's `*` entry when the parent has no entry of that name. A child `*` entry MUST also be a valid attenuation of every parent entry for a tool the child does not name.

### 4.8 Approvals

A child MUST NOT remove or weaken an approval gate (§6.2) that applies to a tool the child retains. A child that carries gates MUST keep every key in the parent's `required_approvers`, and its threshold MUST be at least the parent's threshold plus the number of approvers it adds. When the parent names no approvers, a child that retains one of the parent's gates MUST NOT name any.

---

## 5. Chain Verification

### 5.1 WarrantStack Model

Delegation chains are verified using a WarrantStack - an ordered array from root to leaf:

```
WarrantStack = [SignedWarrant, SignedWarrant, ...]  // Root -> Leaf
```

### 5.2 Verification Algorithm

> **Critical: Verify-before-deserialize.** For every SignedWarrant:
> 1. Extract (envelope_version, payload_bytes, signature)
> 2. Verify signature against raw payload_bytes BEFORE deserializing
> 3. Only after verification, parse payload fields

```python
def verify_chain(stack, trusted_roots, now, revoked_ids=frozenset(), clock_tolerance=30):
    if not stack:
        raise ChainVerificationFailed("Empty stack")

    # No revoked warrant, and no warrant ID twice (§5.4)
    ids = [w.id() for w in stack]
    for i in ids:
        if i in revoked_ids:
            raise WarrantRevoked(i)
    if len(set(ids)) != len(ids):
        raise ChainVerificationFailed("cycle detected")

    # Root must be from trusted issuer
    if stack[0].issuer() not in trusted_roots:
        raise UntrustedRoot()

    # In a chain of two or more warrants the first is a true root.
    # A warrant presented alone may have any depth (wire-format-v1.md §12).
    if len(stack) > 1:
        assert stack[0].depth() == 0
        assert stack[0].parent_hash() is None

    # Every warrant, the root included: signature first, then validity
    for w in stack:
        preimage = b"tenuo-warrant-v1" + bytes([w.envelope_version()]) + w.payload_bytes()
        verify(w.issuer(), preimage, w.signature())
    for w in stack:
        if now >= w.expires_at():
            raise WarrantExpired(w.id())
        if w.issued_at() > now + clock_tolerance:
            raise IssuedInFuture(w.id())
        assert w.expires_at() > w.issued_at()
        if w.depth() > MAX_DELEGATION_DEPTH:  # 64 (§9)
            raise DepthExceeded(w.id())

    # Verify each link
    for i in range(1, len(stack)):
        parent, child = stack[i-1], stack[i]

        # I1: Delegation authority
        assert child.issuer() == parent.holder()

        # I5: Cryptographic linkage
        assert child.parent_hash() == SHA256(parent.payload_bytes())

        # I2: Depth monotonicity
        assert child.depth() == parent.depth() + 1
        assert child.depth() <= parent.max_depth()
        assert child.max_depth() <= parent.max_depth()
        assert child.depth() <= child.max_depth()

        # I3: TTL monotonicity
        assert child.issued_at() >= parent.issued_at()
        assert child.expires_at() <= parent.expires_at()

        # I4: Capability attenuation, by warrant type (§4.7), and clearance (§4.2)
        check_type_transition_and_capabilities(parent, child)
        check_clearance(parent, child)

        # Approval gates and approvers are not loosened (§4.8)
        check_approval_link(parent, child)

    return True
```

### 5.3 Trust Anchors

Root warrants are NOT required to be self-signed. Trust is established by:

```python
if chain[0].issuer() not in verifier.trusted_roots:
    raise UntrustedRoot()
```

| Question | Answer |
|----------|--------|
| What makes a root trusted? | Root's issuer is in verifier's trusted_roots |
| Must issuer == holder? | No. Self-signing is common but not required |
| How to rotate? | Add new key to trusted_roots, issue new warrants, remove old |

### 5.4 Cycle Protection

| Pattern | Status |
|---------|--------|
| Same warrant ID twice | BLOCKED (cycle detection) |
| Holder A->B->A (different warrants) | ALLOWED (monotonicity makes it safe) |
| Self-delegation (Execution-->Execution) | ALLOWED (holder can narrow their own capabilities) |
| Self-issuance (Issuer-->Execution) | BLOCKED: the execution warrant's holder is neither the issuer warrant's holder nor its issuer (enforces separation between planners who delegate and workers who execute) |

---

## 6. Authorization Logic

Authorization applies a verified chain to a specific request:

```python
def authorize(warrant, tool, args, pop_signature, approvals=[], tool_reqs={}):
    """Check if a request is authorized by the warrant.
    
    Args:
        tool_reqs: Maps tool names to required clearance level (u8).
                   Default requirement is 0 if not specified.
    Precondition: warrant's chain has already passed verify_chain().
    """
    # 1. Check clearance meets tool requirements
    required_clearance = tool_reqs.get(tool, 0)
    if warrant.clearance() < required_clearance:
        raise InsufficientClearance(f"Have {warrant.clearance()}, need {required_clearance}")

    # 2. Check warrant not expired, and that it is an execution warrant
    if now() >= warrant.expires_at():
        raise WarrantExpired()
    if warrant.warrant_type() != EXECUTION:
        raise InvalidWarrantType()

    # 3. Resolve the tool: its own entry, else the "*" entry (§2.3.2)
    constraint_set = warrant.tools().get(tool) or warrant.tools().get("*")
    if constraint_set is None:
        raise ToolNotAllowed(tool)

    # 4. Verify Proof-of-Possession (§7)
    verify_pop(warrant, pop_signature, tool, args, verifier.allowed_algorithms)

    # 5. Check arguments against the constraint set (§6.1)
    check_arguments(constraint_set, args)

    # 6. Multi-sig enforcement (if an approval gate fires for this call)
    # evaluate_approval_gates is the boolean form of
    # warrant.approval_requirement(tool, args) (NotGated | Exempt | Required | Denied).
    # Adapters must not treat every tool listed in tenuo.approval_gates as
    # unconditionally gated — Exempt/Constraint gates are argument-conditional.
    # Preflight must not override this authorizer check.
    if evaluate_approval_gates(warrant, tool, args):
        if not warrant.required_approvers():
            raise ApprovalGateMisconfigured()
        if approvals.is_empty():
            raise ApprovalRequired(tool, request_hash=compute_request_hash(...))
        valid = count_valid_approvals(warrant, tool, args, approvals)
        if valid < warrant.min_approvals():
            raise InsufficientApprovals(f"Got {valid}, need {warrant.min_approvals()}")
    
    return True
```

**Key distinction:**
- **Chain verification** (§5): Validates signatures, invariants, linkage - no request context
- **Authorization** (§6): Applies warrant to (tool, args, approvals) - requires request context

### 6.1 Argument Matching

```python
def check_arguments(constraint_set, args):
    constraints = constraint_set.constraints
    closed = len(constraints) > 0 and not constraint_set.allow_unknown

    # An argument the set does not declare is refused, unless the set is
    # empty or sets allow_unknown.
    if closed:
        for name in args:
            if name not in constraints:
                raise ConstraintNotSatisfied(name)

    # Every declared argument must be present, unless it is listed in
    # optional_fields, and a present value must satisfy its constraint.
    for name, constraint in constraints.items():
        # The constraint of an optional argument must be one the verifier can
        # evaluate, whether or not the argument is present.
        if name in constraint_set.optional_fields:
            require_supported(constraint)
        if name not in args:
            if name in constraint_set.optional_fields:
                continue
            raise ConstraintNotSatisfied(name)
        if not constraint.satisfied_by(args[name]):
            raise ConstraintNotSatisfied(name)
```

`require_supported` raises `ConstraintNotSatisfied` when the constraint, or any constraint nested in it through `All`, `Any` or `Not`, has a type the verifier does not implement. Leaving out an optional argument therefore never admits a call whose constraint could not have been evaluated.

A constraint set with no constraints admits any arguments. An explicit `null` is a present value. wire-format-v1.md §7 defines the constraint set members and how they attenuate.

### 6.2 Approval Gates

Approval gates say which calls need approval. They are carried in the `tenuo.approval_gates` extension as a CBOR map from tool name to a gate:

```
ApprovalGates = { tool_name: Gate }
Gate          = { "args": null / { arg_name: ArgRule }, ? "message": text }
ArgRule       = "all"                          ; every value
              / [type_id, value]               ; a constraint (§3.3): the values that satisfy it
              / { "exempt": [type_id, value] } ; every value except those that satisfy the constraint
```

A verifier selects calls as follows:

1. A gate is looked up by the exact tool name. A call to a tool with no gate is not selected.
2. A gate whose `args` member is `null` selects every call to that tool.
3. Otherwise the gate selects a call when at least one of its argument rules requires approval. A rule requires approval when:
   - the call does not carry the rule's argument, whatever the rule says and whether or not the warrant marks the argument optional;
   - the rule is `"all"`;
   - the rule is a constraint and the value satisfies it;
   - the rule is `exempt` and the value does not satisfy the constraint; or
   - the rule contains a negation (`Not` or `NotOneOf`) and the value is of a kind the negated constraint does not judge.
4. Rules are evaluated in order of argument name. When no rule of the gate contains a negation, evaluation stops at the first rule that requires approval, and `All` and `Any` inside a rule are evaluated as in argument matching. When any rule of the gate contains a negation, every rule is evaluated, and so is every clause of every `All` and `Any` inside a rule, at any nesting depth: neither stops at the first clause that decides it. A call is denied when a rule or clause that is evaluated fails, for example because the value does not parse or the constraint has a type the verifier does not implement.

The constraint inside `exempt` MUST NOT be `Wildcard`, `Any`, `Not` or `Cel`, or have a type the verifier does not implement, and the `exempt` map has no other member. A verifier MUST reject a gate map that does not decode to these shapes. It ignores gate members other than `args` and `message`.

`message` is text shown with the approval request. A verifier keeps at most 200 characters of it. It is not part of the request hash.

`required_approvers` and `min_approvals` say who may approve a selected call and how many distinct approvers it needs. A call that no gate selects needs no approval, and a warrant without a gate map needs none for any call. Issuers MUST NOT set `required_approvers` on a warrant that has no gate map.

---

## 7. Proof-of-Possession

### 7.1 Challenge Structure

```
PopChallenge = (warrant_id, tool, sorted_args, timestamp_window)
Preimage = b"tenuo-pop-v1" || CBOR(PopChallenge)
SignedMessage = b"tenuo-warrant-v1" || Preimage
```

The holder's signature is computed over `SignedMessage` using the algorithm of `warrant.holder` (§13).

| Field | Type | Description |
|-------|------|-------------|
| warrant_id | string | The 16-byte warrant ID as 32 lowercase hex characters, without the `tnu_wrt_` prefix |
| tool | string | Tool being invoked |
| sorted_args | array | `[(key, value), ...]` sorted lexicographically by key |
| timestamp_window | i64 | `floor(now / 30) * 30` |

**Domain separation:** The inner `tenuo-pop-v1` context separates a proof-of-possession from every other signed object. The outer `tenuo-warrant-v1` context is the one that also precedes approval and revocation signatures (wire-format-v1.md §16 to §18).

### 7.2 Signature Verification (Invariant I6)

```python
POP_CONTEXT = b"tenuo-pop-v1"
WARRANT_CONTEXT = b"tenuo-warrant-v1"

def verify_pop(warrant, signature, tool, args, allowed_algorithms=(Ed25519,), max_windows=5):
    """
    Verify Proof-of-Possession signature.

    Args:
        allowed_algorithms: Verifier's permitted signature algorithms (§13.2).
        max_windows: Configurable clock skew tolerance
                     - Default: 5 (±60s, recommended for production)
                     - Min: 2 (current and previous window, controlled environments only)
                     - Max: 10 (±150s, protocol ceiling)
    """
    if warrant.holder.algorithm not in allowed_algorithms:
        return False
    if signature.algorithm != warrant.holder.algorithm:
        return False

    now = int(time.time())
    sorted_args = sorted(args.items())

    # Check windows: 0 (current), -1 (past), +1 (future), -2, +2...
    for i in range(max_windows):
        offset = 0 if i == 0 else ((i + 1) // 2) * (-1 if i % 2 == 1 else 1)
        window = ((now // 30) + offset) * 30

        challenge = (warrant.id.hex(), tool, sorted_args, window)
        preimage = POP_CONTEXT + cbor_serialize(challenge)

        # Dispatches on warrant.holder.algorithm (e.g., Ed25519 or ML-DSA with ctx=b"")
        if verify_signature(warrant.holder, WARRANT_CONTEXT + preimage, signature):
            return True

    return False
```

### 7.3 Time Window Enforcement

| Parameter | Value | Purpose |
|-----------|-------|---------|
| Context | `tenuo-pop-v1` | Domain separation (FIXED) |
| Window size | 30 seconds | Groups signatures into buckets (FIXED) |
| Max windows | **5** (default) | **Configurable** clock skew tolerance (range: 2-10) |
| Clock tolerance | ±60 seconds (default) | Handles distributed clock skew |

**Configuration guidance:**

| max_windows | Tolerance | Recommended For |
|-------------|-----------|-----------------|
| 2 | -30s | Current and previous window only; holder clock must not run ahead (minimal) |
| 3 | ±30s | Tight control, modern data centers with NTP |
| **5** | **±60s** | **Modern cloud/data center (RECOMMENDED DEFAULT)** |
| 7 | ±90s | Edge/IoT with occasional NTP drift |
| 10 | ±150s | Legacy systems, unreliable clocks (maximum) |

> **Security principle:** Use the smallest `max_windows` value that accommodates your deployment environment. Smaller windows reduce replay attack surface.

### 7.4 Replay Protection

Tenuo is **stateless by design**. The Verifier does not track used PoP signatures. Defense layers:

| Layer | Protection |
|-------|------------|
| Short TTL | Warrants expire in minutes |
| PoP binding | Signature covers (warrant, tool, args, window) |
| Holder key | Attacker needs private key to use stolen PoP |
| Time windows | ±60s default (configurable 30s-150s) |

> **SHOULD:** For high-value operations (financial transactions, irreversible actions), applications SHOULD implement server-side idempotency. The recommended **dedup key** is a hash of `(warrant_id, tool, canonical_args)` and SHOULD be checked before execution to prevent replay of the same request. SDKs provide a `dedup_key()` helper for this purpose.

---

## 8. Serialization

### 8.1 Wire Format

```
SignedWarrant = CBOR Array [
    0: envelope_version (u8),
    1: payload (bytes),
    2: signature (Signature),
]

Signature = CBOR Array [
    0: algorithm (u8),  // 1 = Ed25519; see §13 for assigned IDs
    1: bytes (bytes),   // CBOR byte string (major type 2)
]

WarrantPayload = CBOR Map {
    0: version,
    1: id,
    2: warrant_type,
    3: tools,
    4: holder,
    5: issuer,
    6: issued_at,
    7: expires_at,
    8: max_depth,
    9: parent_hash,         // SHA256 of parent payload (optional)
    10: extensions,
    11: issuable_tools,     // Issuer warrants only (optional)
    12: (reserved),
    13: max_issue_depth,    // Issuer warrants only (optional)
    14: constraint_bounds,  // Issuer warrants only (optional)
    15: required_approvers, // Multi-sig (optional)
    16: min_approvals,      // Multi-sig threshold (optional)
    17: clearance,          // Privilege level (optional)
    18: depth,              // Current delegation depth
    // session_id is stored in extensions["tenuo.session_id"],
    // agent_id in extensions["tenuo.agent_id"],
    // approval gates in extensions["tenuo.approval_gates"] (§6.2)
}
```

### 8.2 Deterministic CBOR Requirements (RFC 8949 §4.2)

- Map keys: Sorted by byte-wise lexicographic order
- Integers: Minimal encoding
- No indefinite-length arrays or maps
- Floats: shortest IEEE 754 form that preserves the value
- **Duplicate map keys: Senders MUST NOT produce; verifier behavior is undefined** (see wire-format-v1.md)

Verifiers MUST reject non-deterministic encodings. Signatures are computed over deterministic CBOR only.

### 8.3 Transport Encoding

- **Binary:** Raw CBOR
- **Text:** Base64 URL-safe, no padding (RFC 4648 §5)

### 8.4 PEM Armor

```
-----BEGIN TENUO WARRANT-----
(Base64 of CBOR SignedWarrant)
-----END TENUO WARRANT-----
```

### 8.5 Signature Preimage

Warrant signatures are computed over:

```
preimage = b"tenuo-warrant-v1" || envelope_version || payload_bytes
```

This domain separation prevents cross-protocol signature reuse. Algorithms that accept a native context parameter (such as [FIPS 204] ML-DSA) MUST use the empty context string (`ctx = b""`) and pure (non-pre-hashed) mode; see [wire-format-v1.md](wire-format-v1.md#4-algorithm-agility) §4.

---

## 9. Protocol Limits

| Limit | Value | Purpose |
|-------|-------|---------|
| MAX_DELEGATION_DEPTH | 64 | Prevents unbounded chains |
| MAX_WARRANT_TTL_SECS | 90 days | Ceiling on the lifetime an issuer may sign (§4.4) |
| MAX_WARRANT_SIZE | 64 KB | Memory exhaustion |
| MAX_STACK_SIZE | 256 KB | Chain size limit |
| PoP Window | 30 seconds | Replay protection (FIXED) |
| PoP Max Windows (Default) | 5 | Clock skew tolerance (RECOMMENDED: ±60s) |
| PoP Max Windows (Min) | 2 | Minimum allowed (current and previous window) |
| PoP Max Windows (Max) | 10 | Protocol ceiling (±150s) |

---

## 10. Error Codes

| Code | Description |
|------|-------------|
| `untrusted_root` | Root issuer not in trusted_roots |
| `signature_invalid` | Cryptographic verification failed |
| `warrant_expired` | Current time ≥ expires_at |
| `depth_exceeded` | Depth > max_depth or > MAX_DELEGATION_DEPTH |
| `ttl_exceeded` | Child expires after parent |
| `attenuation_invalid` | Child capabilities exceed parent |
| `pop_failed` | PoP signature invalid or outside replay window |
| `tool_not_allowed` | Tool not in warrant's capabilities |
| `constraint_not_satisfied` | Argument violates constraint |
| `unknown_field` | Payload contains unknown CBOR keys |
| `self_issuance` | Issuer-->Execution transition where issuer grants execution to themselves (violates planner/worker separation) |
| `revoked` | Warrant ID appears in active Signed Revocation List |

This table names the failure classes. wire-format-v1.md Appendix A defines the numeric codes and their canonical names.

---

## 11. Revocation

### 11.1 Design Philosophy

Tenuo favors **short TTLs over revocation**. A 5-minute warrant that expires naturally is simpler and safer than a 24-hour warrant that might need revocation.

However, revocation is provided for cases where:
- Warrants have longer TTLs for operational reasons
- Key compromise is detected
- Policy violations require immediate termination

### 11.2 Signed Revocation List (SRL)

A Signed Revocation List is a verifier-side structure:

```
SignedRevocationList {
    payload: {
        revoked_ids: array<string>, // Revoked warrant IDs, in the `tnu_wrt_` text form
        version: u64,               // Monotonically increasing
        issued_at: timestamp,       // RFC 3339 text
        issuer: PublicKey,          // Control Plane key
    },
    signature: Signature,           // Signed by Control Plane
}
```

The signature is computed over `b"tenuo-warrant-v1" || b"tenuo-srl-v1" || CBOR(payload)`.

**Properties:**
- **Signed** by the Control Plane (same trust anchor as warrants)
- **Versioned** for update ordering; verifier MUST reject rollback to older version. A list at the verifier's current version is accepted only if it revokes the same IDs (a re-signed copy)
- **Additive** - revocations are never removed; new SRLs only add entries

### 11.3 Revocation Request

Authorized parties can request revocation:

| Requestor | Can Revoke |
|-----------|------------|
| Warrant holder | Their own warrant (surrender) |
| Warrant issuer | Warrants they issued |
| Control Plane | Any warrant |

```
RevocationRequest {
    warrant_id: string,
    reason: string,
    requestor: PublicKey,
    requested_at: timestamp,    // RFC 3339 text
    signature: Signature,
}
```

The signature is computed over `b"tenuo-warrant-v1" || b"tenuo-revocation-request-v1" || CBOR((warrant_id, reason, requestor, requested_at))`, with `requested_at` as Unix seconds.

### 11.4 Verifier Behavior

Verifiers receiving an SRL MUST:
1. Verify the SRL signature against the Control Plane key
2. Check that SRL version is ≥ current version (no rollback), and that a list at the current version revokes the same IDs
3. Reject any warrant whose ID appears in the SRL

### 11.5 Design Trade-offs

| Approach | Tenuo Choice | Rationale |
|----------|--------------|-----------|
| Online revocation check | No | Breaks stateless verifier design |
| Bloom filters | No | False positives unacceptable |
| Full SRL at verifiers | Yes | Simple, deterministic |
| Delta updates | Optional | Implementation detail |

---

## 12. Security Considerations

### 12.1 Cryptographic Assumptions

- Ed25519 ([RFC 8032]) signatures are existentially unforgeable under chosen-message attack (EUF-CMA) at the 128-bit classical security level, assuming the discrete logarithm problem on edwards25519 is hard.
- When ML-DSA ([FIPS 204]) is enabled, `ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87` signatures are EUF-CMA at NIST security categories 2, 3, and 5 respectively, assuming the hardness of Module-LWE and Module-SIS.
- SHA-256 is collision-resistant
- UUIDv7 provides sufficient entropy for warrant IDs

### 12.2 Implementation Pitfalls

| Pitfall | Consequence | Mitigation |
|---------|-------------|------------|
| Deserialize before verify | Signature bypass | Verify raw bytes first |
| Missing I1 check | Unauthorized delegation | Always verify child.issuer == parent.holder |
| PoP against issuer | Holder bypass | Always verify against warrant.holder |
| Strip unknown fields | Signature invalidation | Preserve and reject |

### 12.3 Deployment Considerations

- Use short TTLs (5-15 minutes) rather than revocation when possible
- Pin trusted_roots explicitly
- Log all authorization decisions for audit
- Consider SRL for high-security deployments

### 12.4 Common Misconfigurations

> [!CAUTION]
> The following configurations create security or availability failures:

| Misconfiguration | Risk | Mitigation |
|------------------|------|------------|
| Empty `trusted_roots` | Every warrant is rejected (`UntrustedRoot`). The verifier fails closed, so a missing trust anchor is an outage, not a bypass | Always configure trusted root keys. `AuthorizerBuilder::build()` refuses to build without one |
| Missing PoP verification | Token theft | Require PoP for all agent requests |
| TTL > 1 hour | Revocation window too large | Use 5-15 minute TTLs |
| Ignoring unknown fields | Forward compatibility issues | Fail closed on unknown |
| Skipping depth check | Unbounded delegation | Enforce MAX_DELEGATION_DEPTH |
| Clearance not enforced | Privilege escalation | Verify clearance ≥ required |

---

## 13. Algorithm Agility

### 13.1 Current Algorithms

| Purpose | Algorithm | ID | Status |
|---------|-----------|---:|--------|
| Signatures | `Ed25519` ([RFC 8032]) | `1` | Mandatory to implement (default) |
| Signatures | `ML-DSA-44` / `ML-DSA-65` / `ML-DSA-87` ([FIPS 204]) | `3`, `4`, `5` | Assigned (optional, post-quantum) |
| Hashing | SHA-256 | — | Mandatory to implement |

### 13.2 Algorithm Registry and Verifier Policy

The `algorithm` field in `Signature` and `PublicKey` identifies the signature algorithm on the wire (see [wire-format-v1.md](wire-format-v1.md#4-algorithm-agility) §4 for exact key, signature, and seed lengths):

| ID | Algorithm | Status |
|---:|-----------|--------|
| `0` | Invalid | Reserved (MUST reject) |
| `1` | `Ed25519` ([RFC 8032]) | Mandatory to implement (default) |
| `2` | `Ed448` ([RFC 8032]) | Reserved |
| `3` | `ML-DSA-44` ([FIPS 204]) | Assigned (optional, post-quantum) |
| `4` | `ML-DSA-65` ([FIPS 204]) | Assigned (optional, post-quantum) |
| `5` | `ML-DSA-87` ([FIPS 204]) | Assigned (optional, post-quantum) |
| `6–7` | `FN-DSA` (FIPS 206, draft) | Reserved (post-quantum) |
| `8–15` | PQ/Traditional Composites | Reserved (hybrid) |
| `16–255` | Unassigned | Reserved (MUST reject) |

**Rules:**
- Verifiers MUST reject unknown or unimplemented algorithm IDs.
- Verifiers implementing more than one algorithm MUST enforce an explicit permitted-algorithm allowlist (defaulting to `[Ed25519]`) independently on every warrant in a chain, every bound `holder` key, the PoP signature, and every approval key/signature.
- Configuring a trusted root key does NOT implicitly permit its algorithm; mixed-algorithm chains are accepted if and only if every algorithm appearing in the chain, PoP, and approvals is permitted by the allowlist.

> [!NOTE]
> **Quantum Threats and Migration:** Ed25519 is vulnerable to quantum attacks (Shor's algorithm). Unlike encryption, recording signed traffic does not retroactively compromise confidentiality, and short warrant/PoP lifetimes limit forgery exposure only when the signing keys themselves are short-lived and rotated frequently. Any long-lived, reused Ed25519 key—such as a root trust anchor, a persistent issuer or holder key, or an audit receipt signing key—remains exposed: once an attacker recovers that private key, they can forge fresh warrants, PoPs, or receipts classically until the key is retired. Mixed-algorithm chains allow deployments to migrate long-lived root and issuer keys to `ML-DSA-65` or `ML-DSA-87` ahead of ephemeral leaf keys, and tighten the verifier allowlist to post-quantum algorithms once migration completes.

---

## Appendix A: Test Vectors

Test vectors are provided in [test-vectors.md](test-vectors.md). They include:

- **A.1** Minimal valid execution warrant
- **A.3** Valid 3-level chain (root -> orchestrator -> worker)
- **A.4** Invalid chain (I1 violation)
- **A.5** Expired warrant
- **A.6** PoP verification case

Each test vector includes:
- Fixed key material (deterministic seeds)
- Fixed timestamps
- Payload CBOR (hex)
- Signature (hex)

---

## Appendix B: Prior Art

| System | Relationship to Tenuo |
|--------|-----------------------|
| **Macaroons** | Inspiration for attenuation; Tenuo adds PoP and structured constraints |
| **Biscuit** | Similar datalog-based approach; Tenuo is simpler, focused on AI agents |
| **UCAN** | JWT-based; Tenuo uses CBOR for compactness |
| **CaMeL** | Academic inspiration; Tenuo is production-focused implementation |
| **OAuth 2.0** | Identity-based; Tenuo is capability-based |

---

## Appendix C: Scope Boundaries

| Tenuo Owns | Tenuo Does NOT Own |
|------------|--------------------|
| Warrant format | Tool implementations |
| Constraint evaluation | Argument extraction |
| Chain verification | Transport security (TLS) |
| PoP verification | Key management |
| Attenuation rules | Policy authoring UI |

---

## References

### Normative

- **[FIPS 204]** NIST, "Module-Lattice-Based Digital Signature Standard", FIPS PUB 204, August 2024. https://doi.org/10.6028/NIST.FIPS.204
- **[RFC 2119]** Bradner, S., "Key words for use in RFCs to Indicate Requirement Levels", BCP 14, March 1997. https://datatracker.ietf.org/doc/html/rfc2119
- **[RFC 4648]** Josefsson, S., "The Base16, Base32, and Base64 Data Encodings", October 2006. https://datatracker.ietf.org/doc/html/rfc4648
- **[RFC 8032]** Josefsson, S., Liusvaara, I., "Edwards-Curve Digital Signature Algorithm (EdDSA)", January 2017. https://datatracker.ietf.org/doc/html/rfc8032
- **[RFC 8949]** Bormann, C., Hoffman, P., "Concise Binary Object Representation (CBOR)", December 2020. https://datatracker.ietf.org/doc/html/rfc8949
- **[RFC 9964]** Prorock, M., Steele, O., "ML-DSA for JSON Object Signing and Encryption (JOSE) and CBOR Object Signing and Encryption (COSE)", May 2026. https://datatracker.ietf.org/doc/html/rfc9964

### Informative

- **[Dennis1966]** Dennis, J.B., Van Horn, E.C., "Programming Semantics for Multiprogrammed Computations", Communications of the ACM, Vol. 9, No. 3, March 1966. https://doi.org/10.1145/365230.365252
- **[Macaroons]** Birgisson, A., Politz, J.G., Erlingsson, U., Taly, A., Vrable, M., Lentczner, M., "Macaroons: Cookies with Contextual Caveats for Decentralized Authorization in the Cloud", NDSS 2014. https://research.google/pubs/pub41892/
