---
title: Local workspace
description: Give an agent a task-sized warrant from files on your machine, with no account or service
---

# Local workspace

The `tenuo` command keeps keys, trusted issuers, revocations and warrants in a
local workspace, so you can write what an agent may do in a YAML file, issue a
warrant from it and enforce it in your tools. No account or running service is
required. Workspace file locking currently supports macOS and Linux.

```bash
pip install tenuo
tenuo init --dev
tenuo key list
tenuo trust list
tenuo doctor
```

`init --dev` automatically prepares three separate identities: the issuer (the
root that signs warrants), the agent, and an approver. It trusts the issuer and creates
an empty signed revocation list. Plain `init` creates the layout without keys or
trust and prints the commands that add them: `tenuo key new`, `tenuo trust add`
and `tenuo revocations create`. Initialization refuses an existing directory; it
never rotates keys.

The default workspace is `~/.tenuo/`, outside your project. Change it with
`TENUO_HOME` or `--home PATH`.

| Path | Purpose |
| --- | --- |
| `config.yaml` | Strict versioned configuration, defaulting to enforcement |
| `keys/issuer.key` | Issuer (root) private key: signs warrants |
| `keys/agent.key` | Agent holder key: proves possession of its warrants |
| `keys/approver.key` | Approver private key: signs held calls |
| `keys/*.pub` | Public keys to exchange after verifying fingerprints |
| `trust/*.pub` | Trusted roots: issuer public keys the verifier accepts |
| `revocations.srl` | Core signed revocation list in native CBOR |
| `warrants/` | Issued warrant chains |

Private files are created with mode `0600`, and the workspace ignores its
contents in Git. No signing secrets are written to the application's `.env`.

## Keep the issuer key out of the agent's reach

Anyone who can read `keys/issuer.key` can sign warrants, including new ones for
themselves, and can re-sign `revocations.srl` to undo a revocation. Every
verifier that trusts that issuer accepts the result, on this machine or any
other. `keys/approver.key` does the same for held calls. The agent needs only
its own holder key, its warrants, `trust/` and `revocations.srl`.

File permissions don't separate these on their own. Mode `0600` stops other
users, not the user the agent runs as, and the same is true of a keychain item
or an environment variable the agent's process can read. Locally, the agent's
own warrant is what keeps it away from the keys:

- The workspace defaults to `~/.tenuo`, outside your project. Keep it there.
  For a separate workspace per project, point `TENUO_HOME` at another path
  outside the project.
- Scope the agent's file tools to the project with `subpath`. It normalizes
  `..`, so a path that climbs out of the project is denied. Keeping the workspace
  outside the allowed root is safer than excluding it with `pattern` or `regex`,
  which match the string and don't normalize paths.
- `subpath` checks the path string and doesn't follow symlinks, so a link inside
  the project that points into `~/.tenuo` gets through. Have file tools open
  paths with [`path_jail`](https://github.com/tenuo-ai/path_jail), which refuses
  links that leave the project, and don't give the agent a tool that creates
  links.
- Don't give the agent a tool that runs arbitrary commands or code. A shell
  that allows `cat` or `python` reads any file the user can, whatever the
  warrant says about paths. List the exact commands it may run instead.

```yaml
capabilities:
  read_file: {path: {subpath: /Users/me/project}}
  run_command: {cmd: [pytest, git status]}
```

This is a guardrail for local development. If the agent can run code that
Tenuo doesn't check, separate the keys by OS user, container or machine: run
`tenuo` as a different user, or leave the issuer's workspace out of the
agent's container mounts. `doctor` warns when the current user can read the
issuer or approver key.

## Keys and trust

```bash
tenuo key new another-agent
tenuo trust add --file ./another-issuer.pub
```

Key readers accept base64, hex and PEM. Untagged public keys must have a `.pub`
filename; public-key PEM files can use other names. Private `.key` paths,
including symlinks to them, are rejected as public inputs. Public and private
Ed25519 values can both contain 32 bytes, so byte length alone cannot distinguish
them. Keep the generated filenames and exchange only the `.pub` files.
Commands display fingerprints, never private key bytes. Compare public-key
fingerprints through a trusted channel before adding trust.

## Revocation

```bash
tenuo warrant revoke ~/.tenuo/agent.warrant
tenuo warrant revoke --id tnu_wrt_REPLACE_WITH_REAL_ID
tenuo revocations show
```

`warrant revoke` takes a warrant file, a base64 warrant or an ID; the ID need
not belong to a warrant stored here. `tenuo revocations add --id ID` does the
same for several IDs at once or for a list kept in another file. Updates preserve revoked IDs and increment the signed list version. Writes are
atomic; concurrent local updates are serialized. Readers also accept
legacy base64-encoded lists. A missing or invalid configured list is an error.
Revocation takes effect when a verifier receives the updated list; the CLI does
not distribute files to other machines.

Results go to stdout and errors to stderr. Every workspace command takes
`--json` to print one JSON object and `--home PATH` to use another workspace,
before or after the command.
`tenuo doctor` checks the installation and, when a workspace exists, its trust,
signed revocation data and private-key permissions, and explains development
isolation limits. Errors return a nonzero exit status.

## YAML templates and one-off requests

```bash
tenuo template new --out orders.yaml
tenuo template validate --file orders.yaml
tenuo template show --file orders.yaml --expanded
```

The [example template](../tenuo-python/examples/local_cli/orders.yaml) describes
one order and a bounded refund. Use real registered tool and argument names.
Loading a template does not grant any authority. Changing it does not change
previously issued warrants.

```yaml
version: 2
name: refunds
ttl: 30m
capabilities:
  refund: {order_id: A-1001, amount_cents: 1..12000}
approvals:
  keys: [~/.tenuo/keys/approver.pub]
  required:
    refund: {unless: {amount_cents: 1..5000}}
```

The signed warrant allows refunds through 12000 cents, but requires one listed
approver for amounts outside the exempt range of 1–5000. An approval cannot
permit a call outside the warrant's capabilities. `required: {refund: always}`
gates every refund. Relative approver paths resolve from the YAML file. Local key
names are convenience labels, not verified identities.

For a standalone request, add `kind: warrant-request` and `holder: agent` (or a
public key path). An optional `reason` helps review. No registered policy is
required. Requests are unsigned proposals, not warrants.

Constraints support `any`, a value for exact matching, a list for one-of, and
numeric ranges such as `1..12000`, `..5000`, or `1..`. An exact value is a
string, a number or `true`/`false`: `count: 5` matches the number 5 and
`count: "5"` matches the string. Only plain decimal numbers and `true`/`false`
are read as typed values; `NO`, `0123` and `2026-01-01` stay the text you
wrote. Explicit forms include
`{exact: any}` for the literal string `any` and `{range: {min: 1, max: 5000}}`.

`{subset: [read, write]}` constrains a list argument to members of that set;
an empty list is allowed, and `{subset: []}` allows only an empty list. Values
may be strings, numbers or booleans, as with `one_of`.

Other forms include `{subpath: /data}`, `{pattern: '*.txt'}`, `{regex: '^order-'}`, and
`{url_pattern: 'https://api.example.com/*'}`. Wrap any of them in `optional`, as
in `limit: {optional: 1..50}`, for an argument a call may leave out: the
constraint applies whenever the argument is supplied, and to the tool's own
default when it is left out. Nulls, unknown fields,
duplicate keys, YAML anchors and aliases are rejected, and an error names the
tool and argument it is about.
URL matching alone does not provide SSRF protection.

Combine constraints with `all`. An exclusion uses `not` inside an `all` that
also contains a positive constraint; `any` alone is not a positive bound.
These compile directly to the SDK's `All` and `Not`, including their existing
attenuation rules. Composite nesting is limited to 32 levels.

```yaml
capabilities:
  read_file:
    path:
      all:
        - subpath: /workspace/public
        - not: {regex: '(^|/)\.env($|/)'}
```

Use `subpath` for containment. A negated regex excludes matching values but
does not normalize paths or prevent traversal on its own. The warrant display
uses the SDK's readable representation for composites it cannot render back
into equivalent template syntax.

Python code uses the same parser and native SDK builders:

```python
from tenuo import WarrantTemplate

template = WarrantTemplate.load("orders.yaml")
warrant = template.mint(issuer_key, agent_public_key)
```

Issuance needs only the recipient's public key. The CLI compares holder and
approver inputs with the workspace's own private keys, so a seed saved under a
public name is refused before it can be published in a warrant. Gates and approvers are embedded
in the signed warrant; verifiers do not trust the YAML file at runtime.

### Start from what the agent already does

Instead of writing a template by hand, draft one from recorded calls. Tenuo's
audit events are JSON lines on stdout; save them while the agent does the task,
then:

```bash
tenuo discover --input audit.log --output task.yaml
tenuo template validate --file task.yaml
```

To record calls before the agent has a warrant for them, run it once in observe
mode with a placeholder warrant. Every call goes through and is logged as it
would have been decided. The workspace adapters (`TenuoTool.local` and the
others) always enforce, so use the plain adapter for this run:

```python
from tenuo import SigningKey, Warrant, configure
from tenuo.langchain import TenuoTool

key = SigningKey.generate()
configure(mode="observe", issuer_key=key, trusted_roots=[key.public_key], dev_mode=True)
recording = Warrant.mint_builder().capability("recording").holder(key.public_key).ttl(3600).mint(key)
tools = [TenuoTool(tool, bound_warrant=recording.bind(key)) for tool in my_tools]
```

```bash
python agent.py > audit.log
```

The draft allows what was recorded: one value exactly, a few strings as a list,
absolute paths under one directory as a `subpath`, several numbers as a range. Anything it could not
pin is left as `any`, so read it and tighten it before issuing. An argument
that some of the recorded calls left out is marked `optional`.

## Issue, inspect and replace warrants

```bash
tenuo warrant issue --template orders.yaml --holder agent --out ~/.tenuo/agent.warrant
tenuo warrant issue --request one-task.yaml
tenuo warrant list
tenuo warrant show ~/.tenuo/agent.warrant
tenuo warrant verify ~/.tenuo/agent.warrant
tenuo warrant check ~/.tenuo/agent.warrant --tool get_order --args '{"order_id": "A-1001"}'
```

Use repeatable `--set tool.argument=value` options for per-run values. Each
argument must already have a bounded constraint in the template. The native
attenuation check must prove the resulting exact value narrows that constraint;
a wildcard (`any`), an undeclared argument, or an unprovable narrowing is refused.
For example, if `get_order.order_id` allows `[A-1001, A-1002]`:

```bash
tenuo warrant issue --template orders.yaml --holder agent \
  --set get_order.order_id=A-1001 --out order.warrant
```

Values are literal strings: `5`, `true`, `a,b`, and `any` remain strings, not
numbers, booleans, lists, or wildcard syntax. An equals sign after the first one
belongs to the value. Numeric/list substitutions are not supported. Repeated
assignments and ambiguous dotted names are refused. Other capabilities and
approval gates remain unchanged, and setting an optional field constrains its
value **without requiring its presence**. To require it, remove `optional` in
the source template. The source file is never changed.

Python callers use the same immutable operation:

```python
per_run = template.narrow(["get_order.order_id=A-1001"])
warrant = per_run.mint(issuer_key, agent_public_key)
```

Issuance saves a native root-first warrant stack in `warrants/<id>.warrant`.
`--out` also writes a delivery copy; `--no-store --out PATH` writes only that
copy. Existing paths are never overwritten. Holder paths in a YAML request are
relative to that document; a `--holder` path resolves from the current
directory. `holder: agent` resolves the workspace's public key. Issuance never
reads the agent's private key.

`show`, `check`, `verify`, `review`, `revoke` and `reissue` take the warrant as
a path, as base64, as `--id ID` for one stored in the workspace, or as `-` to
read a pasted stack from stdin. `show` decodes the signed authority without
trust. `verify` checks the full chain against current local trust, expiry and
the signed revocation list; it exits 3 and names the reason when that fails.
`list` inventories this workspace's files; it is not a global inventory of
every issued warrant.

`check` says whether the warrant allows one tool call, without running the
tool. It checks expiry, the tool and its argument limits and, when a workspace
exists, trust and revocations, and it reports when the call would need an
approval. It exits 3 with the reason when the call is refused. It does not
check proof of possession: the answer is about the warrant, not about who
presents it.

```bash
tenuo warrant reissue --id tnu_wrt_REAL_ID --ttl 1h
tenuo warrant issue --from ~/.tenuo/agent.warrant --key agent --request narrowed-task.yaml
```

Reissuance signs a new warrant with a new ID; it never extends or edits the old
warrant. The old warrant remains valid until it expires or is revoked.
Reissue refuses a revoked ID. Revoking the old ID after a reissue does not
cover the new warrant, which is a new root, so revoke both. Automatic reissue
currently accepts only simple root execution warrants whose claims can be
copied exactly. For approval-gated or other richer warrants,
issue explicitly from the reviewed YAML again. Delegation uses the parent
holder's key and native attenuation: tools, limits, approvals and lifetime
cannot exceed the parent. The output always carries its complete chain.

Issuing a warrant does not attach it to a running session or workflow. Deliver
the selected file through the integration's explicit warrant configuration.
Nothing automatically selects the newest warrant or combines stored grants.

## Review what a warrant allows

`template validate` and `warrant issue` end with a short review. For the whole
review of a template or an issued warrant:

```bash
tenuo warrant review --file agent.yaml
tenuo warrant review --file ~/.tenuo/agent.warrant
```

```yaml
review:
  summary: '5 tools, valid for 8h: 4 high, 2 medium, 2 low'
  allows:
    read_file:
      path: glob "src/*" (compares text; does not resolve ..)
  findings:
  - severity: high
    tool: read_file
    argument: path
    problem: 'Paths outside the intended directory get through: ...'
    allowed_inputs:
    - src/../.env
    fix: 'Use {subpath: /absolute/project/dir}, which resolves ..'
```

Each argument's constraint is explained in plain language. Findings come from
the constraint type and the argument's name (paths, URLs, commands, amounts,
recipients). `allowed_inputs` are attack inputs, such as traversal, secrets,
cloud metadata URLs and shell commands, that the argument's native constraint
check accepts: the same check a verifier runs. An empty list means no known
pattern got through, not that the warrant is safe for the task. Review decodes
without verifying; use `warrant verify` for trust, expiry and revocation. It
reviews the leaf of a delegated chain, which bounds what the holder can do.

## LangChain and LangGraph

Install `tenuo[langchain]` (and `tenuo[langgraph]` for a graph). Issue a warrant
to the agent and select its delivery file explicitly:

```python
from langchain_core.tools import tool
from tenuo.langchain import TenuoTool

@tool
def get_order(order_id: str) -> str:
    """Look up an order."""
    return f"Order {order_id} is ready"

protected = TenuoTool.local(get_order, warrant="~/.tenuo/agent.warrant")
print(protected.invoke({"order_id": "A-1001"}))
# An order outside the YAML scope raises before get_order runs:
protected.invoke({"order_id": "OTHER"})
```

Give only protected tools to your agent. A LangGraph `ToolNode([protected])`
uses the same check on both sync and async dispatch; no warrant or key registry
is required in graph state.

A call the warrant holds for approval is refused unless the tool has an approval
handler. Pass one of the SDK's handlers, for example
`approval_handler=tenuo.approval.cli_prompt(approver_key=...)`, to be asked in
the terminal.

`path=` chooses the workspace and `key=` the agent key name or path. Before
each call the adapter reloads the selected warrant, trust and revocation files,
verifies the full chain, and checks the holder. Missing or malformed data denies
that call. Rollbacks below the accepted SRL version are refused for the lifetime
of that adapter; this does not persist a version floor across process restarts.
Replacing the selected file therefore needs no agent restart:
`tenuo warrant issue --template T.yaml --holder agent --out agent.warrant --replace`
swaps it atomically, and the next call uses the new warrant. `--replace` never
writes into the workspace's own `warrants/` store. Updating files
is an operator action: an agent must not be able to edit them.

Decisions generate native signed receipts in
the configured `receipts.jsonl` using the existing SDK receipt machinery. A call
that ran, a call the warrant refused, a call held with no one to approve it and
a call refused because the warrant was revoked or expired each leave one. The
receipts one tool writes in a process link into one chain, which
`tenuo receipt chain` checks. Each tool, and each restart, starts a new chain,
and the check says how many it found. `--authorizer` takes the key that signs them as a
file, for example `--authorizer ~/.tenuo/keys/agent.pub`.

Local adapters always enforce, whatever mode the SDK is configured with, and never read the
issuer or approver private key. This is an in-process guardrail: expose
effects through a separately protected service if agent code can bypass wrappers.

## MCP client and server

The client selects a warrant file; the server independently loads public trust
and the signed revocation list. The verifier never needs the agent's private key.

```python
from tenuo.mcp import SecureMCPClient

async with SecureMCPClient.local(
    warrant="~/.tenuo/agent.warrant", command="python", args=["server.py"]
) as client:
    await client.call_tool("get_order", {"order_id": "A-1001"})
```

On a FastMCP server, protect dispatch through the existing middleware:

```python
from fastmcp import FastMCP
from tenuo.mcp import MCPVerifier, TenuoMiddleware

verifier = MCPVerifier.local(path="/run/tenuo-public")
server = FastMCP("orders", middleware=[TenuoMiddleware(verifier)])
```

Provision that server directory with `config.yaml`, `trust/*.pub` and
`revocations.srl`. Do not copy private keys from the client or issuer.
For signed server receipts, create a separate server identity and pass its
name or private-key path as `MCPVerifier.local(key=...)`. Without it the server
still verifies calls but does not produce local signed receipts.

Both paths reread verification files per call and fail closed. The local client
always enforces and presents its authority; it refuses `warrant_context=False`
and disabled warrant injection. A client check alone is an
in-process guardrail; server mediation protects the MCP dispatch path. Neither
prevents arbitrary code in the server process from accessing its own resources.

## Rotation

Before rotating an issuer, generate and trust the replacement public key,
then advance the existing signed revocation list using that key:

```bash
tenuo key new next-issuer
tenuo trust add --file ~/.tenuo/keys/next-issuer.pub --name next-issuer
tenuo revocations add --key next-issuer --id tnu_wrt_RETIRED_GRANT
tenuo warrant issue --template orders.yaml --holder agent --key next-issuer
```

Deliver the new warrant, public trust and list, update `issuer:` in the
issuer workspace's `config.yaml`, then delete the retired key's file from `trust/`.
Update `dev_roots` when rotating development identities. The new list preserves
revoked IDs and advances the version; a verifier's cached old issuer is used
only for its version floor, never restored to live warrant trust.

For holder rotation, create a new agent identity, issue to its public key,
update the runtime key selection and deliver the new grants. Revoke known old
warrant IDs explicitly. Rotating a key does not revoke unknown grants elsewhere;
they remain bounded by their signed expiry and the verifiers' revocation data.
