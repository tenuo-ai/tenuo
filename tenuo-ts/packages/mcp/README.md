# `@tenuo/mcp`

Optional adapter for the official MCP TypeScript **v2** server
(`@modelcontextprotocol/server`). `@tenuo/core` stays free of MCP frameworks.
Decisions still run in Rust via `tenuo.mcp.verify()`.

> Beta: unqualified installs and `@beta` follow the recommended beta until
> the first stable release; afterward, unqualified installs follow stable and
> `@beta` continues to follow previews. The TypeScript MCP
> adapter API may still change before the first stable npm tag.

Requires **Node 20+**. Peers are required at install time:

```bash
npm i @tenuo/mcp @tenuo/core @modelcontextprotocol/server
```

```ts
import { McpServer } from "@modelcontextprotocol/server";
import { createTenuo, under } from "@tenuo/core";
import { guardTools } from "@tenuo/mcp";
import { z } from "zod";

const tenuo = createTenuo({
  trustedRoots: [createTenuo.publicKeyFromEnv("TENUO_ROOT_PUBLIC_KEY")],
});

const server = new McpServer({ name: "reports", version: "0.2.4" });
const tools = guardTools(tenuo, server);

tools.register(
  "read_file",
  {
    description: "Read a file",
    inputSchema: z.object({ path: z.string() }),
    allow: { path: under("/data") },
  },
  async ({ path }) => ({ content: [{ type: "text", text: await readFile(path) }] }),
);
```

The client still uses core:

```ts
const call = tenuo.mcp.attach(session, "read_file", { path: "/data/q3.pdf" });
await client.callTool({ name: call.name, arguments: call.arguments, _meta: call._meta });
```

Zod (or any host schema) is **valid**. `allow` is **allowed**, AND'd with the
warrant in Rust, and zero-trust: every argument must be named. `allow` is
stripped before `registerTool` so it is not advertised. Pass `nonceStore:
memoryNonceStore()` to reject a replayed PoP regardless of equivalent Base64
spelling (opt-in, in-process only).
PoP v1 is replayable in-window, including approval-gated calls. With
`nonceStore`, an allowed call also consumes the approvals it carried, so a
fresh PoP cannot reuse them; pass it on a gated tool if approvals must be
one-use, with a TTL at least as long as an approval lives
(`memoryNonceStore({ ttlSeconds: 3600 })` for the one-hour default).
Tenuo denials become `{ isError: true }` with a JSON-RPC body. Handler
exceptions become `{ isError: true, content: [{ type: "text", text: "Tool execution failed" }] }`
— the official transport must not see thrown messages. Pass `onHandlerError`
to observe the original exception server-side. Tools without `inputSchema`
are registered as `(ctx)` only, matching the official server. `guardHandler()`
without a schema returns that same `(ctx)` callback so a raw `registerTool`
wrap typechecks. `guardTools().register()` is the schema-typed path;
`guardHandler()` with a typed callback infers args from it.
`guardHandler(tenuo, name, ...)` enforces the authority for `name`, whatever
name you register it under: the official server does not tell a handler which
tool was called, so a mismatch cannot be detected at call time. Pass the same
name to `registerTool`, or use `guardTools().register()`, which binds both.
A nonce-store
failure returns the constant "Replay store unavailable"; pass
`onNonceStoreError` for the original cause. Unknown option keys, including
mixed typos like `{ allow, nonceStroe }`, throw at register time.

For a handler default on a field a Python-issued warrant marks optional, declare
that same server-owned value in `defaults`. Both wrappers pass it to the Rust
verifier; a disallowed default prevents execution:

```ts
const defaultLimit = 50;
tools.register("export", {
  inputSchema: z.object({ table: z.string(), limit: z.number().optional() }),
  defaults: { limit: defaultLimit },
}, async ({ table, limit = defaultLimit }) => exportRows(table, limit));
```

Defaults are checked for omitted optional warrant fields only. Explicit arguments
(including `null`) win; required fields must still be sent. A `null` default leaves
the field absent. The signature and returned arguments remain the original call.
The host must declare every relevant handler default and keep it in sync with the
handler. Computed defaults must be supplied explicitly by the caller. Schema
transforms or Zod `.default()` that change arguments before verification still
fail signature verification; use an optional schema and a declared handler default.
`defaults` is not advertised in `tools/list` and must never come from request metadata.

A minimal runnable version of the above, with an in-memory v2 client and
server, one allowed call, and one denied call, lives in
[`examples/v2`](https://github.com/tenuo-ai/tenuo/tree/main/tenuo-ts/packages/mcp/examples/v2). From `tenuo-ts`: `pnpm example:mcp:v2`.

There is no FastMCP adapter and no v1 adapter package. For
`@modelcontextprotocol/sdk` v1, copy the recipe in
`packages/core/examples/mcp/host.ts`.
