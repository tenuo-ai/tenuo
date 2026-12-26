# OpenAI Agents SDK protected tool

This example sends a preapproved message to a local queue. It calls the
SDK's function tool directly with a `RunContext` and JSON arguments.
Once the dependencies are installed, the demo and tests run offline
without an OpenAI account, API key, model, or Tenuo service.

Use Node.js 24 from the repository root.

```sh
cd tenuo-ts/examples/openai-agents
npm install
npm run typecheck
npm test
npm run demo
```

Expected output

```text
queued for support
denied for billing: TENUO_CONSTRAINT_VIOLATION
messages delivered: 1
```

## Where authorization happens

1. The SDK's `tool()` validates the JSON arguments against the Zod schema
   in [protected-tool.ts](protected-tool.ts). Both queues are valid inputs.
2. The host supplies a session through `tenuo.withSession`. The tool's
   `execute` callback forwards only the validated arguments to
   `guarded.execute(input)`. This is the enforcement point. Tenuo checks
   both the tool policy and the active session before calling the handler.
3. The tool accepts the approved message for support or billing. The session
   permits support only. With `errorFunction: null`, the caller receives a
   typed denial for billing. The handler appends to `delivered` on entry,
   so the [tests](protected-tool.test.ts) can check exactly which calls ran.

The demo uses `createTenuo.devRoot()` for local fixtures. A deployed host
must supply its own trusted authority and session. The SDK context and
model-supplied arguments never choose the session.
