import { describe, expect, it, vi } from "vitest";
import {
  ApprovalRequiredError,
  AuthorizationDeniedError,
  createTenuo,
  memoryNonceStore,
  range,
  subset,
  TenuoConfigurationError,
  TenuoError,
  under,
  wildcard,
} from "../src/index.ts";
import {
  devContext,
  exportSession,
  signApproval,
  signRevocationList,
  verifyReceipt,
  warrantIds,
  wrapSession,
} from "../src/testkit.ts";
import { APPROVER1_PUB, APPROVER1_SECRET, APPROVER2_PUB, APPROVER2_SECRET } from "./vectors/spec.ts";

function issuerAndServer() {
  const issuer = createTenuo({ root: createTenuo.devRoot() });
  const session = issuer.session({
    allow: { read_file: { path: under("/data") } },
  });
  const leaked = exportSession(session);
  const server = createTenuo({
    trustedRoots: [createTenuo.publicKeyFromHex(leaked.root_hex)],
  });
  return { issuer, session, leaked, server };
}

function flipWire(value: string): string {
  const last = value[value.length - 1] === "A" ? "B" : "A";
  return `${value.slice(0, -1)}${last}`;
}

describe("tenuo.mcp", () => {
  it.each(["getter", "hidden getter", "nested getter", "array getter", "toJSON", "hidden toJSON", "nested toJSON", "inherited toJSON"])(
    "rejects %s defaults without invoking hooks or the handler", async (kind) => {
      const { issuer, session, server } = issuerAndServer();
      const call = issuer.mcp.attach(session, "read_file", { path: "/data/ok" });
      let reads = 0;
      const hook = () => { reads++; return reads === 1 ? 50 : 1000000; };
      const getter = Object.defineProperty({}, "limit", { get: hook, enumerable: kind !== "hidden getter" });
      let defaults: Record<string, unknown>;
      switch (kind) {
        case "getter": case "hidden getter": defaults = getter; break;
        case "nested getter": defaults = { options: getter }; break;
        case "array getter": defaults = { limits: Object.defineProperty([], "0", { get: hook, enumerable: true }) }; break;
        case "toJSON": defaults = { limit: 1000000, toJSON: hook }; break;
        case "hidden toJSON": defaults = Object.defineProperty({ limit: 1000000 }, "toJSON", { value: hook }); break;
        case "nested toJSON": defaults = { options: Object.defineProperty({ limit: 1000000 }, "toJSON", { value: hook }) }; break;
        default: defaults = Object.create({ toJSON: hook }) as Record<string, unknown>;
      }
      const execute = vi.fn();
      const handler = server.mcp.handler("read_file", { defaults }, execute);
      await expect(handler(call.arguments, { _meta: call._meta })).rejects.toBeInstanceOf(TenuoConfigurationError);
      expect(reads).toBe(0);
      expect(execute).not.toHaveBeenCalled();
    },
  );

  it("accepts concrete nested defaults and rejects sparse arrays and hidden data", async () => {
    const { issuer, session, server } = issuerAndServer();
    const call = issuer.mcp.attach(session, "read_file", { path: "/data/ok" });
    const options = Object.assign(Object.create(null), { flags: [true, null, "text", 50], child: { enabled: false } });
    await expect(server.mcp.verify(call.name, call.arguments, call._meta, {
      defaults: { options },
    })).resolves.toEqual(call.arguments);
    for (const defaults of [
      { limits: new Array(2) },
      Object.defineProperty({}, "limit", { value: 1000000 }),
    ]) {
      await expect(server.mcp.verify(call.name, call.arguments, call._meta, { defaults }))
        .rejects.toBeInstanceOf(TenuoConfigurationError);
    }
  });

  it.each([false, true])("executes the verified snapshot across replay admission (store=%s)", async (withStore) => {
    const { issuer, session, server } = issuerAndServer();
    const call = issuer.mcp.attach(session, "read_file", { path: "/data/ok" });
    const args = { path: "/data/ok" };
    let release!: (accepted: boolean) => void;
    const nonceStore = { checkAndRecord: () => new Promise<boolean>((resolve) => { release = resolve; }) };
    const handler = server.mcp.handler(
      "read_file",
      withStore ? { nonceStore } : {},
      async (received: { path: string }) => received.path,
    );
    const pending = handler(args, { _meta: call._meta });
    args.path = "/etc/passwd";
    if (withStore) release(true);
    await expect(pending).resolves.toBe("/data/ok");
  });

  it("serializes arguments only once even when toJSON changes its result", async () => {
    const { issuer, session, server } = issuerAndServer();
    const call = issuer.mcp.attach(session, "read_file", { path: "/data/ok" });
    let reads = 0;
    const args = { toJSON: () => ({ path: ++reads === 1 ? "/data/ok" : "/etc/passwd" }) };
    await expect(server.mcp.verify(call.name, args, call._meta)).resolves.toEqual({ path: "/data/ok" });
    expect(reads).toBe(1);
  });

  it("does not collapse adjacent numbers in the proof or range check", async () => {
    const issuer = createTenuo({ root: createTenuo.devRoot() });
    const limit = 0.9384646938271072;
    const larger = 0.9384646938271073;
    const session = issuer.session({ allow: { test: { n: range({ max: limit }) } } });
    const wire = exportSession(session);
    const server = createTenuo({ trustedRoots: [createTenuo.publicKeyFromHex(wire.root_hex)] });
    expect(() => issuer.mcp.attach(session, "test", { n: larger })).toThrow(AuthorizationDeniedError);
    const call = issuer.mcp.attach(session, "test", { n: limit });
    let executed = false;
    const handler = server.mcp.handler("test", async () => { executed = true; });
    await expect(handler({ n: larger }, { _meta: call._meta })).rejects.toMatchObject({ code: "TENUO_INVALID_POP" });
    expect(executed).toBe(false);
    await expect(server.mcp.verify("test", { n: limit }, call._meta)).resolves.toEqual({ n: limit });
  });

  it.each([
    [{}, { target: null }],
    [{ items: [1, 2] }, { items: [null, 1, 2] }],
    [{ items: [[1, 2]] }, { items: [[1, null, 2]] }],
    [{ target: null }, {}],
  ])("rejects null insertion or removal (%j -> %j)", async (original, changed) => {
    const issuer = createTenuo({ root: createTenuo.devRoot() });
    const session = issuer.session({ allow: { test: {} } });
    const wire = exportSession(session);
    const server = createTenuo({ trustedRoots: [createTenuo.publicKeyFromHex(wire.root_hex)] });
    const call = issuer.mcp.attach(session, "test", original);
    await expect(server.mcp.verify("test", changed, call._meta)).rejects.toMatchObject({ code: "TENUO_INVALID_POP" });
    await expect(server.mcp.verify("test", original, call._meta)).resolves.toEqual(original);
  });

  it("attaches a warrant and lets a second process verify before execute", async () => {
    const { issuer, session, server } = issuerAndServer();
    const call = issuer.mcp.attach(session, "read_file", { path: "/data/q3.pdf" });
    expect(call.name).toBe("read_file");
    expect(call._meta.tenuo.warrant.length).toBeGreaterThan(0);
    expect(call._meta.tenuo.signature.length).toBeGreaterThan(0);

    let executed: string | undefined;
    const readFile = server.mcp.handler("read_file", async ({ path }: { path: string }) => {
      executed = path;
      return `ok:${path}`;
    });
    await expect(readFile(call.arguments as { path: string }, { _meta: call._meta })).resolves.toBe(
      "ok:/data/q3.pdf",
    );
    expect(executed).toBe("/data/q3.pdf");
  });

  it("denies a path outside the warrant and never runs the handler", async () => {
    const { issuer, session, server } = issuerAndServer();
    expect(() => issuer.mcp.attach(session, "read_file", { path: "/etc/passwd" })).toThrow(
      AuthorizationDeniedError,
    );

    const allowed = issuer.mcp.attach(session, "read_file", { path: "/data/q3.pdf" });
    const forged = { ...allowed, arguments: { path: "/etc/passwd" } };
    let executed = false;
    const readFile = server.mcp.handler("read_file", async () => {
      executed = true;
      return "leaked";
    });
    await expect(readFile(forged.arguments, { _meta: forged._meta })).rejects.toMatchObject({
      code: "TENUO_INVALID_POP",
    });
    expect(executed).toBe(false);
  });

  it("rejects a handler policy typo instead of asking for execute", () => {
    const { server } = issuerAndServer();
    expect(() =>
      server.mcp.handler("read_file", { allowed: { path: under("/data") } } as never, async () => ""),
    ).toThrow(/unknown key 'allowed'/);
  });

  it("rejects an exact replayed PoP when a nonceStore is set", async () => {
    const { issuer, session, server } = issuerAndServer();
    const store = memoryNonceStore();
    const call = issuer.mcp.attach(session, "read_file", { path: "/data/q3.pdf" });
    await expect(server.mcp.verify(call.name, call.arguments, call._meta, { nonceStore: store })).resolves.toEqual({
      path: "/data/q3.pdf",
    });
    await expect(server.mcp.verify(call.name, call.arguments, call._meta, { nonceStore: store })).rejects.toMatchObject({
      code: "TENUO_INVALID_POP",
      message: expect.stringMatching(/replay/),
    });
    const other = issuer.mcp.attach(session, "read_file", { path: "/data/other.txt" });
    await expect(server.mcp.verify(other.name, other.arguments, other._meta, { nonceStore: store })).resolves.toEqual({
      path: "/data/other.txt",
    });
  });

  it("rejects re-encoded replays of the same PoP", async () => {
    const { issuer, session, server } = issuerAndServer();
    const store = memoryNonceStore();
    const call = issuer.mcp.attach(session, "read_file", { path: "/data/q3.pdf" });
    const signature = call._meta.tenuo.signature;
    const variants = [
      `${signature.slice(0, 20)}\n${signature.slice(20)}`,
      `${signature.slice(0, 20)} ${signature.slice(20)}`,
      `${signature.slice(0, 20)}\t${signature.slice(20)}`,
      Buffer.from(signature, "base64").toString("base64url"),
    ];

    await server.mcp.verify(call.name, call.arguments, call._meta, { nonceStore: store });
    for (const reencoded of variants) {
      const meta = {
        tenuo: { ...call._meta.tenuo, signature: reencoded },
      };
      await expect(
        server.mcp.verify(call.name, call.arguments, meta, { nonceStore: store }),
      ).rejects.toMatchObject({
        code: "TENUO_INVALID_POP",
        message: expect.stringMatching(/replay/),
      });
    }
  });

  it("passes a canonical signature key to custom nonce stores", async () => {
    const { issuer, session, server } = issuerAndServer();
    const call = issuer.mcp.attach(session, "read_file", { path: "/data/q3.pdf" });
    const keys: string[] = [];
    const store = {
      checkAndRecord(key: string) {
        keys.push(key);
        return true;
      },
    };
    await server.mcp.verify(call.name, call.arguments, call._meta, { nonceStore: store });
    const signature = call._meta.tenuo.signature;
    const meta = {
      tenuo: {
        ...call._meta.tenuo,
        signature: Buffer.from(signature, "base64").toString("base64url"),
      },
    };
    await server.mcp.verify(call.name, call.arguments, meta, { nonceStore: store });

    expect(keys).toHaveLength(2);
    expect(keys[0]).toMatch(/^tenuo-pop-v1:[0-9a-f]{128}$/);
    expect(keys[1]).toBe(keys[0]);
  });

  it("emits a receipt when a nonce store rejects a replay", async () => {
    const { issuer, session, server } = issuerAndServer();
    const store = memoryNonceStore();
    const receipts: string[] = [];
    const onReceipt = (receipt: string) => {
      receipts.push(receipt);
    };
    const call = issuer.mcp.attach(session, "read_file", { path: "/data/q3.pdf" });
    await server.mcp.verify(call.name, call.arguments, call._meta, { nonceStore: store, onReceipt });
    await expect(
      server.mcp.verify(call.name, call.arguments, call._meta, { nonceStore: store, onReceipt }),
    ).rejects.toMatchObject({
      code: "TENUO_INVALID_POP",
      message: expect.stringMatching(/replay/),
    });
    expect(receipts).toHaveLength(2);
    expect(verifyReceipt(receipts[0]!)).toMatchObject({ authentic: true, outcome: "allow" });
    expect(verifyReceipt(receipts[1]!)).toMatchObject({ authentic: true, outcome: "allow" });
  });

  it("awaits an async nonceStore and fails closed when it rejects", async () => {
    const { issuer, session, server } = issuerAndServer();
    const seen = new Set<string>();
    const store = {
      async checkAndRecord(popSignature: string) {
        if (seen.has(popSignature)) {
          return false;
        }
        seen.add(popSignature);
        return true;
      },
    };
    const call = issuer.mcp.attach(session, "read_file", { path: "/data/q3.pdf" });
    await expect(server.mcp.verify(call.name, call.arguments, call._meta, { nonceStore: store })).resolves.toEqual({
      path: "/data/q3.pdf",
    });
    await expect(server.mcp.verify(call.name, call.arguments, call._meta, { nonceStore: store })).rejects.toMatchObject({
      code: "TENUO_INVALID_POP",
    });
    const seenErrors: unknown[] = [];
    const broken = {
      async checkAndRecord() {
        throw new Error("redis://user:secret@host/0");
      },
    };
    const other = issuer.mcp.attach(session, "read_file", { path: "/data/other.txt" });
    await expect(
      server.mcp.verify(other.name, other.arguments, other._meta, {
        nonceStore: broken,
        onNonceStoreError: (error) => {
          seenErrors.push(error);
        },
      }),
    ).rejects.toMatchObject({
      message: "Replay store unavailable",
      cause: expect.objectContaining({ message: "redis://user:secret@host/0" }),
    });
    expect(seenErrors).toEqual([expect.objectContaining({ message: "redis://user:secret@host/0" })]);
  });

  it("rejects a mixed option typo instead of ignoring it", () => {
    const { server } = issuerAndServer();
    expect(() =>
      server.mcp.handler(
        "read_file",
        { allow: { path: under("/data") }, nonceStroe: memoryNonceStore() } as never,
        async () => "",
      ),
    ).toThrow(/unknown key 'nonceStroe'/);
  });

  it("fails closed without _meta.tenuo", async () => {
    const server = createTenuo({
      trustedRoots: [
        createTenuo.publicKeyFromHex("8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"),
      ],
    });
    await expect(server.mcp.verify("read_file", { path: "/data/q3.pdf" }, {})).rejects.toThrow(
      TenuoConfigurationError,
    );
    expect(server.mcp.jsonRpcError(new TenuoConfigurationError("missing"))).toMatchObject({
      code: -32001,
    });
  });

  it("maps denial, approval-required, and canonicalization onto JSON-RPC codes", () => {
    const tenuo = createTenuo({ root: createTenuo.devRoot() });
    expect(tenuo.mcp.jsonRpcError(new ApprovalRequiredError("transfer", 2, 0))).toMatchObject({
      code: -32002,
      data: { tenuo: { code: "TENUO_APPROVAL_REQUIRED" } },
    });
    expect(
      tenuo.mcp.jsonRpcError(new AuthorizationDeniedError("TENUO_INVALID_POP", "bad pop")),
    ).toMatchObject({
      code: -32001,
      data: { tenuo: { code: "TENUO_INVALID_POP" } },
    });
    expect(
      tenuo.mcp.jsonRpcError(new TenuoError("TENUO_CANONICALIZATION", "not a constraint value")),
    ).toMatchObject({
      code: -32602,
      data: { tenuo: { code: "TENUO_CANONICALIZATION" } },
    });
  });

  it("rejects the wrong tool name on a valid envelope", async () => {
    const { issuer, session, server } = issuerAndServer();
    expect(() => issuer.mcp.attach(session, "write_file", { path: "/data/q3.pdf" })).toThrow(
      AuthorizationDeniedError,
    );
    const call = issuer.mcp.attach(session, "read_file", { path: "/data/q3.pdf" });
    await expect(server.mcp.verify("write_file", call.arguments, call._meta)).rejects.toThrow(TenuoError);
  });

  it("rejects a tampered warrant or signature", async () => {
    const { issuer, session, server } = issuerAndServer();
    const call = issuer.mcp.attach(session, "read_file", { path: "/data/q3.pdf" });
    await expect(
      server.mcp.verify(call.name, call.arguments, {
        tenuo: { warrant: flipWire(call._meta.tenuo.warrant), signature: call._meta.tenuo.signature },
      }),
    ).rejects.toThrow(TenuoError);
    await expect(
      server.mcp.verify(call.name, call.arguments, {
        tenuo: { warrant: call._meta.tenuo.warrant, signature: flipWire(call._meta.tenuo.signature) },
      }),
    ).rejects.toThrow(TenuoError);
  });

  it("verifies a narrowed chain from another process", async () => {
    const issuer = createTenuo({ root: createTenuo.devRoot() });
    const parent = issuer.session({
      allow: { read_file: { path: under("/data") } },
    });
    const reports = issuer.narrow(parent, { path: under("/data/reports") });
    const leaked = exportSession(reports);
    expect(leaked.warrants).toHaveLength(2);
    const server = createTenuo({
      trustedRoots: [createTenuo.publicKeyFromHex(leaked.root_hex)],
    });

    const inside = issuer.mcp.attach(reports, "read_file", { path: "/data/reports/q3.pdf" });
    await expect(server.mcp.verify(inside.name, inside.arguments, inside._meta)).resolves.toMatchObject({
      path: "/data/reports/q3.pdf",
    });
    expect(() => issuer.mcp.attach(reports, "read_file", { path: "/data/other.txt" })).toThrow(
      AuthorizationDeniedError,
    );
    const parentCall = issuer.mcp.attach(parent, "read_file", { path: "/data/other.txt" });
    await expect(server.mcp.verify(parentCall.name, parentCall.arguments, parentCall._meta)).resolves.toMatchObject({
      path: "/data/other.txt",
    });
  });

  it("denies a revoked warrant on verify", async () => {
    const ctx = devContext();
    const session = wrapSession(
      ctx.mint({ read_file: { path: { kind: "under", root: "/data" } } }, 300),
    );
    const leaked = exportSession(session);
    const leafId = warrantIds(session)[0];
    if (leafId === undefined) {
      throw new Error("expected a warrant id");
    }
    const srl = signRevocationList(ctx, [leafId]);
    const client = createTenuo({
      trustedRoots: [createTenuo.publicKeyFromHex(leaked.root_hex)],
    });
    const imported = client.sessionFromWire({
      warrant: leaked.warrants,
      holderKey: createTenuo.holderKeyFromHex(leaked.holder_hex),
    });
    const call = client.mcp.attach(imported, "read_file", { path: "/data/q3.pdf" });
    const server = createTenuo({
      trustedRoots: [createTenuo.publicKeyFromHex(leaked.root_hex)],
      revocationList: srl,
    });
    await expect(server.mcp.verify(call.name, call.arguments, call._meta)).rejects.toMatchObject({
      code: "TENUO_REVOKED",
    });
  });

  it("attaches signed approvals so a gated tool verifies on the server", async () => {
    const issuer = createTenuo({ root: createTenuo.devRoot() });
    const session = issuer.session({
      allow: { read_file: { path: under("/data") } },
      requireApproval: {
        approvers: [
          createTenuo.publicKeyFromHex(APPROVER1_PUB),
          createTenuo.publicKeyFromHex(APPROVER2_PUB),
        ],
        min: 2,
      },
    });
    const args = { path: "/data/q3.pdf" };
    expect(() => issuer.mcp.attach(session, "read_file", args)).toThrow(ApprovalRequiredError);

    const one = signApproval(session, "read_file", args, APPROVER1_SECRET);
    expect(() => issuer.mcp.attach(session, "read_file", args, { approvals: [one] })).toThrow(
      AuthorizationDeniedError,
    );

    const two = signApproval(session, "read_file", args, APPROVER2_SECRET);
    const call = issuer.mcp.attach(session, "read_file", args, { approvals: [one, two] });
    expect(call._meta.tenuo.approvals).toHaveLength(2);

    const leaked = exportSession(session);
    const server = createTenuo({
      trustedRoots: [createTenuo.publicKeyFromHex(leaked.root_hex)],
    });
    const readFile = server.mcp.handler("read_file", async ({ path }: { path: string }) => path);
    await expect(readFile(call.arguments as { path: string }, { _meta: call._meta })).resolves.toBe(
      "/data/q3.pdf",
    );
  });

  it("accepts a replayed approved envelope unless nonceStore is set", async () => {
    const issuer = createTenuo({ root: createTenuo.devRoot() });
    const session = issuer.session({
      allow: { read_file: { path: under("/data") } },
      requireApproval: {
        approvers: [
          createTenuo.publicKeyFromHex(APPROVER1_PUB),
          createTenuo.publicKeyFromHex(APPROVER2_PUB),
        ],
        min: 2,
      },
    });
    const args = { path: "/data/q3.pdf" };
    const call = issuer.mcp.attach(session, "read_file", args, {
      approvals: [
        signApproval(session, "read_file", args, APPROVER1_SECRET),
        signApproval(session, "read_file", args, APPROVER2_SECRET),
      ],
    });
    const leaked = exportSession(session);
    const server = createTenuo({
      trustedRoots: [createTenuo.publicKeyFromHex(leaked.root_hex)],
    });

    await expect(server.mcp.verify(call.name, call.arguments, call._meta)).resolves.toEqual(args);
    await expect(server.mcp.verify(call.name, call.arguments, call._meta)).resolves.toEqual(args);

    const store = memoryNonceStore();
    await expect(
      server.mcp.verify(call.name, call.arguments, call._meta, { nonceStore: store }),
    ).resolves.toEqual(args);
    await expect(
      server.mcp.verify(call.name, call.arguments, call._meta, { nonceStore: store }),
    ).rejects.toMatchObject({
      code: "TENUO_INVALID_POP",
      message: expect.stringMatching(/replay/),
    });
  });

  it("snapshots approvals before async replay admission yields", async () => {
    const issuer = createTenuo({ root: createTenuo.devRoot() });
    const session = issuer.session({
      allow: { read_file: { path: under("/data") } },
      requireApproval: {
        approvers: [createTenuo.publicKeyFromHex(APPROVER1_PUB)],
        min: 1,
      },
    });
    const args = { path: "/data/q3.pdf" };
    const approval = signApproval(session, "read_file", args, APPROVER1_SECRET);
    const now = Date.now();
    vi.spyOn(Date, "now").mockReturnValue(now);
    const first = issuer.mcp.attach(session, "read_file", args, { approvals: [approval] });
    const mutableApprovals = first._meta.tenuo.approvals as string[];
    const backing = memoryNonceStore();
    let calls = 0;
    const store = {
      checkAndRecord: async (key: string) => {
        calls += 1;
        if (calls === 1) {
          mutableApprovals.length = 0;
          await Promise.resolve();
        }
        return backing.checkAndRecord(key);
      },
    };
    const leaked = exportSession(session);
    const server = createTenuo({ trustedRoots: [createTenuo.publicKeyFromHex(leaked.root_hex)] });

    await expect(server.mcp.verify(first.name, first.arguments, first._meta, { nonceStore: store })).resolves.toEqual(args);
    vi.mocked(Date.now).mockReturnValue(now + 30_000);
    const replay = issuer.mcp.attach(session, "read_file", args, { approvals: [approval] });
    await expect(
      server.mcp.verify(replay.name, replay.arguments, replay._meta, { nonceStore: store }),
    ).rejects.toMatchObject({ code: "TENUO_INSUFFICIENT_APPROVALS" });
    vi.restoreAllMocks();
  });

  it("emits receipts on attach and verify without treating them as allow", async () => {
    const { issuer, session, server } = issuerAndServer();
    const attached: string[] = [];
    const verified: string[] = [];
    const call = issuer.mcp.attach(session, "read_file", { path: "/data/q3.pdf" }, {
      onReceipt: (receipt) => { attached.push(receipt); },
    });
    await server.mcp.verify(call.name, call.arguments, call._meta, {
      onReceipt: (receipt) => { verified.push(receipt); },
    });
    expect(attached).toHaveLength(1);
    expect(verified).toHaveLength(1);
    expect(verifyReceipt(attached[0]!)).toMatchObject({ authentic: true, outcome: "allow" });
    expect(verifyReceipt(verified[0]!)).toMatchObject({ authentic: true, outcome: "allow" });
  });

  it("forwards handler onReceipt to verify", async () => {
    const { issuer, session, server } = issuerAndServer();
    const receipts: string[] = [];
    const call = issuer.mcp.attach(session, "read_file", { path: "/data/q3.pdf" });
    const readFile = server.mcp.handler(
      "read_file",
      { onReceipt: (receipt) => { receipts.push(receipt); } },
      async ({ path }: { path: string }) => path,
    );
    await expect(readFile(call.arguments as { path: string }, { _meta: call._meta })).resolves.toBe(
      "/data/q3.pdf",
    );
    expect(receipts).toHaveLength(1);
    expect(verifyReceipt(receipts[0]!)).toMatchObject({ authentic: true, outcome: "allow" });
  });

  it("reads _meta from extra.meta (MCP 1.x) as well as extra._meta", async () => {
    const { issuer, session, server } = issuerAndServer();
    const call = issuer.mcp.attach(session, "read_file", { path: "/data/q3.pdf" });
    const readFile = server.mcp.handler("read_file", async ({ path }: { path: string }) => path);
    await expect(readFile(call.arguments as { path: string }, { meta: call._meta })).resolves.toBe(
      "/data/q3.pdf",
    );
  });

  it("ANDs a handler allow ceiling with a broader presented warrant", async () => {
    const { issuer, session, server } = issuerAndServer();
    const call = issuer.mcp.attach(session, "read_file", { path: "/data/other.txt" });
    let executed = false;
    const readFile = server.mcp.handler(
      "read_file",
      { allow: { path: under("/data/reports") } },
      async ({ path }: { path: string }) => {
        executed = true;
        return path;
      },
    );
    await expect(readFile(call.arguments as { path: string }, { _meta: call._meta })).rejects.toMatchObject({
      code: "TENUO_CONSTRAINT_VIOLATION",
    });
    expect(executed).toBe(false);

    const inside = issuer.mcp.attach(session, "read_file", { path: "/data/reports/q3.pdf" });
    await expect(readFile(inside.arguments as { path: string }, { _meta: inside._meta })).resolves.toBe(
      "/data/reports/q3.pdf",
    );
    expect(executed).toBe(true);
  });

  it("ANDs verify() allow with a broader presented warrant", async () => {
    const { issuer, session, server } = issuerAndServer();
    const outside = issuer.mcp.attach(session, "read_file", { path: "/data/other.txt" });
    await expect(
      server.mcp.verify(outside.name, outside.arguments, outside._meta, {
        allow: { path: under("/data/reports") },
      }),
    ).rejects.toThrow(AuthorizationDeniedError);
    const inside = issuer.mcp.attach(session, "read_file", { path: "/data/reports/q3.pdf" });
    await expect(
      server.mcp.verify(inside.name, inside.arguments, inside._meta, {
        allow: { path: under("/data/reports") },
      }),
    ).resolves.toEqual({ path: "/data/reports/q3.pdf" });
  });

  it("isolates a throwing onReceipt from authorize and execute", async () => {
    const { issuer, session, server } = issuerAndServer();
    const call = issuer.mcp.attach(session, "read_file", { path: "/data/q3.pdf" }, {
      onReceipt: () => {
        throw new Error("receipt hook exploded");
      },
    });
    expect(call.name).toBe("read_file");
    await expect(
      server.mcp.verify(call.name, call.arguments, call._meta, {
        onReceipt: () => {
          throw new Error("verify receipt hook exploded");
        },
      }),
    ).resolves.toEqual({ path: "/data/q3.pdf" });
  });

  it("treats an empty handler allow as no extra ceiling", async () => {
    const { issuer, session, server } = issuerAndServer();
    const call = issuer.mcp.attach(session, "read_file", { path: "/data/other.txt" });
    const readFile = server.mcp.handler("read_file", { allow: {} }, async ({ path }: { path: string }) => path);
    await expect(readFile(call.arguments as { path: string }, { _meta: call._meta })).resolves.toBe(
      "/data/other.txt",
    );
  });

  it("checks a null argument under its name, like any other value", async () => {
    const run = async (allow: Record<string, unknown>, args: Record<string, unknown>) => {
      const issuer = createTenuo({ root: createTenuo.devRoot() });
      const session = issuer.session({ allow: { read_file: allow } } as never);
      const server = createTenuo({
        trustedRoots: [createTenuo.publicKeyFromHex(exportSession(session).root_hex)],
      });
      const call = issuer.mcp.attach(session, "read_file", args);
      const readFile = server.mcp.handler("read_file", async (received: Record<string, unknown>) => received);
      return readFile(args, { _meta: call._meta });
    };
    const args = { path: "/data/q3.pdf", max_size: null };
    // The warrant names only `path`: `max_size` is refused as null, as it would be as 5,
    // so the handler never receives a value the decision did not cover.
    await expect(run({ path: under("/data") }, args)).rejects.toMatchObject({
      code: "TENUO_CONSTRAINT_VIOLATION",
    });
    // Named in the warrant, the null is checked under that name and reaches the handler as sent.
    await expect(run({ path: under("/data"), max_size: wildcard() }, args)).resolves.toEqual(args);
    // A null inside a list is checked in its place too.
    await expect(
      run({ path: under("/data"), tags: subset(["a", "b"]) }, { path: "/data/q3.pdf", tags: ["a"] }),
    ).resolves.toEqual({ path: "/data/q3.pdf", tags: ["a"] });
    await expect(
      run({ path: under("/data"), tags: subset(["a", "b"]) }, { path: "/data/q3.pdf", tags: ["a", null] }),
    ).rejects.toMatchObject({ code: "TENUO_CONSTRAINT_VIOLATION" });
  });
});

describe("mcp smoke", () => {
  it("runs the quarterly-close scenario: narrow, deny, approval, and forged args", async () => {
    const { runMcpSmoke } = await import("../examples/mcp/scenario.ts");
    const result = await runMcpSmoke();
    expect(result.listed).toEqual(["q3-customers.md", "q3-revenue.md"]);
    expect(result.emailed).toMatchObject({ to: "finance@acme.com" });
    expect(result.denials.map((denial) => denial.code)).toEqual([
      "TENUO_CONSTRAINT_VIOLATION",
      "TENUO_CONSTRAINT_VIOLATION",
      "TENUO_APPROVAL_REQUIRED",
      "TENUO_INVALID_POP",
    ]);
  });
});

describe("presented-path receipts", () => {
  it("commits to the invocation on the MCP host path too", async () => {
    const tenuo = createTenuo({ root: createTenuo.devRoot() });
    const session = tenuo.session({ allow: { read_file: { path: under("/data") } } });
    const call = tenuo.mcp.attach(session, "read_file", { path: "/data/q3.pdf" });

    let wire = "";
    await tenuo.mcp.verify(call.name, call.arguments, call._meta, {
      onReceipt: (receipt: string) => {
        wire = receipt;
      },
    });

    // authorizePresented had the invocation in hand and used to discard it —
    // host receipts recorded that a decision happened without committing to
    // what it was made over, and the verify surface hid the gap.
    const receipt = verifyReceipt(wire);
    expect(receipt.request_hash).toBeDefined();
    expect(receipt.request_hash).toHaveLength(64);
  });

  it("commits to what was requested even on a denial", async () => {
    const tenuo = createTenuo({ root: createTenuo.devRoot() });
    const session = tenuo.session({ allow: { read_file: { path: under("/data") } } });
    const call = tenuo.mcp.attach(session, "read_file", { path: "/data/q3.pdf" });

    let wire = "";
    await tenuo.mcp
      .verify("wrong_tool", call.arguments, call._meta, {
        onReceipt: (receipt: string) => {
          wire = receipt;
        },
      })
      .catch(() => undefined);

    const receipt = verifyReceipt(wire);
    expect(receipt.outcome).toBe("deny");
    expect(receipt.request_hash).toBeDefined();
  });
});
