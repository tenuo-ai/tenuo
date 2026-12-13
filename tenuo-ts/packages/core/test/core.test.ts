import { createHash } from "node:crypto";
import { describe, expect, expectTypeOf, it } from "vitest";
import {
  all,
  anyOf,
  ApprovalRequiredError,
  AuthorizationDeniedError,
  approvalRequirement,
  cel,
  cidr,
  contains,
  createTenuo,
  diagnoseConstraints,
  email,
  evaluateApprovalGates,
  exact,
  inspectApprovalGate,
  max,
  min,
  notOneOf,
  oneOf,
  pathGlob,
  pattern,
  range,
  regex,
  shlex,
  subset,
  TenuoConfigurationError,
  TenuoError,
  under,
  urlPattern,
  urlSafe,
} from "../src/index.ts";
import type {
  AllowPolicy,
  ExecuteOptions,
  ProtectedTool,
  ToolLike,
  ToolPolicy,
} from "../src/index.ts";
import {
  devContext,
  exportSession,
  signApproval,
  signRevocationList,
  verifyReceipt,
  verifyReceiptChain,
  warrantIds,
  wrapSession,
} from "../src/testkit.ts";
import { APPROVER1_PUB, APPROVER1_SECRET, APPROVER2_PUB, APPROVER2_SECRET } from "./vectors/spec.ts";

describe("ProtectedTool types", () => {
  it("intersects the original execute context and returns a Promise", () => {
    type Inner = {
      description: string;
      execute: (args: { path: string }, options?: { abortSignal?: AbortSignal }) => string;
    };
    type Wrapped = ProtectedTool<Inner>;
    type Ctx = NonNullable<Parameters<Wrapped["execute"]>[1]>;
    expectTypeOf<Ctx>().toMatchTypeOf<ExecuteOptions & { abortSignal?: AbortSignal }>();
    expectTypeOf<Ctx>().toHaveProperty("session");
    expectTypeOf<Ctx>().toHaveProperty("abortSignal");
    expectTypeOf<ReturnType<Wrapped["execute"]>>().toEqualTypeOf<Promise<string>>();
  });
});

describe("ToolPolicy types", () => {
  it("binds allow fields to tool argument keys", () => {
    const tenuo = createTenuo({ root: createTenuo.devRoot() });
    const wrapped = tenuo.tool(
      {
        execute: async (
          { path }: { path: string; encoding?: string },
          _options?: { abortSignal?: AbortSignal },
        ) => path,
      },
      { capability: "read_file", allow: { path: under("/data") } },
    );

    tenuo.tool(
      { execute: async ({ encoding }: { path: string; encoding?: string }) => encoding },
      { capability: "read_optional", allow: { encoding: exact("utf8") } },
    );
    tenuo.tool(
      { execute: async ({ path }: { path: string }) => path },
      { capability: "read_unrestricted", allow: {} },
    );

    type Ctx = NonNullable<Parameters<typeof wrapped.execute>[1]>;
    expectTypeOf<Ctx>().toMatchTypeOf<ExecuteOptions & { abortSignal?: AbortSignal }>();
    expectTypeOf<ReturnType<typeof wrapped.execute>>().toEqualTypeOf<Promise<string>>();
  });

  it("rejects unknown literal policy fields", () => {
    const tenuo = createTenuo({ root: createTenuo.devRoot() });
    tenuo.tool(
      { execute: async ({ path }: { path: string }) => path },
      {
        capability: "read_file",
        allow: {
          // @ts-expect-error -- tool policies reject unknown literal fields
          paht: under("/data"),
        },
      },
    );
  });

  it("keeps bare and no-argument policies open without admitting undefined", () => {
    const policy: ToolPolicy = { allow: { path: under("/data") } };
    expectTypeOf(policy.allow).toEqualTypeOf<AllowPolicy>();

    const tenuo = createTenuo({ root: createTenuo.devRoot() });
    tenuo.tool(
      { execute: async () => "ok" },
      { capability: "read_file", allow: { path: under("/data") } },
    );

    const invalid: ToolPolicy = {
      allow: {
        // @ts-expect-error -- bare policies reject undefined constraints
        path: undefined,
      },
    };
    expectTypeOf(invalid).toEqualTypeOf<ToolPolicy>();
  });

  it("rejects unknown fields when the whole argument is optional", () => {
    const tenuo = createTenuo({ root: createTenuo.devRoot() });
    tenuo.tool(
      { execute: async (args?: { path: string }) => args?.path },
      {
        capability: "read_file",
        allow: {
          // @ts-expect-error -- optional tool arguments still restrict policy fields
          paht: under("/data"),
        },
      },
    );
  });

  it("keeps broad argument policies constraint-typed", () => {
    const tenuo = createTenuo({ root: createTenuo.devRoot() });
    tenuo.tool(
      { execute: async (args: unknown) => args },
      {
        capability: "unknown_args",
        allow: {
          // @ts-expect-error -- broad arguments still require constraint expressions
          bad: 1,
        },
      },
    );
    tenuo.tool(
      { execute: async (args: {}) => args },
      {
        capability: "empty_args",
        allow: {
          // @ts-expect-error -- empty-key arguments fall back to AllowPolicy
          bad: 1,
        },
      },
    );
    tenuo.tool(
      { execute: async (args: Record<string, never>) => args },
      {
        capability: "indexed_args",
        allow: {
          // @ts-expect-error -- indexed arguments reject undefined constraints
          bad: undefined,
        },
      },
    );
    tenuo.tool(
      { execute: async (args: Record<number, never>) => args },
      {
        capability: "numeric_args",
        allow: {
          // @ts-expect-error -- numeric index arguments reject undefined constraints
          0: undefined,
        },
      },
    );
  });

  it("uses all keys from union argument types", () => {
    type ReadArgs =
      | { kind: "file"; path: string }
      | { kind: "url"; url: string };
    const tenuo = createTenuo({ root: createTenuo.devRoot() });
    tenuo.tool(
      { execute: async (args: ReadArgs) => args.kind },
      {
        capability: "read",
        allow: { path: under("/data"), url: exact("https://example.com") },
      },
    );
    tenuo.tool(
      { execute: async (args: ReadArgs) => args.kind },
      {
        capability: "read",
        allow: {
          // @ts-expect-error -- union policies reject fields absent from every member
          paht: under("/data"),
        },
      },
    );
  });

  it("does not infer constraint compatibility from field value types", () => {
    const tenuo = createTenuo({ root: createTenuo.devRoot() });
    tenuo.tool(
      { execute: async ({ count }: { count: number }) => count },
      { capability: "count", allow: { count: under("/data") } },
    );
  });
});

describe("createTenuo", () => {
  it("rejects an empty trust set", () => {
    expect(() => createTenuo({})).toThrow(TenuoConfigurationError);
    expect(() => createTenuo({})).toThrow(/trustedRoots/);
  });

  it("ready() succeeds once WASM is built", () => {
    const tenuo = createTenuo({ root: createTenuo.devRoot() });
    expect(() => tenuo.ready()).not.toThrow();
  });

  it("cannot mint a session without a local issuer", () => {
    const tenuo = createTenuo({
      trustedRoots: [
        createTenuo.publicKeyFromHex(
          "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c",
        ),
      ],
    });
    expect(() => tenuo.session({ allow: { read_file: { path: under("/data") } } })).toThrow(
      /local issuer/,
    );
  });

  it("fails closed when publicKeyFromEnv is missing", () => {
    const previous = process.env.TENUO_MISSING_ROOT;
    delete process.env.TENUO_MISSING_ROOT;
    expect(() => createTenuo.publicKeyFromEnv("TENUO_MISSING_ROOT")).toThrow(/not set or empty/);
    if (previous !== undefined) {
      process.env.TENUO_MISSING_ROOT = previous;
    }
  });

  it("fails closed when holderKeyFromEnv is missing", () => {
    const previous = process.env.TENUO_MISSING_HOLDER;
    delete process.env.TENUO_MISSING_HOLDER;
    expect(() => createTenuo.holderKeyFromEnv("TENUO_MISSING_HOLDER")).toThrow(/not set or empty/);
    if (previous !== undefined) {
      process.env.TENUO_MISSING_HOLDER = previous;
    }
  });

  it("reads a holder secret from the environment at call time", () => {
    process.env.TENUO_TEST_HOLDER = "02".repeat(32);
    expect(createTenuo.holderKeyFromEnv("TENUO_TEST_HOLDER")).toEqual(
      createTenuo.holderKeyFromHex("02".repeat(32)),
    );
    delete process.env.TENUO_TEST_HOLDER;
  });

  it("refuses a session with neither tools nor allow", () => {
    const tenuo = createTenuo({ root: createTenuo.devRoot() });
    expect(() => tenuo.session({})).toThrow(/tools from tenuo\.tool\(\)|capability in allow/);
  });

  it("disables devRoot unless NODE_ENV is development or test", () => {
    const previousEnv = process.env.NODE_ENV;
    const previousAllow = process.env.TENUO_ALLOW_DEV;
    delete process.env.TENUO_ALLOW_DEV;
    try {
      process.env.NODE_ENV = "production";
      expect(() => createTenuo.devRoot()).toThrow(/Unset NODE_ENV is not treated as development/);
      expect(() => createTenuo({ root: { kind: "dev-root" } })).toThrow(
        /Unset NODE_ENV is not treated as development/,
      );
      delete process.env.NODE_ENV;
      expect(() => createTenuo.devRoot()).toThrow(/Unset NODE_ENV is not treated as development/);
      expect(createTenuo.devRoot({ allowInProduction: true })).toEqual({
        kind: "dev-root",
        allowInProduction: true,
      });
      process.env.TENUO_ALLOW_DEV = "1";
      expect(createTenuo.devRoot()).toEqual({ kind: "dev-root" });
    } finally {
      if (previousEnv === undefined) {
        delete process.env.NODE_ENV;
      } else {
        process.env.NODE_ENV = previousEnv;
      }
      if (previousAllow === undefined) {
        delete process.env.TENUO_ALLOW_DEV;
      } else {
        process.env.TENUO_ALLOW_DEV = previousAllow;
      }
    }
  });

  it("rejects wrapping the same tool twice", () => {
    const tenuo = createTenuo({ root: createTenuo.devRoot() });
    const inner = { execute: async ({ path }: { path: string }) => path };
    const readFile = tenuo.tool(inner, { capability: "read_file", allow: { path: under("/data") } });
    expect(() =>
      tenuo.tool(inner, { capability: "read_file", allow: { path: under("/data/reports") } }),
    ).toThrow(/already wrapped/);
    expect(() =>
      tenuo.tool(readFile, { capability: "read_file", allow: { path: under("/data") } }),
    ).toThrow(/already wrapped/);
  });

  it("derives capability names from tool name or id when policy.capability is absent or empty", () => {
    const tenuo = createTenuo({ root: createTenuo.devRoot() });
    const named = tenuo.tool(
      { name: "read_file", execute: async () => "named" },
      { capability: "", allow: {} },
    );
    const identified = tenuo.tool(
      { name: "", id: "search", execute: async () => "identified" },
      { allow: {} },
    );

    expect(
      tenuo.session({ tools: [named, identified], allow: { read_file: {}, search: {} } }).inspect().tools,
    ).toEqual([
      "read_file",
      "search",
    ]);
    expect(() => tenuo.tool({ execute: async () => "unnamed" }, { allow: {} })).toThrow(
      /needs a capability name/,
    );
    expect(() => tenuo.tool({ id: "", execute: async () => "empty-id" }, { allow: {} })).toThrow(
      /needs a capability name/,
    );
  });
});

describe("actionable delegation diagnostics", () => {
  it("tells the caller how to fix a policy field omitted from allow", async () => {
    const tenuo = createTenuo({ root: createTenuo.devRoot() });
    const send = tenuo.tool(
      { execute: (args: { to: string; body: string }) => args },
      { capability: "send", allow: {} },
    );
    const session = tenuo.session({ allow: { send: { to: exact("ops@example.com") } } });

    await expect(
      tenuo.withSession(session, () => send.execute({ to: "ops@example.com", body: "hello" })),
    ).rejects.toThrow(/name 'body' in allow.*constrained policies reject omitted fields/);
  });

  it("explains that a child constraint cannot widen its parent", () => {
    const tenuo = createTenuo({ root: createTenuo.devRoot() });
    const parent = tenuo.session({ allow: { charge: { amount: max(100) } } });

    expect(() => tenuo.narrow(parent, { charge: { amount: max(200) } })).toThrow(
      /narrow\(\) only accepts a child policy that is equal to or stricter than its parent/,
    );
  });

  it("points an omitted narrow().holder at the receiver key", () => {
    const issuer = createTenuo({ root: createTenuo.devRoot() });
    const parent = issuer.session({ allow: { ping: {} } });
    const child = issuer.narrow(parent, { ping: {} });
    const receiver = createTenuo({ trustedRoots: [issuer.issuerPublicKey()] });

    expect(() => receiver.sessionFromWire({
      warrant: child.toWire(),
      holderKey: createTenuo.generateHolderKey(),
    })).toThrow(/use it\. If this followed narrow\(\), set \{ holder: receiverPublicKey \}.*imports the child/);
  });
});

describe("constraints", () => {
  it("returns deterministic core-owned diagnostics without argument values", () => {
    const tenuo = createTenuo({ root: createTenuo.devRoot() });
    const session = tenuo.session({
      allow: { transfer: { amount: max(200), currency: exact("USD") } },
    });

    const diagnostics = diagnoseConstraints(session.toWire()[0]!, "transfer", {
      amount: 300,
      z_extra: "secret-z",
      a_extra: "secret-a",
    });

    expect(diagnostics).toEqual({
      closedWorld: true,
      violations: [
        {
          field: "a_extra",
          kind: "unknown_field",
          reason: "unknown field not allowed (zero-trust mode)",
        },
        {
          field: "z_extra",
          kind: "unknown_field",
          reason: "unknown field not allowed (zero-trust mode)",
        },
        {
          field: "amount",
          kind: "constraint_mismatch",
          reason: "value is above the allowed maximum",
        },
        {
          field: "currency",
          kind: "missing_required",
          reason: "missing required argument",
        },
      ],
    });
    expect(JSON.stringify(diagnostics)).not.toContain("secret-a");
    expect(JSON.stringify(diagnostics)).not.toContain("secret-z");
  });

  it("builds marker objects for the WASM mapping", () => {
    expect(under("/data")).toEqual({ kind: "under", root: "/data" });
    expect(email({ domain: "acme.com" })).toEqual({ kind: "email", domain: "acme.com" });
    expect(max(500)).toEqual({ kind: "max", value: 500 });
    expect(oneOf(["a", "b"])).toEqual({ kind: "oneOf", values: ["a", "b"] });
    expect(pattern("*@acme.com")).toEqual({ kind: "pattern", pattern: "*@acme.com" });
    expect(pathGlob("/workspace", "*.json")).toEqual({
      kind: "all",
      constraints: [
        { kind: "under", root: "/workspace" },
        { kind: "pattern", pattern: "*.json" },
      ],
    });
  });

  it("keeps path globs inside their traversal-safe root", async () => {
    const tenuo = createTenuo({ root: createTenuo.devRoot() });
    const readJson = tenuo.tool(
      { execute: async ({ path }: { path: string }) => path },
      { capability: "read_json", allow: { path: pathGlob("/workspace", "*.json") } },
    );
    const session = tenuo.session({ tools: [readJson] });
    await expect(readJson.execute({ path: "/workspace/reports/q3.json" }, { session })).resolves.toBe(
      "/workspace/reports/q3.json",
    );

    // Containment is decided after normalization, not by a textual prefix:
    // each of these matches the `*.json` glob and must still be refused.
    for (const path of [
      "../../etc/passwd.json",
      "/workspace/../etc/passwd.json",
      "/workspace/a/../../etc/passwd.json",
      "/workspace-evil/x.json",
      "/etc/passwd.json",
    ]) {
      await expect(readJson.execute({ path }, { session })).rejects.toMatchObject({
        code: "TENUO_CONSTRAINT_VIOLATION",
        field: "path",
      });
    }

    // The root alone is not a licence to read anything under it.
    await expect(
      readJson.execute({ path: "/workspace/secrets.env" }, { session }),
    ).rejects.toMatchObject({ code: "TENUO_CONSTRAINT_VIOLATION", field: "path" });
  });

  it("applies the path glob to the whole path, not relative to the root", async () => {
    const tenuo = createTenuo({ root: createTenuo.devRoot() });
    const read = (glob: string) =>
      tenuo.tool(
        { execute: async ({ path }: { path: string }) => path },
        { capability: "read_json", allow: { path: pathGlob("/workspace", glob) } },
      );

    // A root-relative looking glob does not match: the value it is tested
    // against is the full path, so it needs to admit the root too.
    const relative = read("reports/*.json");
    await expect(
      relative.execute({ path: "/workspace/reports/q3.json" }, { session: tenuo.session({ tools: [relative] }) }),
    ).rejects.toMatchObject({ code: "TENUO_CONSTRAINT_VIOLATION", field: "path" });

    const absolute = read("/workspace/reports/*.json");
    await expect(
      absolute.execute({ path: "/workspace/reports/q3.json" }, { session: tenuo.session({ tools: [absolute] }) }),
    ).resolves.toBe("/workspace/reports/q3.json");
  });

  it.each<[string, () => unknown, RegExp]>([
    ["under() with a relative root", () => under("data"), /absolute path/],
    ["max() with a non-finite value", () => max(Number.POSITIVE_INFINITY), /finite number/],
    ["min() with NaN", () => min(Number.NaN), /finite number/],
    ["range() with no bounds", () => range({}), /min, max, or both/],
    ["range() with a non-finite bound", () => range({ min: Number.NEGATIVE_INFINITY }), /finite numbers/],
    ["range() with min above max", () => range({ min: 5, max: 1 }), /min must not exceed max/],
    ["oneOf() with no values", () => oneOf([]), /at least one value/],
    ["notOneOf() with no values", () => notOneOf([]), /at least one value/],
    ["pattern() with an empty pattern", () => pattern(""), /non-empty pattern/],
    ["regex() with an empty expression", () => regex(""), /non-empty expression/],
    ["cidr() without a prefix length", () => cidr("10.0.0.0"), /CIDR notation/],
    ["urlPattern() with an empty pattern", () => urlPattern(""), /non-empty pattern/],
    ["shlex() with no allowed commands", () => shlex([]), /at least one allowed command/],
    ["contains() with no values", () => contains([]), /at least one value/],
    ["subset() with no values", () => subset([]), /at least one value/],
    ["anyOf() with no constraints", () => anyOf([]), /at least one constraint/],
    ["all() with no constraints", () => all([]), /at least one constraint/],
    ["cel() with a blank expression", () => cel("   "), /non-empty expression/],
    [
      "urlSafe() with a misspelled option",
      () => urlSafe({ domains: ["example.com"] } as never),
      /unknown option "domains".*allowDomains/,
    ],
    [
      "under() with a misspelled option",
      () => under("/data", { allowEquals: true } as never),
      /unknown option "allowEquals".*allowEqual/,
    ],
    [
      "range() with a misspelled option",
      () => range({ min: 1, maximum: 2 } as never),
      /unknown option "maximum".*max/,
    ],
    [
      "email() with a misspelled option",
      () => email({ domain: "example.com", domains: [] } as never),
      /unknown option "domains".*domain/,
    ],
    ["urlSafe() with a non-object", () => urlSafe("https" as never), /expects an options object/],
  ])("%s throws TenuoConfigurationError", (_label, build, message) => {
    expect(build).toThrow(TenuoConfigurationError);
    expect(build).toThrow(message);
    expect(build).toThrow(
      expect.objectContaining({ code: "TENUO_CONFIGURATION", name: "TenuoConfigurationError" }),
    );
  });

  it("treats null options like omitted options", () => {
    expect(under("/data", null as never)).toEqual({ kind: "under", root: "/data" });
    expect(urlSafe(null as never)).toEqual({ kind: "urlSafe" });
  });

  const mint = (url: unknown) => () =>
    createTenuo({ root: createTenuo.devRoot() }).session({
      allow: { fetch: { url: url as never } },
    });

  it("rejects unknown options in raw constraint objects instead of widening authority", () => {
    expect(mint({ kind: "urlSafe", domains: ["example.com"] })).toThrow(
      /urlSafe: unknown field `domains`.*allowDomains/,
    );
  });

  it("rejects unknown options nested inside not / anyOf / all", () => {
    const inner = { kind: "under", root: "/data", allowEquals: true };
    expect(mint({ kind: "not", constraint: inner })).toThrow(/unknown field `allowEquals`/);
    expect(mint({ kind: "anyOf", constraints: [inner] })).toThrow(/unknown field `allowEquals`/);
    expect(mint({ kind: "all", constraints: [{ kind: "wildcard" }, inner] })).toThrow(
      /unknown field `allowEquals`/,
    );
  });

  it("rejects wrong-typed option values instead of dropping them", () => {
    expect(mint({ kind: "range", min: "10", max: 100 })).toThrow(/range: invalid type: string "10"/);
    expect(mint({ kind: "under", root: "/data", allowEqual: "false" })).toThrow(
      /under: invalid type: string "false"/,
    );
    expect(mint({ kind: "urlSafe", allowDomains: "example.com" })).toThrow(/urlSafe: invalid type/);
  });

  it("applies the same rule to approval-gate when / exempt constraints", () => {
    const gate = (arg: unknown) => () =>
      createTenuo({ root: createTenuo.devRoot() }).session({
        allow: { fetch: { url: urlSafe() } },
        requireApproval: {
          approvers: [createTenuo.publicKeyFromHex(APPROVER1_PUB)],
          min: 1,
          gates: { fetch: { args: { url: arg as never } } },
        },
      });
    const typo = { kind: "urlSafe", domains: ["example.com"] };
    expect(gate({ when: typo })).toThrow(/gates\.fetch\.args\.url\.when: urlSafe: unknown field `domains`/);
    expect(gate({ exempt: typo })).toThrow(/gates\.fetch\.args\.url\.exempt: urlSafe: unknown field `domains`/);
  });
});

describe("errors", () => {
  it("keeps a stable instanceof hierarchy", () => {
    const denied = new AuthorizationDeniedError(
      "TENUO_CONSTRAINT_VIOLATION",
      "blocked",
      "path",
    );
    expect(denied).toBeInstanceOf(TenuoError);
    expect(denied.field).toBe("path");
    expect(denied.code).toBe("TENUO_CONSTRAINT_VIOLATION");

    const approval = new ApprovalRequiredError("send_email", 2, 0);
    expect(approval).toBeInstanceOf(TenuoError);
    expect(approval.code).toBe("TENUO_APPROVAL_REQUIRED");
  });
});

describe("authorize through WASM", () => {
  it("keeps the range denial reason and local diagnostic hint with stable error fields", async () => {
    const tenuo = createTenuo({ root: createTenuo.devRoot() });
    let executions = 0;
    const refund = tenuo.tool(
      { execute: async ({ amount }: { amount: number }) => { executions += 1; return amount; } },
      { capability: "refund", allow: { amount: max(100) } },
    );
    const session = tenuo.session({ tools: [refund] });
    await expect(refund.execute({ amount: 500 }, { session })).rejects.toMatchObject({
      name: "AuthorizationDeniedError",
      code: "TENUO_CONSTRAINT_VIOLATION",
      field: "amount",
      message: expect.stringMatching(
        /value is above the allowed maximum\. Use tenuo\.explain\(session, tool, args\) locally for field-level diagnostics\./,
      ),
    });
    expect(executions).toBe(0);
  });

  it("rejects off-kind exclusion inputs before executing the tool", async () => {
    const tenuo = createTenuo({ root: createTenuo.devRoot() });
    let executions = 0;
    const tool = tenuo.tool(
      { execute: async ({ value }: { value: unknown }) => { executions += 1; return value; } },
      { capability: "check_value", allow: { value: notOneOf(["prod"]) } },
    );
    const session = tenuo.session({ tools: [tool] });
    await expect(tool.execute({ value: "staging" }, { session })).resolves.toBe("staging");
    for (const value of ["prod", ["prod"], [], 5, false, {}, null]) {
      await expect(tool.execute({ value }, { session })).rejects.toThrow(TenuoError);
    }
    expect(executions).toBe(1);
  });

  it("allows a path under the session and denies /etc/passwd without calling execute", async () => {
    const tenuo = createTenuo({ root: createTenuo.devRoot() });
    tenuo.ready();

    let executed: string | undefined;
    const readFile = tenuo.tool(
      {
        execute: async ({ path }: { path: string }) => {
          executed = path;
          return `ok:${path}`;
        },
      },
      { capability: "read_file", allow: { path: under("/data") } },
    );

    const session = tenuo.session({
      allow: { read_file: { path: under("/data") } },
    });

    const allowed = await tenuo.withSession(session, () =>
      readFile.execute({ path: "/data/q3.pdf" }),
    );
    expect(allowed).toBe("ok:/data/q3.pdf");
    expect(executed).toBe("/data/q3.pdf");

    executed = undefined;
    await expect(
      tenuo.withSession(session, () => readFile.execute({ path: "/etc/passwd" })),
    ).rejects.toMatchObject({
      name: "AuthorizationDeniedError",
      code: "TENUO_CONSTRAINT_VIOLATION",
      field: "path",
    });
    expect(executed).toBeUndefined();
  });

  it("rejects extra arguments under a non-empty allow and names the fix", async () => {
    const tenuo = createTenuo({ root: createTenuo.devRoot() });
    const readFile = tenuo.tool(
      { execute: async ({ path }: { path: string }) => path },
      { capability: "read_file", allow: { path: under("/data") } },
    );
    const session = tenuo.session({ tools: [readFile] });
    await expect(
      tenuo.withSession(session, () =>
        readFile.execute({ path: "/data/a.txt", encoding: "utf8" } as { path: string }),
      ),
    ).rejects.toMatchObject({
      code: "TENUO_CONSTRAINT_VIOLATION",
      field: "encoding",
      message: expect.stringMatching(/Zero-trust: name 'encoding' in allow/),
    });
  });

  it("does not forward session, approvals, or onReceipt into the inner tool", async () => {
    const tenuo = createTenuo({ root: createTenuo.devRoot() });
    let seen: unknown;
    const readFile = tenuo.tool(
      {
        execute: async ({ path }: { path: string }, options?: { abortSignal?: AbortSignal }) => {
          seen = options;
          return path;
        },
      },
      { capability: "read_file", allow: { path: under("/data") } },
    );
    const session = tenuo.session({ tools: [readFile] });
    const signal = new AbortController().signal;
    await tenuo.withSession(session, () =>
      readFile.execute(
        { path: "/data/q3.pdf" },
        { session, onReceipt: () => undefined, abortSignal: signal },
      ),
    );
    expect(seen).toEqual({ abortSignal: signal });
  });

  it("maps a garbage warrant to TENUO_CHAIN_INVALID, not configuration", () => {
    const tenuo = createTenuo({
      trustedRoots: [
        createTenuo.publicKeyFromHex("8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"),
      ],
    });
    expect(() =>
      tenuo.sessionFromWire({
        warrant: "not-a-warrant",
        holderKey: createTenuo.holderKeyFromHex("02".repeat(32)),
      }),
    ).toThrow(expect.objectContaining({ code: "TENUO_CHAIN_INVALID", name: "TenuoError" }));
  });

  it("blocks a gated tool until signed approvals are attached", async () => {
    const tenuo = createTenuo({ root: createTenuo.devRoot() });
    let executed: string | undefined;
    const readFile = tenuo.tool(
      {
        execute: async ({ path }: { path: string }) => {
          executed = path;
          return `ok:${path}`;
        },
      },
      { capability: "read_file", allow: { path: under("/data") } },
    );
    const session = tenuo.session({
      allow: { read_file: { path: under("/data") } },
      requireApproval: {
        approvers: [
          createTenuo.publicKeyFromHex(APPROVER1_PUB),
          createTenuo.publicKeyFromHex(APPROVER2_PUB),
        ],
        min: 2,
      },
    });

    await expect(
      tenuo.withSession(session, () => readFile.execute({ path: "/data/q3.pdf" })),
    ).rejects.toMatchObject({
      name: "ApprovalRequiredError",
      code: "TENUO_APPROVAL_REQUIRED",
      tool: "read_file",
      required: 2,
      received: 0,
    });
    expect(executed).toBeUndefined();

    const one = signApproval(session, "read_file", { path: "/data/q3.pdf" }, APPROVER1_SECRET);
    await expect(
      tenuo.withSession(session, () =>
        readFile.execute({ path: "/data/q3.pdf" }, { approvals: [one] }),
      ),
    ).rejects.toMatchObject({ code: "TENUO_INSUFFICIENT_APPROVALS" });
    expect(executed).toBeUndefined();

    const two = signApproval(session, "read_file", { path: "/data/q3.pdf" }, APPROVER2_SECRET);
    await expect(
      tenuo.withSession(session, () =>
        readFile.execute({ path: "/data/q3.pdf" }, { approvals: [one, two] }),
      ),
    ).resolves.toBe("ok:/data/q3.pdf");
    expect(executed).toBe("/data/q3.pdf");
  });

  it("accepts an explicit session on execute", async () => {
    const tenuo = createTenuo({ root: createTenuo.devRoot() });
    const search = tenuo.tool(
      { execute: async ({ q }: { q: string }) => q },
      { capability: "search", allow: { q: pattern("report*") } },
    );
    const session = tenuo.session({
      allow: { search: { q: pattern("report*") } },
    });
    await expect(search.execute({ q: "report-q3" }, { session })).resolves.toBe("report-q3");
  });
});

describe("tool allow and session({ tools })", () => {
  it("mints from wrapped tools so allow is written once", async () => {
    const tenuo = createTenuo({ root: createTenuo.devRoot() });
    let executed: string | undefined;
    const readFile = tenuo.tool(
      {
        execute: async ({ path }: { path: string }) => {
          executed = path;
          return path;
        },
      },
      { capability: "read_file", allow: { path: under("/data") } },
    );
    const session = tenuo.session({ tools: [readFile] });
    await expect(
      tenuo.withSession(session, () => readFile.execute({ path: "/data/q3.pdf" })),
    ).resolves.toBe("/data/q3.pdf");
    await expect(
      tenuo.withSession(session, () => readFile.execute({ path: "/etc/passwd" })),
    ).rejects.toMatchObject({ code: "TENUO_CONSTRAINT_VIOLATION" });
    expect(executed).toBe("/data/q3.pdf");
  });

  it("ANDs a tighter wrapper with a wider session", async () => {
    const tenuo = createTenuo({ root: createTenuo.devRoot() });
    let executed = false;
    const readFile = tenuo.tool(
      {
        execute: async ({ path }: { path: string }) => {
          executed = true;
          return path;
        },
      },
      { capability: "read_file", allow: { path: under("/data") } },
    );
    const session = tenuo.session({
      allow: { read_file: { path: under("/") } },
    });
    await expect(
      tenuo.withSession(session, () => readFile.execute({ path: "/data/q3.pdf" })),
    ).resolves.toBe("/data/q3.pdf");
    executed = false;
    await expect(
      tenuo.withSession(session, () => readFile.execute({ path: "/etc/passwd" })),
    ).rejects.toMatchObject({ code: "TENUO_CONSTRAINT_VIOLATION", field: "path" });
    expect(executed).toBe(false);
  });

  it("ANDs a tighter session with a wider wrapper", async () => {
    const tenuo = createTenuo({ root: createTenuo.devRoot() });
    let executed = false;
    const readFile = tenuo.tool(
      {
        execute: async ({ path }: { path: string }) => {
          executed = true;
          return path;
        },
      },
      { capability: "read_file", allow: { path: under("/data") } },
    );
    const session = tenuo.session({
      allow: { read_file: { path: under("/data/reports") } },
    });
    await expect(
      tenuo.withSession(session, () => readFile.execute({ path: "/data/reports/q3.pdf" })),
    ).resolves.toBe("/data/reports/q3.pdf");
    executed = false;
    await expect(
      tenuo.withSession(session, () => readFile.execute({ path: "/data/other.txt" })),
    ).rejects.toMatchObject({ code: "TENUO_CONSTRAINT_VIOLATION" });
    expect(executed).toBe(false);
  });

  it("rejects session allow that disagrees with tools", () => {
    const tenuo = createTenuo({ root: createTenuo.devRoot() });
    const readFile = tenuo.tool(
      { execute: async ({ path }: { path: string }) => path },
      { capability: "read_file", allow: { path: under("/data") } },
    );
    expect(() =>
      tenuo.session({
        tools: [readFile],
        allow: { read_file: { path: under("/") } },
      }),
    ).toThrow(/disagree on read_file/);
  });

  it("accepts a no-arg tool with an empty allow and mints from it", async () => {
    const tenuo = createTenuo({ root: createTenuo.devRoot() });
    const ping = tenuo.tool(
      { execute: async (_args: Record<string, never>) => "pong" },
      { capability: "ping", allow: {} },
    );
    const session = tenuo.session({ tools: [ping], allow: { ping: {} } });
    await expect(tenuo.withSession(session, () => ping.execute({} as Record<string, never>))).resolves.toBe(
      "pong",
    );
  });
});

describe("narrow", () => {
  it("tightens a session and leaves the parent unchanged", async () => {
    const tenuo = createTenuo({ root: createTenuo.devRoot() });
    const readFile = tenuo.tool(
      { execute: async ({ path }: { path: string }) => `ok:${path}` },
      { capability: "read_file", allow: { path: under("/data") } },
    );
    const session = tenuo.session({
      allow: { read_file: { path: under("/data") } },
    });
    const reports = tenuo.narrow(session, { path: under("/data/reports") });

    await expect(
      tenuo.withSession(reports, () => readFile.execute({ path: "/data/reports/q3.pdf" })),
    ).resolves.toBe("ok:/data/reports/q3.pdf");
    await expect(
      tenuo.withSession(reports, () => readFile.execute({ path: "/data/other.txt" })),
    ).rejects.toMatchObject({ code: "TENUO_CONSTRAINT_VIOLATION" });
    await expect(
      tenuo.withSession(session, () => readFile.execute({ path: "/data/other.txt" })),
    ).resolves.toBe("ok:/data/other.txt");
  });

  it("refuses a widening narrow", () => {
    const tenuo = createTenuo({ root: createTenuo.devRoot() });
    const session = tenuo.session({
      allow: { read_file: { path: under("/data/reports") } },
    });
    expect(() => tenuo.narrow(session, { path: under("/data") })).toThrow(
      expect.objectContaining({ code: "TENUO_CHAIN_INVALID" }),
    );
  });

  it("narrows a path glob to one file, or to a tighter root", () => {
    const tenuo = createTenuo({ root: createTenuo.devRoot() });
    const session = tenuo.session({
      allow: { read_file: { path: pathGlob("/data", "*.json") } },
    });

    expect(() => tenuo.narrow(session, { path: exact("/data/reports/q3.json") })).not.toThrow();
    expect(() => tenuo.narrow(session, { path: pathGlob("/data/reports", "*.json") })).not.toThrow();

    // Values the parent never admitted stay refused.
    expect(() => tenuo.narrow(session, { path: exact("/etc/passwd.json") })).toThrow(
      expect.objectContaining({ code: "TENUO_CHAIN_INVALID" }),
    );
    expect(() => tenuo.narrow(session, { path: exact("/data/secrets.env") })).toThrow(
      expect.objectContaining({ code: "TENUO_CHAIN_INVALID" }),
    );
    expect(() => tenuo.narrow(session, { path: pathGlob("/", "*.json") })).toThrow(
      expect.objectContaining({ code: "TENUO_CHAIN_INVALID" }),
    );
  });
});

describe("dedupKey", () => {
  it("is stable for the same tool and args, and changes when args change", () => {
    const tenuo = createTenuo({ root: createTenuo.devRoot() });
    const session = tenuo.session({
      allow: { read_file: { path: under("/data") } },
    });
    const a = session.dedupKey("read_file", { path: "/data/q3.pdf" });
    const b = session.dedupKey("read_file", { path: "/data/q3.pdf" });
    const c = session.dedupKey("read_file", { path: "/data/other.txt" });
    expect(a).toMatch(/^[0-9a-f]{64}$/);
    expect(a).toBe(b);
    expect(a).not.toBe(c);
  });
});

describe("toWire", () => {
  it("exports warrant tokens without the holder and re-imports in a second client", async () => {
    const issuer = createTenuo({ root: createTenuo.devRoot() });
    const parent = issuer.session({
      allow: { read_file: { path: under("/data") } },
    });
    const reports = issuer.narrow(parent, { path: under("/data/reports") });
    const tokens = reports.toWire();
    expect(tokens).toHaveLength(2);
    expect(JSON.stringify(reports)).toBe('"[TenuoSession]"');
    const leaked = exportSession(reports);
    expect(tokens.join("")).not.toContain(leaked.holder_hex);

    const worker = createTenuo({
      trustedRoots: [createTenuo.publicKeyFromHex(leaked.root_hex)],
    });
    const imported = worker.sessionFromWire({
      warrant: tokens,
      holderKey: createTenuo.holderKeyFromHex(leaked.holder_hex),
    });
    const readFile = worker.tool(
      { execute: async ({ path }: { path: string }) => `ok:${path}` },
      { capability: "read_file", allow: { path: under("/data") } },
    );
    await expect(
      worker.withSession(imported, () => readFile.execute({ path: "/data/reports/q3.pdf" })),
    ).resolves.toBe("ok:/data/reports/q3.pdf");
    await expect(
      worker.withSession(imported, () => readFile.execute({ path: "/data/other.txt" })),
    ).rejects.toMatchObject({ code: "TENUO_CONSTRAINT_VIOLATION" });
  });
});

describe("revocation and receipts", () => {
  it("matches Python's large integer host-policy commitment", () => {
    // The native expression API also accepts nested exact values, which the
    // public TypeScript exact() helper does not expose yet.
    const ctx = devContext();
    const session = ctx.mint({ large: {} }, 300);
    const value = 2 ** 53;
    const allow = {
      exact: exact(value), nested: { kind: "exact", value: { nested: [value] } },
      contains: contains([value]), subset: subset([value]),
    };
    const decision = ctx.authorize(session, "large", {
      exact: 0, nested: { nested: [0] }, contains: [0], subset: [0],
    }, undefined, allow);
    expect(decision.outcome).toBe("deny");
    if (!decision.receipt) throw new Error("expected signed denial receipt");
    expect(verifyReceipt(decision.receipt).policy_definition_hash).toBe("a5b8f98978bbbec65c5f05d6015a6bb5425c101f2caeefccda7c8c842208682f");
  });

  it.each(["/data/reports", "/data/reports/", "/data/./reports/"])(
    "normalizes host-policy receipts consistently with Python for %s", async (root) => {
      const tenuo = createTenuo({ root: createTenuo.devRoot() });
      const allow = {
        path: under(root, { caseSensitive: true, allowEqual: true }),
        name: pattern("*.pdf"),
        id: regex("^[a-z]+$"),
      };
      const session = tenuo.session({ allow: { read_file: {} } });
      const tool = tenuo.tool({ execute: async (args: { path: string; name: string; id: string }) => args.path }, {
        capability: "read_file", allow,
      });
      for (const path of ["/data/reports/q3.pdf", "/etc/passwd"]) {
        let wire = "";
        const call = tenuo.withSession(session, () => tool.execute({ path, name: "q3.pdf", id: "report" }, {
          onReceipt: (receipt: string) => { wire = receipt; },
        }));
        if (path === "/etc/passwd") await expect(call).rejects.toThrow();
        else await call;
        const receipt = verifyReceipt(wire);
        expect(receipt.policy_definition_hash).toBe("3a9650ba739a196f3c89002df971134793368dc4406f9264cb85d7b27d6b1386");
      }
    },
  );

  it("commits to the revocation list in force at decision time", async () => {
    const ctx = devContext();
    const victim = wrapSession(ctx.mint({ read_file: { path: { kind: "under", root: "/data" } } }, 300));
    const live = wrapSession(ctx.mint({ read_file: { path: { kind: "under", root: "/data" } } }, 300));
    const leaked = exportSession(live);
    const victimId = warrantIds(victim)[0];
    if (victimId === undefined) {
      throw new Error("expected a warrant id");
    }
    const srl = signRevocationList(ctx, [victimId]);

    const tenuo = createTenuo({
      trustedRoots: [createTenuo.publicKeyFromHex(leaked.root_hex)],
      revocationList: srl,
    });
    const session = tenuo.sessionFromWire({
      warrant: leaked.warrants,
      holderKey: createTenuo.holderKeyFromHex(leaked.holder_hex),
    });
    const tool = tenuo.tool({ execute: async (args: { path: string }) => args.path }, {
      capability: "read_file",
      allow: {},
    });

    let wire = "";
    await tenuo.withSession(session, () =>
      tool.execute({ path: "/data/a.txt" }, {
        onReceipt: (receipt: string) => {
          wire = receipt;
        },
      } as never),
    );

    const receipt = verifyReceipt(wire);
    // The commitment is over the bytes as loaded, so a verifier can re-derive it
    // from the published list without agreeing on a canonical re-encoding.
    expect(receipt.srl_hash).toBe(createHash("sha256").update(Buffer.from(srl, "hex")).digest("hex"));
    // A plain SignedRevocationList carries no version; the commitment says so
    // rather than inventing one.
    expect(receipt.srl_version).toBeUndefined();
  });

  it("omits the revocation commitment when no list was loaded", async () => {
    const tenuo = createTenuo({ root: createTenuo.devRoot() });
    const session = tenuo.session({ allow: { read_file: { path: under("/data") } } });
    const tool = tenuo.tool({ execute: async (args: { path: string }) => args.path }, {
      capability: "read_file",
      allow: {},
    });

    let wire = "";
    await tenuo.withSession(session, () =>
      tool.execute({ path: "/data/a.txt" }, {
        onReceipt: (receipt: string) => {
          wire = receipt;
        },
      } as never),
    );

    // Absent, not zero-filled: "revocation was never consulted" is a distinct
    // claim from "a list was consulted and matched nothing".
    const receipt = verifyReceipt(wire);
    expect(receipt.srl_hash).toBeUndefined();
    expect(receipt.srl_version).toBeUndefined();
  });

  it("revokes a live-minted session so execute never runs", async () => {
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
    const tenuo = createTenuo({
      trustedRoots: [createTenuo.publicKeyFromHex(leaked.root_hex)],
      revocationList: srl,
    });
    const imported = tenuo.sessionFromWire({
      warrant: leaked.warrants,
      holderKey: createTenuo.holderKeyFromHex(leaked.holder_hex),
    });
    let executed = false;
    const readFile = tenuo.tool(
      {
        execute: async ({ path }: { path: string }) => {
          executed = true;
          return path;
        },
      },
      { capability: "read_file", allow: { path: under("/data") } },
    );
    await expect(
      tenuo.withSession(imported, () => readFile.execute({ path: "/data/q3.pdf" })),
    ).rejects.toMatchObject({ code: "TENUO_REVOKED" });
    expect(executed).toBe(false);

    const later = createTenuo({
      trustedRoots: [createTenuo.publicKeyFromHex(leaked.root_hex)],
    });
    later.revoke(srl);
    const again = later.sessionFromWire({
      warrant: leaked.warrants,
      holderKey: createTenuo.holderKeyFromHex(leaked.holder_hex),
    });
    const laterTool = later.tool(
      { execute: async ({ path }: { path: string }) => path },
      { capability: "read_file", allow: { path: under("/data") } },
    );
    await expect(
      later.withSession(again, () => laterTool.execute({ path: "/data/q3.pdf" })),
    ).rejects.toMatchObject({ code: "TENUO_REVOKED" });
  });

  it("emits a signed receipt on allow and deny without treating verify as authorize", async () => {
    const tenuo = createTenuo({ root: createTenuo.devRoot() });
    const session = tenuo.session({
      allow: { read_file: { path: under("/data") } },
    });
    const receipts: string[] = [];
    const readFile = tenuo.tool(
      { execute: async ({ path }: { path: string }) => `ok:${path}` },
      { capability: "read_file", allow: { path: under("/data") } },
    );
    await expect(
      tenuo.withSession(session, () =>
        readFile.execute({ path: "/data/q3.pdf" }, { onReceipt: (r) => { receipts.push(r); } }),
      ),
    ).resolves.toBe("ok:/data/q3.pdf");
    await expect(
      tenuo.withSession(session, () =>
        readFile.execute({ path: "/etc/passwd" }, { onReceipt: (r) => { receipts.push(r); } }),
      ),
    ).rejects.toMatchObject({ code: "TENUO_CONSTRAINT_VIOLATION" });
    expect(receipts).toHaveLength(2);
    const allowed = receipts[0];
    const denied = receipts[1];
    if (allowed === undefined || denied === undefined) {
      throw new Error("expected allow and deny receipts");
    }
    expect(verifyReceipt(allowed)).toMatchObject({ authentic: true, outcome: "allow" });
    expect(verifyReceipt(denied)).toMatchObject({
      authentic: true,
      outcome: "deny",
      decision_code: "constraint-violation",
    });
  });

  it("does not fail execute when onReceipt throws", async () => {
    const tenuo = createTenuo({ root: createTenuo.devRoot() });
    const session = tenuo.session({
      allow: { read_file: { path: under("/data") } },
    });
    const readFile = tenuo.tool(
      { execute: async ({ path }: { path: string }) => `ok:${path}` },
      { capability: "read_file", allow: { path: under("/data") } },
    );
    await expect(
      tenuo.withSession(session, () =>
        readFile.execute(
          { path: "/data/q3.pdf" },
          {
            onReceipt: () => {
              throw new Error("receipt hook exploded");
            },
          },
        ),
      ),
    ).resolves.toBe("ok:/data/q3.pdf");
  });

  it("rejects deeply nested arguments before they can allocate without bound", async () => {
    const tenuo = createTenuo({ root: createTenuo.devRoot() });
    const session = tenuo.session({
      allow: { read_file: { path: under("/data") } },
    });
    const readFile = tenuo.tool(
      { execute: async ({ path }: { path: string }) => path },
      { capability: "read_file", allow: { path: under("/data") } },
    );
    let nested: unknown = "/data/q3.pdf";
    for (let i = 0; i < 40; i += 1) {
      nested = { nested };
    }
    await expect(
      tenuo.withSession(session, () => readFile.execute({ path: nested } as { path: string })),
    ).rejects.toMatchObject({
      code: "TENUO_CANONICALIZATION",
      message: expect.stringMatching(/nesting exceeds maximum depth/),
    });
  });

  it("rejects a cumulative argument payload even when each field is under the per-item cap", async () => {
    const tenuo = createTenuo({ root: createTenuo.devRoot() });
    const session = tenuo.session({
      allow: { read_file: { path: under("/data") } },
    });
    const readFile = tenuo.tool(
      { execute: async ({ path }: { path: string }) => path },
      { capability: "read_file", allow: { path: under("/data") } },
    );
    const bomb: Record<string, string> = { path: "/data/q3.pdf" };
    for (let i = 0; i < 20; i += 1) {
      bomb[`k${i}`] = "x".repeat(10_000);
    }
    await expect(
      tenuo.withSession(session, () => readFile.execute(bomb as { path: string })),
    ).rejects.toMatchObject({
      code: "TENUO_CANONICALIZATION",
      message: expect.stringMatching(/value budget/),
    });
  });

  it("rejects an oversized warrant string at the WASM boundary", () => {
    const tenuo = createTenuo({
      trustedRoots: [
        createTenuo.publicKeyFromHex("8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"),
      ],
    });
    expect(() =>
      tenuo.sessionFromWire({
        warrant: "A".repeat(256 * 1024 * 2 + 1),
        holderKey: createTenuo.holderKeyFromHex("02".repeat(32)),
      }),
    ).toThrow(/WASM input budget|TENUO_CHAIN_INVALID/);
  });
});

describe("consumer e2e", () => {
  it("allows, denies without execute, redacts session, and rejects missing config", async () => {
    const tenuo = createTenuo({ root: createTenuo.devRoot() });
    tenuo.ready();

    let executed = 0;
    const readFile = tenuo.tool(
      {
        execute: async ({ path }: { path: string }) => {
          executed += 1;
          return `ok:${path}`;
        },
      },
      { capability: "read_file", allow: { path: under("/data") } },
    );

    const session = tenuo.session({ tools: [readFile] });
    expect(JSON.stringify(session)).toBe('"[TenuoSession]"');

    await expect(
      tenuo.withSession(session, () => readFile.execute({ path: "/data/q3.pdf" })),
    ).resolves.toBe("ok:/data/q3.pdf");
    expect(executed).toBe(1);

    executed = 0;
    await expect(
      tenuo.withSession(session, () => readFile.execute({ path: "/etc/passwd" })),
    ).rejects.toBeInstanceOf(AuthorizationDeniedError);
    expect(executed).toBe(0);

    expect(() => createTenuo({})).toThrow(TenuoConfigurationError);
    await expect(readFile.execute({ path: "/data/q3.pdf" })).rejects.toBeInstanceOf(
      TenuoConfigurationError,
    );
  });
});

describe("request correlation", () => {
  it("writes the host's own identifier into the receipt", async () => {
    const tenuo = createTenuo({ root: createTenuo.devRoot() });
    const session = tenuo.session({ allow: { read_file: { path: under("/data") } } });
    const tool = tenuo.tool({ execute: async (args: { path: string }) => args.path }, {
      capability: "read_file",
      allow: {},
    });

    let wire = "";
    await tenuo.withSession(session, () =>
      tool.execute({ path: "/data/a.txt" }, {
        requestId: "trace-abc-123",
        onReceipt: (receipt: string) => {
          wire = receipt;
        },
      } as never),
    );

    expect(verifyReceipt(wire).request_id).toBe("trace-abc-123");
  });

  it("falls back to a derived handle when the host supplies none", async () => {
    const tenuo = createTenuo({ root: createTenuo.devRoot() });
    const session = tenuo.session({ allow: { read_file: { path: under("/data") } } });
    const tool = tenuo.tool({ execute: async (args: { path: string }) => args.path }, {
      capability: "read_file",
      allow: {},
    });

    let wire = "";
    await tenuo.withSession(session, () =>
      tool.execute({ path: "/data/a.txt" }, {
        onReceipt: (receipt: string) => {
          wire = receipt;
        },
      } as never),
    );

    // A correlation aid, not an identity — repeats within a second collide,
    // which is why the chain link is what distinguishes them.
    expect(verifyReceipt(wire).request_id).toMatch(/^read_file:\d+$/);
  });

  it("does not leak the handle into the wrapped tool", async () => {
    const tenuo = createTenuo({ root: createTenuo.devRoot() });
    const session = tenuo.session({ allow: { read_file: {} } });
    let seen: unknown;
    const tool = tenuo.tool(
      { execute: async (_args: { path: string }, options?: unknown) => { seen = options; return "ok"; } },
      { capability: "read_file", allow: {} },
    );

    await tenuo.withSession(session, () =>
      tool.execute({ path: "/data/a.txt" }, { requestId: "trace-abc-123" } as never),
    );

    expect(seen).toBeUndefined();
  });
});

describe("receipt argument commitment", () => {
  it("commits to the invocation the decision was made over", async () => {
    const tenuo = createTenuo({ root: createTenuo.devRoot() });
    const session = tenuo.session({ allow: { read_file: { path: under("/data") } } });
    const tool = tenuo.tool({ execute: async (args: { path: string }) => args.path }, {
      capability: "read_file",
      allow: {},
    });

    let wire = "";
    await tenuo.withSession(session, () =>
      tool.execute({ path: "/data/a.txt" }, {
        onReceipt: (receipt: string) => {
          wire = receipt;
        },
      } as never),
    );

    // Without key 7 a receipt records that a decision happened but not what it
    // was made over, which is most of what makes it evidence.
    const receipt = verifyReceipt(wire);
    expect(receipt.request_hash).toBeDefined();
    expect(receipt.request_hash).toHaveLength(64);
  });

  it("commits to a different invocation differently", async () => {
    const tenuo = createTenuo({ root: createTenuo.devRoot() });
    const session = tenuo.session({ allow: { read_file: { path: under("/data") } } });
    const tool = tenuo.tool({ execute: async (args: { path: string }) => args.path }, {
      capability: "read_file",
      allow: {},
    });
    const hashes: (string | undefined)[] = [];
    for (const path of ["/data/a.txt", "/data/b.txt"]) {
      await tenuo.withSession(session, () =>
        tool.execute({ path }, {
          onReceipt: (receipt: string) => {
            hashes.push(verifyReceipt(receipt).request_hash);
          },
        } as never),
      );
    }

    expect(hashes[0]).not.toBe(hashes[1]);
  });
});

describe("root-anchored receipt verification", () => {
  async function receiptAndRoot() {
    const ctx = devContext();
    const live = wrapSession(ctx.mint({ read_file: { path: { kind: "under", root: "/data" } } }, 300));
    const leaked = exportSession(live);
    const tenuo = createTenuo({
      trustedRoots: [createTenuo.publicKeyFromHex(leaked.root_hex)],
    });
    const session = tenuo.sessionFromWire({
      warrant: leaked.warrants,
      holderKey: createTenuo.holderKeyFromHex(leaked.holder_hex),
    });
    const tool = tenuo.tool({ execute: async (args: { path: string }) => args.path }, {
      capability: "read_file",
      allow: {},
    });
    let wire = "";
    await tenuo.withSession(session, () =>
      tool.execute({ path: "/data/a.txt" }, {
        onReceipt: (receipt: string) => {
          wire = receipt;
        },
      } as never),
    );
    return { wire, rootHex: leaked.root_hex };
  }

  it("verifies the embedded chain to the root that issued the authority", async () => {
    const { wire, rootHex } = await receiptAndRoot();

    // No trust in the signer needed: the chain is signed by the root and the
    // holder, not the enforcement point.
    const result = verifyReceiptChain(wire, [rootHex]);
    expect(result.chain_valid).toBe(true);
    expect(result.root_issuer).toBe(rootHex);
    expect(result.leaf_holder).toBeDefined();
    expect(result.corroborates_denial).toBeUndefined();
  });

  it("rejects the chain under a root that did not issue it", async () => {
    const { wire } = await receiptAndRoot();
    // A real key that simply is not the issuer.
    const stranger = exportSession(
      wrapSession(devContext().mint({ read_file: {} }, 300)),
    ).root_hex;

    const result = verifyReceiptChain(wire, [stranger]);
    expect(result.chain_valid).toBe(false);
    expect(result.chain_error).toBeDefined();
  });

  it("exposes the signer for the caller's own authorizer-set check", async () => {
    const { wire, rootHex } = await receiptAndRoot();

    // Membership is the verifier's judgment, made against an out-of-band set —
    // this function deliberately has no opinion on who is a legitimate signer.
    const result = verifyReceiptChain(wire, [rootHex]);
    expect(result.signer_key).toHaveLength(64);
    expect(result.signer_key).toBe(verifyReceipt(wire) && result.signer_key);
  });
});

describe("approvalRequirement", () => {
  it("exempts 456.50 and gates 650 for a 0..500 Exempt range", async () => {
    const { createRequire } = await import("node:module");
    const require = createRequire(import.meta.url);
    const wasm = require("../src/generated/tenuo_wasm.js") as {
      create_warrant_from_config: (config: unknown) => { warrant_b64?: string; error?: string };
    };
    const minted = wasm.create_warrant_from_config({
      tools: { write_approval: { amount: { range: "0-1000" } } },
      ttl: 3600,
      approval_gates: {
        write_approval: { args: { amount: { exempt: { min: 0, max: 500 } } } },
      },
    });
    if (minted.error || !minted.warrant_b64) {
      throw new Error(minted.error ?? "missing warrant");
    }
    const warrant = minted.warrant_b64;
    expect(inspectApprovalGate(warrant, "write_approval").kind).toBe("conditional");
    const exempt = approvalRequirement(warrant, "write_approval", { amount: 456.5 });
    expect(exempt.status).toBe("exempt");
    expect(evaluateApprovalGates(warrant, "write_approval", { amount: 456.5 })).toBe(false);
    const gated = approvalRequirement(warrant, "write_approval", { amount: 650 });
    expect(gated.status).toBe("required");
    expect(gated.kind).toBe("argument");
    expect(evaluateApprovalGates(warrant, "write_approval", { amount: 650 })).toBe(true);
    const denied = approvalRequirement(warrant, "write_approval", { amount: 1200 });
    expect(denied.status).toBe("denied");
    expect(denied.code).toBe("constraint-violation");
    expect(evaluateApprovalGates(warrant, "write_approval", { amount: 1200 })).toBe(true);
    const missing = approvalRequirement(warrant, "read_file", { path: "/x" });
    expect(missing.status).toBe("denied");
    expect(missing.code).toBe("tool-not-authorized");
  });
});
