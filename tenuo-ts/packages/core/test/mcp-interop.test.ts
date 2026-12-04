import { spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { createTenuo, TenuoError, under, max } from "../src/index.ts";
import { exportSession, verifyReceipt } from "../src/testkit.ts";

const script = join(dirname(fileURLToPath(import.meta.url)), "interop", "mint_session.py");

type WireSession = {
  warrant: string;
  warrants: string[];
  root_hex: string;
  holder_hex: string;
};

type McpCall = {
  name: string;
  arguments: Record<string, unknown>;
  _meta: { tenuo: { warrant: string; signature: string } };
};

type PythonVerify = {
  allowed: boolean;
  reason?: string | null;
  code?: number | null;
};

function python(): string | undefined {
  for (const bin of ["python3", "python"]) {
    const probe = spawnSync(bin, ["-c", "from tenuo.mcp.server import MCPVerifier"], {
      encoding: "utf8",
    });
    if (probe.status === 0) {
      return bin;
    }
  }
  return undefined;
}

function runPython<T>(bin: string, command: string, stdin: unknown): T {
  const result = spawnSync(bin, [script, command], {
    encoding: "utf8",
    input: JSON.stringify(stdin),
  });
  if (result.status !== 0) {
    throw new Error(result.stderr || result.stdout || `python exited ${result.status}`);
  }
  return JSON.parse(result.stdout) as T;
}

const pythonBin = python();
if (process.env.TENUO_REQUIRE_INTEROP === "1" && pythonBin === undefined) {
  throw new Error(
    "TENUO_REQUIRE_INTEROP=1 but `from tenuo.mcp.server import MCPVerifier` failed. Install tenuo and mcp before this suite.",
  );
}

describe.skipIf(pythonBin === undefined)("Python ↔ TypeScript MCP wire", () => {
  function optionalCall(args: Record<string, unknown> = { table: "orders" }, optional = true) {
    const minted = runPython<WireSession>(pythonBin!, "mint", {
      allow: { export: {
        table: { kind: "exact", value: "orders" },
        limit: { kind: "max", value: 200 },
        ...(optional ? { _optional: ["limit"] } : {}),
      } },
    });
    const call = runPython<McpCall>(pythonBin!, "mcp_attach", {
      warrants: minted.warrants, holder_hex: minted.holder_hex, tool: "export", args,
    });
    const server = createTenuo({ trustedRoots: [createTenuo.publicKeyFromHex(minted.root_hex)] });
    return { server, call };
  }

  it("checks an omitted optional default without changing the Python PoP", async () => {
    const { server, call } = optionalCall();
    await expect(server.mcp.verify(call.name, call.arguments, call._meta, {
      defaults: { limit: 50 },
    })).resolves.toEqual({ table: "orders" });
    await expect(server.verify(call._meta.tenuo, call.name, call.arguments, {
      defaults: { limit: 1000000 },
    })).rejects.toMatchObject({ code: "TENUO_CONSTRAINT_VIOLATION" });
  });

  it("does not run mcp.handler when the default exceeds the warrant", async () => {
    const { server, call } = optionalCall();
    let runs = 0;
    const handler = server.mcp.handler("export", { defaults: { limit: 1000000 } }, async () => { runs++; });
    await expect(handler(call.arguments, { _meta: call._meta })).rejects.toMatchObject({
      code: "TENUO_CONSTRAINT_VIOLATION",
    });
    expect(runs).toBe(0);
  });

  it("keeps receipt request hashes bound to signed arguments when defaults change the decision", async () => {
    const { server, call } = optionalCall();
    const receipts: string[] = [];
    const onReceipt = (receipt: string) => { receipts.push(receipt); };
    await server.mcp.verify(call.name, call.arguments, call._meta, { onReceipt });
    await server.mcp.verify(call.name, call.arguments, call._meta, {
      defaults: { limit: 50 }, onReceipt,
    });
    await expect(server.mcp.verify(call.name, call.arguments, call._meta, {
      defaults: { limit: 1000000 }, onReceipt,
    })).rejects.toMatchObject({ code: "TENUO_CONSTRAINT_VIOLATION" });

    expect(receipts).toHaveLength(3);
    const decoded = receipts.map(verifyReceipt);
    expect(decoded.map((receipt) => receipt.outcome)).toEqual(["allow", "allow", "deny"]);
    expect(decoded[0]!.request_hash).toHaveLength(64);
    for (const receipt of decoded) {
      expect(receipt.authentic).toBe(true);
      expect(receipt.request_hash).toBe(decoded[0]!.request_hash);
    }
  });

  it("checks defaults against the host ceiling too", async () => {
    const { server, call } = optionalCall();
    await expect(server.mcp.verify(call.name, call.arguments, call._meta, {
      defaults: { limit: 50 }, allow: { limit: max(10) },
    })).rejects.toMatchObject({ code: "TENUO_CONSTRAINT_VIOLATION" });
  });

  it("explicit values including null take precedence over defaults", async () => {
    const { server, call } = optionalCall({ table: "orders", limit: 25 });
    await expect(server.mcp.verify(call.name, call.arguments, call._meta, {
      defaults: { limit: 1000000 },
    })).resolves.toEqual({ table: "orders", limit: 25 });
    const nil = optionalCall({ table: "orders", limit: null });
    await expect(nil.server.mcp.verify(nil.call.name, nil.call.arguments, nil.call._meta, {
      defaults: { limit: 50 },
    })).rejects.toThrow(TenuoError);
  });

  it("does not fill required fields or introduce unnamed defaults", async () => {
    const required = optionalCall({ table: "orders" }, false);
    await expect(required.server.mcp.verify(required.call.name, required.call.arguments, required.call._meta, {
      defaults: { limit: 50 },
    })).rejects.toThrow(TenuoError);
    const { server, call } = optionalCall();
    await expect(server.mcp.verify(call.name, call.arguments, call._meta, {
      defaults: { limit: null, internal: "server-owned" },
    })).resolves.toEqual({ table: "orders" });
  });

  it("rejects unrepresentable defaults and forged arguments", async () => {
    const { server, call } = optionalCall();
    for (const limit of [undefined, () => 50, NaN, Infinity, new Date(), new Map()]) {
      await expect(server.mcp.verify(call.name, call.arguments, call._meta, {
        defaults: { limit },
      })).rejects.toMatchObject({ code: "TENUO_CONFIGURATION" });
    }
    await expect(server.mcp.verify(call.name, { table: "orders", limit: 50 }, call._meta, {
      defaults: { limit: 50 },
    })).rejects.toMatchObject({ code: "TENUO_INVALID_POP" });
  });

  it("verifies a Python-attached envelope in TypeScript", async () => {
    const minted = runPython<WireSession>(pythonBin!, "mint", {
      allow: { read_file: { path: { kind: "under", root: "/data" } } },
    });
    const call = runPython<McpCall>(pythonBin!, "mcp_attach", {
      warrants: minted.warrants,
      holder_hex: minted.holder_hex,
      tool: "read_file",
      args: { path: "/data/q3.pdf" },
    });
    const server = createTenuo({
      trustedRoots: [createTenuo.publicKeyFromHex(minted.root_hex)],
    });
    await expect(server.mcp.verify(call.name, call.arguments, call._meta)).resolves.toMatchObject({
      path: "/data/q3.pdf",
    });
    await expect(server.mcp.verify(call.name, { path: "/etc/passwd" }, call._meta)).rejects.toThrow(TenuoError);
  });

  it("verifies a TypeScript-attached envelope in Python", () => {
    const issuer = createTenuo({ root: createTenuo.devRoot() });
    const session = issuer.session({
      allow: { read_file: { path: under("/data") } },
    });
    const leaked = exportSession(session);
    const call = issuer.mcp.attach(session, "read_file", { path: "/data/q3.pdf" });
    const allowed = runPython<PythonVerify>(pythonBin!, "mcp_verify", {
      root_hex: leaked.root_hex,
      tool: call.name,
      args: call.arguments,
      meta: call._meta,
    });
    expect(allowed).toMatchObject({ allowed: true });

    const denied = runPython<PythonVerify>(pythonBin!, "mcp_verify", {
      root_hex: leaked.root_hex,
      tool: call.name,
      args: { path: "/etc/passwd" },
      meta: call._meta,
    });
    expect(denied.allowed).toBe(false);
  });

  it("round-trips a TypeScript-narrowed chain through Python MCPVerifier", () => {
    const issuer = createTenuo({ root: createTenuo.devRoot() });
    const parent = issuer.session({
      allow: { read_file: { path: under("/data") } },
    });
    const reports = issuer.narrow(parent, { path: under("/data/reports") });
    const leaked = exportSession(reports);
    expect(leaked.warrants).toHaveLength(2);
    const call = issuer.mcp.attach(reports, "read_file", { path: "/data/reports/q3.pdf" });
    const allowed = runPython<PythonVerify>(pythonBin!, "mcp_verify", {
      root_hex: leaked.root_hex,
      tool: call.name,
      args: call.arguments,
      meta: call._meta,
    });
    expect(allowed).toMatchObject({ allowed: true });
  });
});
