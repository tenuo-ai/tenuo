import type {
  McpAttachOptions,
  McpCallParams,
  McpHandlerPolicy,
  McpJsonRpcError,
  McpVerifyOptions,
  PresentedCall,
  Session as SessionContract,
  TenuoErrorCode,
  TenuoMcp,
} from "./api.ts";
import { AuthorizationDeniedError, TenuoConfigurationError, TenuoError } from "./errors.ts";
import { collectReceipt, emitIsolatedReceipt } from "./receipts.ts";
import { admitNonce, consumeApprovals, snapshotApprovals } from "./replay.ts";
import { nativeSession, type Session } from "./session.ts";
import { loadWasm, type WasmContext, type WasmDecision } from "./wasm.ts";

export type Decide = (decision: WasmDecision, tool: string, native?: object, args?: Record<string, unknown>) => void;

/**
 * Transport-agnostic half of `attach`: authorize locally, then sign
 * proof-of-possession over the call. Shared by `tenuo.present()` and
 * `tenuo.mcp.attach()`.
 */
export function presentCall(
  context: WasmContext,
  decide: Decide,
  session: SessionContract,
  name: string,
  args: Readonly<Record<string, unknown>>,
  options: McpAttachOptions | undefined,
  label: string,
  host?: object,
): { readonly presented: PresentedCall; readonly wireArgs: Record<string, unknown> } {
  if (options !== undefined) {
    assertKnownKeys(options, ATTACH_OPTION_KEYS, `${label} options`);
  }
  const native = nativeSession(session as Session);
  const snapshot = captureArguments(args);
  const local = context.authorize(
    native,
    name,
    snapshot.json,
    options?.approvals,
    undefined,
    options?.requestId,
  );
  emitReceipt(options?.onReceipt, local.receipt, session, host);
  decide(local, name, native, snapshot.executionArgs());
  const envelope = context.signMeta(
    native,
    name,
    snapshot.json,
    Math.floor(Date.now() / 1000),
    options?.approvals ?? null,
  );
  const presented = {
    warrant: envelope.warrant,
    signature: envelope.signature,
    ...(envelope.approvals !== undefined && envelope.approvals.length > 0
      ? { approvals: envelope.approvals }
      : {}),
  };
  return { presented, wireArgs: snapshot.executionArgs() };
}

/**
 * Transport-agnostic half of `verify`: check a presented warrant chain and
 * proof-of-possession, then apply the host ceiling. Shared by
 * `tenuo.verify()` and `tenuo.mcp.verify()`.
 */
export async function verifyPresented(
  context: WasmContext,
  decide: Decide,
  presented: PresentedCall,
  name: string,
  args: Readonly<Record<string, unknown>>,
  options: McpVerifyOptions | undefined,
  label: string,
  host?: object,
): Promise<Readonly<Record<string, unknown>>> {
  if (options !== undefined) {
    assertKnownKeys(options, VERIFY_OPTION_KEYS, `${label} options`);
  }
  const envelope = presentedEnvelope(presented);
  if (envelope === undefined) {
    throw new TenuoConfigurationError(
      `${label} needs { warrant, signature } from tenuo.present() or tenuo.mcp.attach()`,
    );
  }
  const approvals = snapshotApprovals(envelope.approvals);
  // Capture once: replay admission and receipt callbacks may yield or mutate
  // the caller's object. Execution must use the exact snapshot verified here.
  const snapshot = captureArguments(args);
  const decision = context.authorizePresented(
    envelope.warrant,
    name,
    snapshot.json,
    envelope.signature,
    approvals,
    options?.allow,
    options?.requestId,
    options?.defaults === undefined ? undefined : serializeDefaults(options.defaults),
  );
  // Rust already signed this envelope. Emit before the nonce store can
  // refuse a replay — otherwise an attacker leaves no audit artifact.
  emitReceipt(options?.onReceipt, decision.receipt, undefined, host);
  if (decision.outcome === "allow") {
    await admitPop(options?.nonceStore, envelope.signature, options?.onNonceStoreError);
    // A fresh PoP over the same approvals is a new token; consume the
    // approvals themselves so a nonce store makes them one-use here too.
    await consumeApprovals(
      options?.nonceStore,
      approvals,
      receiptRequestHash(decision.receipt),
      name,
      options?.onNonceStoreError,
    );
  }
  decide(decision, name);
  // Run the host parse of the JSON text the proof covers. The raw host
  // object can contain values that JSON drops.
  return snapshot.executionArgs();
}

export function createMcp(context: WasmContext, decide: Decide, host?: object): TenuoMcp {
  const mcp: TenuoMcp = {
    attach(session, name, args, options) {
      const { presented, wireArgs } = presentCall(
        context,
        decide,
        session,
        name,
        args,
        options,
        "mcp.attach()",
        host,
      );
      return { name, arguments: wireArgs, _meta: { tenuo: presented } };
    },

    async verify(name, args, meta, options) {
      const envelope = tenuoEnvelope(meta);
      if (envelope === undefined) {
        throw new TenuoConfigurationError(
          "MCP call is missing _meta.tenuo. The client must call tenuo.mcp.attach().",
        );
      }
      return verifyPresented(context, decide, envelope, name, args, options, "mcp.verify()", host);
    },

    handler(name, policyOrExecute, maybeExecute?) {
      const policy = isHandlerPolicy(policyOrExecute) ? policyOrExecute : undefined;
      const execute = isHandlerPolicy(policyOrExecute) ? maybeExecute : policyOrExecute;
      if (typeof execute !== "function") {
        throw new TenuoConfigurationError("mcp.handler() requires an execute function");
      }
      return async (args, extra) => {
        const authorized = await mcp.verify(name, args, extra?._meta ?? extra?.meta, {
          ...(policy?.defaults !== undefined ? { defaults: policy.defaults } : {}),
          ...(policy?.allow !== undefined ? { allow: policy.allow } : {}),
          ...(policy?.onReceipt !== undefined ? { onReceipt: policy.onReceipt } : {}),
          ...(policy?.nonceStore !== undefined ? { nonceStore: policy.nonceStore } : {}),
          ...(policy?.onNonceStoreError !== undefined ? { onNonceStoreError: policy.onNonceStoreError } : {}),
        });
        return execute(authorized as never);
      };
    },

    jsonRpcError(error) {
      return jsonRpcError(error);
    },
  };
  return mcp;
}

// Defaults must be concrete JSON values: JSON.stringify must not silently drop
// a computed/undefined default or turn a non-finite number into null.
function serializeDefaults(defaults: Readonly<Record<string, unknown>>): string {
  const seen = new Set<object>();
  function serialize(value: unknown, depth: number): string {
    if (value === null || typeof value === "string" || typeof value === "boolean"
        || (typeof value === "number" && Number.isFinite(value))) return JSON.stringify(value);
    const array = Array.isArray(value);
    if (typeof value !== "object" || depth > 32 || seen.has(value)
        || (Object.getPrototypeOf(value) !== (array ? Array.prototype : Object.prototype)
          && Object.getPrototypeOf(value) !== null)
        || "toJSON" in value) {
      throw new TenuoConfigurationError("tool defaults must be concrete JSON values; send computed defaults explicitly");
    }
    seen.add(value);
    const descriptors = Object.getOwnPropertyDescriptors(value);
    for (const key of Reflect.ownKeys(descriptors)) {
      const descriptor = Reflect.get(descriptors, key) as PropertyDescriptor;
      if (typeof key !== "string" || !("value" in descriptor)
          || (!descriptor.enumerable && !(array && key === "length"))) {
        throw new TenuoConfigurationError("tool defaults must contain only enumerable data properties");
      }
    }
    // Serialize descriptor values directly. Never re-read the original object
    // or let JSON.stringify invoke an accessor or serialization hook on it.
    let text: string;
    if (array) {
      const length = descriptors.length!.value as number;
      if (Object.keys(descriptors).length !== length + 1) {
        throw new TenuoConfigurationError("tool defaults must contain dense JSON arrays");
      }
      const items: string[] = [];
      for (let index = 0; index < length; index++) {
        const descriptor = descriptors[String(index)];
        if (descriptor === undefined) {
          throw new TenuoConfigurationError("tool defaults must contain dense JSON arrays");
        }
        items.push(serialize(descriptor.value, depth + 1));
      }
      text = `[${items.join(",")}]`;
    } else {
      text = `{${Object.entries(descriptors).map(([key, descriptor]) =>
        `${JSON.stringify(key)}:${serialize(descriptor.value, depth + 1)}`).join(",")}}`;
    }
    seen.delete(value);
    return text;
  }
  if (defaults === null || typeof defaults !== "object" || Array.isArray(defaults)) {
    throw new TenuoConfigurationError("tool defaults must be a JSON object");
  }
  return serialize(defaults, 0);
}

/** A private immutable input snapshot, not an authorization token. */
function captureArguments(args: Readonly<Record<string, unknown>>): {
  readonly json: string;
  executionArgs(): Record<string, unknown>;
} {
  const text = JSON.stringify(args);
  if (typeof text !== "string") {
    throw new TenuoConfigurationError("arguments must be JSON");
  }
  return Object.freeze({
    json: text,
    executionArgs: () => plainArgs(JSON.parse(text)),
  });
}

function presentedEnvelope(
  value: unknown,
): { warrant: string; signature: string; approvals?: string[] } | undefined {
  if (value === null || typeof value !== "object") {
    return undefined;
  }
  const tenuo = value as { warrant?: unknown; signature?: unknown; approvals?: unknown };
  if (typeof tenuo.warrant !== "string" || tenuo.warrant.length === 0) {
    return undefined;
  }
  if (typeof tenuo.signature !== "string" || tenuo.signature.length === 0) {
    return undefined;
  }
  if (tenuo.approvals != null &&
      (!Array.isArray(tenuo.approvals) || tenuo.approvals.some((item) => typeof item !== "string"))) {
    return undefined;
  }
  const approvals = tenuo.approvals ?? undefined;
  return {
    warrant: tenuo.warrant,
    signature: tenuo.signature,
    ...(approvals !== undefined && approvals.length > 0 ? { approvals } : {}),
  };
}

function tenuoEnvelope(
  meta: unknown,
): { warrant: string; signature: string; approvals?: string[] } | undefined {
  if (meta === null || typeof meta !== "object") {
    return undefined;
  }
  const root = meta as { tenuo?: unknown; _meta?: unknown };
  const block = root.tenuo ?? (root._meta as { tenuo?: unknown } | undefined)?.tenuo;
  return presentedEnvelope(block);
}

const HANDLER_POLICY_KEYS = new Set(["defaults", "allow", "onReceipt", "nonceStore", "onNonceStoreError"]);
const VERIFY_OPTION_KEYS = new Set([
  "defaults",
  "allow",
  "onReceipt",
  "nonceStore",
  "onNonceStoreError",
  "requestId",
]);
const ATTACH_OPTION_KEYS = new Set(["approvals", "onReceipt", "requestId"]);
function assertKnownKeys(value: object, known: ReadonlySet<string>, label: string): void {
  const unknown = Object.keys(value).filter((key) => !known.has(key));
  if (unknown[0] !== undefined) {
    throw new TenuoConfigurationError(
      `${label} has unknown key '${unknown[0]}'. Use ${[...known].join(", ")}.`,
    );
  }
}

function isHandlerPolicy(value: unknown): value is McpHandlerPolicy {
  if (value === null || typeof value !== "object" || Array.isArray(value) || typeof value === "function") {
    return false;
  }
  const keys = Object.keys(value);
  assertKnownKeys(value, HANDLER_POLICY_KEYS, "mcp.handler() policy");
  const record = value as {
    allow?: unknown;
    onReceipt?: unknown;
    nonceStore?: unknown;
    onNonceStoreError?: unknown;
  };
  const hasAllow =
    "allow" in record && record.allow !== null && typeof record.allow === "object" && !Array.isArray(record.allow);
  const hasReceipt = "onReceipt" in record && typeof record.onReceipt === "function";
  const hasNonce = "nonceStore" in record && record.nonceStore !== null && typeof record.nonceStore === "object";
  const hasStoreError = "onNonceStoreError" in record && typeof record.onNonceStoreError === "function";
  return keys.includes("defaults") || keys.length === 0 || hasAllow || hasReceipt || hasNonce || hasStoreError;
}

function admitPop(
  store: McpVerifyOptions["nonceStore"],
  signature: string,
  onNonceStoreError?: (error: unknown) => void | Promise<void>,
): Promise<void> {
  if (store === undefined) {
    return Promise.resolve();
  }
  let canonical: string;
  try {
    canonical = `tenuo-pop-v1:${loadWasm().sdkCanonicalMetaSignature(signature)}`;
  } catch (cause) {
    const error = new TenuoConfigurationError(
      "could not canonicalize an authorized proof for replay protection",
    );
    error.cause = cause;
    return Promise.reject(error);
  }
  return admitNonce(store, canonical, onNonceStoreError, () =>
    new AuthorizationDeniedError(
      "TENUO_INVALID_POP",
      "PoP replay detected — this authorization token was already consumed.",
    ),
  );
}

/** The request hash core wrote into the decision receipt, when there is one. */
function receiptRequestHash(receipt: string | undefined): string | undefined {
  if (receipt === undefined) {
    return undefined;
  }
  try {
    return loadWasm().sdkVerifyReceipt(receipt).request_hash;
  } catch {
    return undefined;
  }
}

function emitReceipt(
  onReceipt: ((receipt: string) => void | Promise<void>) | undefined,
  receipt: string | undefined,
  session?: SessionContract,
  host?: object,
): void {
  collectReceipt(receipt, session, host);
  emitIsolatedReceipt(onReceipt, receipt);
}

function plainArgs(value: unknown): Record<string, unknown> {
  if (value instanceof Map) {
    return Object.fromEntries(value);
  }
  if (value !== null && typeof value === "object" && !Array.isArray(value)) {
    return { ...(value as Record<string, unknown>) };
  }
  return {};
}

function jsonRpcError(error: unknown): McpJsonRpcError {
  if (error instanceof TenuoError) {
    const code: TenuoErrorCode = error.code;
    const rpc = code === "TENUO_APPROVAL_REQUIRED" ? -32002 : code === "TENUO_CANONICALIZATION" ? -32602 : -32001;
    return { code: rpc, message: error.message, data: { tenuo: { code } } };
  }
  const message = error instanceof Error ? error.message : String(error);
  return { code: -32001, message };
}
