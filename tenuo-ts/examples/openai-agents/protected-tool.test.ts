import { RunContext } from "@openai/agents";
import { AuthorizationDeniedError, exact, TenuoConfigurationError } from "@tenuo/core";
import { describe, expect, it } from "vitest";
import { createHarness } from "./protected-tool.ts";

process.env.TENUO_ALLOW_DEV ??= "1";
const message = "Follow up on ticket 42";

describe("OpenAI Agents SDK protected tool", () => {
  it("only delivers the message permitted by the session", async () => {
    const { tenuo, enqueue, session, delivered } = createHarness();
    const invoke = (queue: string) =>
      enqueue.invoke(new RunContext(), JSON.stringify({ queue, message }));

    await tenuo.withSession(session, async () => {
      await expect(invoke("support")).resolves.toBe("queued for support");
      await expect(invoke("billing")).rejects.toMatchObject({
        code: "TENUO_CONSTRAINT_VIOLATION",
        field: "queue",
      });
    });
    expect(delivered).toEqual([{ queue: "support", message }]);
  });

  it("enforces the tool ceiling even if the session allows another queue", async () => {
    const { tenuo, enqueue, delivered } = createHarness();
    const session = tenuo.session({
      allow: { enqueue: { queue: exact("legal"), message: exact(message) } },
    });
    await expect(
      tenuo.withSession(session, () =>
        enqueue.invoke(new RunContext(), JSON.stringify({ queue: "legal", message })),
      ),
    ).rejects.toBeInstanceOf(AuthorizationDeniedError);
    expect(delivered).toEqual([]);
  });

  it("cannot run with no ambient session", async () => {
    const { enqueue, delivered } = createHarness();
    await expect(
      enqueue.invoke(new RunContext(), JSON.stringify({ queue: "support", message })),
    ).rejects.toBeInstanceOf(TenuoConfigurationError);
    expect(delivered).toEqual([]);
  });

  it("rejects a malformed message before delivery", async () => {
    const { tenuo, enqueue, session, delivered } = createHarness();
    await expect(
      tenuo.withSession(session, () =>
        enqueue.invoke(new RunContext(), JSON.stringify({ queue: "support", message: 42 })),
      ),
    ).rejects.toThrow();
    expect(delivered).toEqual([]);
  });
});
