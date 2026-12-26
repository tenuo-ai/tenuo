import { tool } from "@openai/agents";
import { createTenuo, exact, oneOf } from "@tenuo/core";
import { z } from "zod";

const parameters = z.object({ queue: z.string(), message: z.string() });
export const approvedMessage = "Follow up on ticket 42";

export function createHarness() {
  const tenuo = createTenuo({ root: createTenuo.devRoot() });
  const delivered: z.infer<typeof parameters>[] = [];

  const guarded = tenuo.tool(
    {
      execute: async (input: z.infer<typeof parameters>) => {
        delivered.push(input);
        return `queued for ${input.queue}`;
      },
    },
    {
      capability: "enqueue",
      allow: { queue: oneOf(["support", "billing"]), message: exact(approvedMessage) },
    },
  );

  const enqueue = tool({
    name: "enqueue",
    description: "Send a message to a named team queue.",
    parameters,
    // Surface denials to the caller instead of returning a tool error string.
    errorFunction: null,
    execute: (input) => guarded.execute(input),
  });

  const session = tenuo.session({
    allow: { enqueue: { queue: exact("support"), message: exact(approvedMessage) } },
  });
  return { tenuo, enqueue, session, delivered };
}
