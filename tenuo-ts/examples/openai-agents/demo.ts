import { RunContext } from "@openai/agents";
import { AuthorizationDeniedError } from "@tenuo/core";
import { approvedMessage, createHarness } from "./protected-tool.ts";

process.env.TENUO_ALLOW_DEV ??= "1";
const { tenuo, enqueue, session, delivered } = createHarness();

await tenuo.withSession(session, async () => {
  const context = new RunContext();
  for (const queue of ["support", "billing"]) {
    const input = JSON.stringify({ queue, message: approvedMessage });
    try {
      console.log(await enqueue.invoke(context, input));
    } catch (error) {
      if (!(error instanceof AuthorizationDeniedError)) throw error;
      console.log(`denied for ${queue}: ${error.code}`);
    }
  }
});
console.log(`messages delivered: ${delivered.length}`);
