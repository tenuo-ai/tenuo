import { createTenuo, under } from "@tenuo/core";
import { guardHandler } from "@tenuo/mcp";
const tenuo = createTenuo({ root: createTenuo.devRoot() });
const session = tenuo.session({
  allow: { read_file: { path: under("/data") } },
});
const call = tenuo.mcp.attach(session, "read_file", { path: "/data/q3.pdf" });
let executed = false;
const handler = guardHandler(
  tenuo,
  "read_file",
  { allow: { path: under("/data") } },
  async ({ path }) => {
    executed = true;
    return { content: [{ type: "text", text: path }] };
  },
);
const allowed = await handler(call.arguments, { mcpReq: { _meta: call._meta } });
if (allowed.isError === true || allowed.content?.[0]?.text !== "/data/q3.pdf" || !executed) {
  throw new Error("expected allow: " + JSON.stringify(allowed));
}
executed = false;
const denied = await handler({ path: "/data/q3.pdf" }, {});
if (denied.isError !== true || executed) {
  throw new Error("expected deny without execute: " + JSON.stringify(denied));
}
console.log("mcp pack smoke ok");
