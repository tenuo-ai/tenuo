import assert from "node:assert/strict";
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { channelPlan, checkWorkspace } from "./npm-release-policy.mjs";
import { installCases, registryMetadata, release, retry, verifyConsumers, verifyInstall } from "./npm-registry-release.mjs";

const beta = "0.3.10-beta.0";
const prior = "0.3.6-beta.0";
const snapshot = (tags, versions = Object.values(tags)) => ({ "dist-tags": tags, versions });

test("before stable, beta advances both channels and repairs the observed drift", () => {
  assert.deepEqual(channelPlan(beta, snapshot({ latest: prior, beta })).updates, ["beta", "latest"]);
  assert.equal(channelPlan(beta, snapshot({ latest: prior, beta })).expected.latest, beta);
});

test("after stable, beta preserves latest, including when stable is newer than beta", () => {
  assert.deepEqual(channelPlan(beta, snapshot({ latest: "1.0.0", beta: prior })), {
    updates: ["beta"], expected: { latest: "1.0.0", beta },
  });
  assert.throws(() => channelPlan(beta, snapshot({ latest: prior }, ["1.0.0", prior])), /repair latest/);
  assert.throws(() => channelPlan(beta, snapshot({}, ["1.0.0"])), /repair latest/);
});

test("stable and RC releases preserve the other channels", () => {
  assert.deepEqual(channelPlan("0.3.10", snapshot({ latest: beta, beta })).expected, { latest: "0.3.10", beta });
  assert.deepEqual(channelPlan("0.3.10-rc.0", snapshot({ latest: beta, beta })).updates, ["next"]);
});

test("old reruns and malformed tags fail closed; equal versions are idempotent", () => {
  for (const tags of [{ beta }, { latest: beta }, { beta: "broken" }]) {
    assert.throws(() => channelPlan(prior, snapshot(tags)), /refusing to move/);
  }
  assert.throws(() => channelPlan("0.3.9", snapshot({ latest: "0.3.10" })), /backward/);
  assert.doesNotThrow(() => channelPlan(beta, snapshot({ latest: beta, beta })));
});

test("four independent consumer cases use unqualified and explicit beta specs", () => {
  const plans = Object.fromEntries(["@tenuo/core", "@tenuo/mcp"].map((name) => [name, channelPlan(beta, snapshot({ latest: prior, beta }))]));
  assert.deepEqual(installCases(plans).map(({ spec }) => spec), ["@tenuo/core", "@tenuo/core@beta", "@tenuo/mcp", "@tenuo/mcp@beta"]);
});

test("registry errors cannot be mistaken for unpublished packages", () => {
  const fail = (code) => () => { throw Object.assign(new Error(code), { stdout: JSON.stringify({ error: { code } }) }); };
  assert.deepEqual(registryMetadata("@tenuo/core", fail("E404")), snapshot({}, []));
  assert.throws(() => registryMetadata("@tenuo/core", fail("E401")), /E401/);
  assert.throws(() => registryMetadata("@tenuo/core", () => '{}'), /invalid registry metadata/);
});

test("propagation retries are bounded and runtime failures are immediate", async () => {
  let calls = 0;
  const options = { tries: 3, wait: async () => {}, log: () => {} };
  await retry(() => { if (++calls < 3) throw new Error("not visible"); }, options);
  assert.equal(calls, 3);
  calls = 0;
  await assert.rejects(retry(() => { calls++; throw new Error("not visible"); }, options), /not visible/);
  assert.equal(calls, 3);
  calls = 0;
  await assert.rejects(retry(() => { calls++; throw Object.assign(new Error("broken WASM"), { retryable: false }); }, options), /broken WASM/);
  assert.equal(calls, 1);
});

const consumer = { name: "@tenuo/mcp", spec: "@tenuo/mcp@beta", tag: "beta", expected: beta };
function fakeInstall(version, dirs) {
  return (args, { cwd, env }) => {
    dirs.push(cwd);
    assert.equal(args.at(-1), consumer.spec);
    assert.equal(args.includes("--legacy-peer-deps"), false);
    assert.equal(args.includes("--force"), false);
    assert.equal(env.NODE_AUTH_TOKEN, undefined);
    assert.equal(env.NPM_TOKEN, undefined);
    for (const key of ["ACTIONS_ID_TOKEN_REQUEST_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_URL", "ACTIONS_RUNTIME_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"]) {
      assert.equal(env[key], undefined, `${key} must not reach consumer subprocesses`);
    }
    assert.equal(existsSync(join(cwd, "package-lock.json")), false);
    const path = join(cwd, "node_modules", consumer.name);
    mkdirSync(path, { recursive: true });
    writeFileSync(join(path, "package.json"), JSON.stringify({ version }));
  };
}

test("installs are fresh, validate on-disk versions, and clean up after failure", () => {
  const dirs = [];
  let runtimeCalls = 0;
  const runtime = () => { runtimeCalls++; };
  assert.throws(() => verifyInstall(consumer, { run: fakeInstall(prior, dirs), runtime }),
    /@tenuo\/mcp channel=beta expected=0.3.10-beta.0 actual=0.3.6-beta.0 phase=version/);
  assert.equal(runtimeCalls, 0);
  verifyInstall(consumer, { run: fakeInstall(beta, dirs), runtime });
  assert.equal(runtimeCalls, 1);
  assert.notEqual(dirs[0], dirs[1]);
  assert.ok(dirs.every((dir) => !existsSync(dir)));
});

test("install errors and runtime errors have distinct actionable diagnostics", () => {
  assert.throws(() => verifyInstall(consumer, { run: () => { throw new Error("ERESOLVE"); } }), /actual=<not installed> phase=install: ERESOLVE/);
  const dirs = [];
  assert.throws(() => verifyInstall(consumer, { run: fakeInstall(beta, dirs), runtime: () => { throw new Error("broken WASM"); } }),
    (error) => error.retryable === false && /phase=runtime: broken WASM/.test(error.message));
  assert.ok(dirs.every((dir) => !existsSync(dir)));
});

test("a stale release fails before any publish or tag mutation", async () => {
  await assert.rejects(release({ publish: true, metadata: () => snapshot({ latest: "99.0.0", beta: "99.0.0-beta.0", next: "99.0.0-rc.0" }),
    run: () => assert.fail("must not mutate npm"), verify: () => assert.fail("must not install") }), /backward/);
});

test("both artifacts precede promotion; retrying an existing version repairs tags without republishing", async () => {
  const { version, distTag } = checkWorkspace();
  const state = Object.fromEntries(["@tenuo/core", "@tenuo/mcp"].map((name) => [name, snapshot({ latest: prior, beta: prior }, [prior])]));
  const commands = [];
  const verified = [];
  const run = (args, options) => {
    commands.push(args);
    if (args[0] === "publish") {
      const name = options.cwd.endsWith("core") ? "@tenuo/core" : "@tenuo/mcp";
      state[name].versions.push(version);
      state[name]["dist-tags"][args.at(-1)] = version;
    } else if (args[1] === "add") {
      assert.ok(Object.values(state).every(({ versions }) => versions.includes(version)));
      const name = args[2].slice(0, args[2].lastIndexOf("@"));
      state[name]["dist-tags"][args[3]] = version;
    } else if (args[1] === "rm") delete state[args[2]]["dist-tags"][args[3]];
  };
  const options = { publish: true, metadata: (name) => structuredClone(state[name]), run, verify: (item) => verified.push(item) };
  await verifyConsumers(await release(options), { verify: options.verify });
  assert.equal(commands.filter(([cmd]) => cmd === "publish").length, 2);
  assert.ok(commands.filter(([cmd]) => cmd === "publish").every((args) => args.at(-1) === `release-${version}`));
  assert.equal(verified.length, distTag === "next" ? 6 : 4);
  commands.length = 0;
  await verifyConsumers(await release(options), { verify: options.verify });
  assert.equal(commands.filter(([cmd]) => cmd === "publish").length, 0);
});

test("a tag advanced during publishing is checked again before promotion", async () => {
  const { version, distTag } = checkWorkspace();
  let calls = 0;
  await assert.rejects(release({ publish: true,
    metadata: () => ++calls <= 4 ? snapshot({ latest: prior, beta: prior }, [prior, version]) : snapshot({ latest: "99.0.0", beta: "99.0.0-beta.0", next: "99.0.0-rc.0" }, [version, "99.0.0"]),
    run: () => assert.fail("no mutation expected"), verify: () => assert.fail("must not verify"),
  }), /backward/);
});


test("RC preflight rejects default-channel drift without promoting the RC to latest", () => {
  assert.throws(() => channelPlan("0.3.11-rc.0", snapshot({ latest: prior, beta })), /must match beta/);
  const planned = channelPlan("0.3.11-rc.0", snapshot({ latest: beta, beta }));
  assert.deepEqual(planned.updates, ["next"]);
  assert.equal(planned.expected.latest, beta);
});

test("required channels cannot disappear from verification", () => {
  assert.throws(() => channelPlan("0.3.11-rc.0", snapshot({ beta })), /missing required latest/);
  assert.throws(() => channelPlan("0.3.11-rc.0", snapshot({ latest: beta }, [beta])), /missing required beta/);
  assert.throws(() => channelPlan("0.3.11", snapshot({ latest: beta }, [beta])), /missing required beta/);
  assert.throws(() => channelPlan("0.3.11-rc.0", snapshot({ latest: "0.3.10" }, ["0.3.10", beta])), /missing required beta/);
  assert.deepEqual(channelPlan("0.3.11", snapshot({}, [])).expected, { latest: "0.3.11" });
  assert.deepEqual(channelPlan("0.3.11", snapshot({ latest: "0.3.10" })).expected, { latest: "0.3.11" });
});

test("npm lifecycle scripts and runtime consumers receive no workflow credentials", () => {
  const keys = ["NODE_AUTH_TOKEN", "NPM_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_URL", "ACTIONS_RUNTIME_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"];
  const previous = Object.fromEntries(keys.map((key) => [key, process.env[key]]));
  const dirs = [];
  try {
    for (const key of keys) process.env[key] = "test-credential";
    verifyInstall(consumer, { run: fakeInstall(beta, dirs), runtime: (_command, _args, { env }) => {
      for (const key of keys) assert.equal(env[key], undefined);
    } });
  } finally {
    for (const key of keys) {
      if (previous[key] === undefined) delete process.env[key];
      else process.env[key] = previous[key];
    }
  }
});


test("a transient cleanup metadata failure still reaches every install check", async () => {
  const { version, distTag } = checkWorkspace();
  let promoted = false;
  let failures = 0;
  const verified = [];
  const consumers = await release({
    publish: true,
    metadata: () => {
      if (promoted && failures++ === 0) throw new Error("temporary registry outage during cleanup");
      return snapshot({ latest: prior, beta: prior }, [prior, version]);
    },
    run: (args) => { assert.equal(args[0], "dist-tag"); promoted = true; },
    verify: (consumer) => verified.push(consumer),
    retryOptions: { tries: 2, wait: async () => {}, log: () => {} },
  });
  await verifyConsumers(consumers, { verify: (consumer) => verified.push(consumer) });
  assert.equal(failures, 3); // failed core read, successful core retry, MCP read
  assert.equal(verified.length, distTag === "next" ? 6 : 4);
});


test("stable rollback is rejected even when latest was reset to a beta", () => {
  assert.throws(() => channelPlan("0.3.11", snapshot({ latest: beta, beta }, [beta, "1.0.0"])), /below an already published stable/);
  assert.deepEqual(channelPlan("1.0.0", snapshot({ latest: beta, beta }, [beta, "1.0.0"])).updates, ["latest"]);
});

test("publishing exports a snapshot without running untrusted consumers", async () => {
  const { version } = checkWorkspace();
  const consumers = await release({ publish: true,
    metadata: () => snapshot({ latest: prior, beta: prior }, [prior, version]),
    run: () => {}, verify: () => assert.fail("publisher must never run consumer code"),
  });
  const observed = [];
  await verifyConsumers(consumers, { verify: (consumer) => observed.push(consumer) });
  assert.deepEqual(observed, consumers);
  assert.ok(consumers.some(({ expected }) => expected === version));
});

test("verification rejects malformed exported plans before installing", async () => {
  const verify = () => assert.fail("must not install");
  await assert.rejects(verifyConsumers([], { verify }), /missing consumer/);
  await assert.rejects(verifyConsumers([{ ...consumer, spec: "malicious-package" }], { verify }), /invalid consumer install spec/);
  await assert.rejects(verifyConsumers([{ ...consumer, name: "malicious-package" }], { verify }), /invalid consumer package/);
});


test("denied staging cleanup warns for both packages and preserves consumer verification", async () => {
  const { version } = checkWorkspace();
  const warnings = [];
  const deleted = [];
  const consumers = await release({
    publish: true,
    metadata: () => snapshot({ latest: version, beta: version, [`release-${version}`]: version }),
    run: (args) => {
      if (args[1] === "rm") {
        deleted.push(args[2]);
        throw new Error("E403 Forbidden");
      }
    },
    warn: (message) => warnings.push(message),
    verify: () => assert.fail("publisher must not execute consumers"),
  });
  assert.deepEqual(deleted, ["@tenuo/core", "@tenuo/mcp"]);
  assert.equal(warnings.length, 2);
  assert.ok(warnings.every((message) => message.includes(`release-${version}`)));
  const verified = [];
  await verifyConsumers(consumers, { verify: (item) => verified.push(item) });
  assert.equal(verified.length, 4);
});

test("cleanup metadata exhaustion does not block verification, but promotion failures do", async () => {
  const { version } = checkWorkspace();
  let reads = 0;
  const warnings = [];
  const consumers = await release({
    publish: true,
    metadata: () => {
      if (++reads > 6) throw new Error("cleanup metadata unavailable");
      return snapshot({ latest: version, beta: version });
    },
    run: () => {}, warn: (message) => warnings.push(message),
    retryOptions: { tries: 2, wait: async () => {}, log: () => {} },
  });
  assert.equal(warnings.length, 2);
  assert.equal(consumers.length, 4);
  await assert.rejects(release({
    publish: true,
    metadata: () => snapshot({ latest: prior, beta: prior }, [prior, version]),
    run: () => { throw new Error("promotion denied"); },
    warn: () => assert.fail("promotion failure is fatal"),
  }), /promotion denied/);
});
