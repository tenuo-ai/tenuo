#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import { copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { setTimeout as sleep } from "node:timers/promises";
import { channelPlan, checkWorkspace } from "./npm-release-policy.mjs";

const workspace = resolve(dirname(fileURLToPath(import.meta.url)), "..");
export const REGISTRY = "https://registry.npmjs.org";
const packages = ["@tenuo/core", "@tenuo/mcp"];
const attempts = 12;
const delayMs = 10_000;

function npm(args, options = {}) {
  return execFileSync("npm", [...args, `--registry=${REGISTRY}`, "--fetch-retries=0"], {
    encoding: "utf8",
    timeout: 120_000,
    maxBuffer: 8 * 1024 * 1024,
    shell: process.platform === "win32",
    ...options,
  });
}

export async function retry(operation, { tries = attempts, delay = delayMs, wait = sleep, log = console.warn } = {}) {
  for (let attempt = 1; ; attempt++) {
    try {
      return await operation();
    } catch (error) {
      log(`Attempt ${attempt}/${tries}: ${error.message}`);
      if (attempt >= tries || error.retryable === false) throw error;
      await wait(delay);
    }
  }
}

export function registryMetadata(name, run = npm) {
  try {
    const result = JSON.parse(run(["view", name, "versions", "dist-tags", "--json", "--prefer-online"]));
    if (!Array.isArray(result.versions) || !result["dist-tags"] || typeof result["dist-tags"] !== "object") {
      throw new Error(`invalid registry metadata for ${name}`);
    }
    return result;
  } catch (error) {
    // Only a confirmed 404 means a first publication. Network/auth failures
    // cannot be interpreted as permission to reset a channel.
    let response;
    try { response = JSON.parse(error.stdout?.toString() ?? ""); } catch { /* not JSON */ }
    if (response?.error?.code === "E404") return { versions: [], "dist-tags": {} };
    throw error;
  }
}

function plan(name, version, metadata) {
  try {
    return channelPlan(version, metadata);
  } catch (error) {
    throw new Error(`${name}: ${error.message}`);
  }
}

export function installCases(plans) {
  return Object.entries(plans).flatMap(([name, { expected, updates }]) => {
    // A first-ever stable publication need not have a beta channel yet.
    const tags = ["latest", "beta", ...(updates.includes("next") ? ["next"] : [])];
    return tags.filter((tag) => expected[tag]).map((tag) => ({
      name, tag, expected: expected[tag], spec: tag === "latest" ? name : `${name}@${tag}`,
    }));
  });
}

export function verifyInstall({ name, tag, expected, spec }, { run = npm, runtime = execFileSync } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "tenuo-registry-"));
  let actual = "<not installed>";
  let phase = "install";
  // Neither the workspace lockfile/cache nor publishing credentials should
  // affect this public, external-consumer install.
  const env = Object.fromEntries(Object.entries(process.env).filter(([key]) =>
    !/^npm_config_/i.test(key) && !["NODE_AUTH_TOKEN", "NPM_TOKEN", "GH_TOKEN", "GITHUB_TOKEN", "NODE_PATH", "NODE_OPTIONS"].includes(key) &&
    !/^ACTIONS_/.test(key)));
  env.NPM_CONFIG_USERCONFIG = join(dir, "user.npmrc");
  env.NPM_CONFIG_GLOBALCONFIG = join(dir, "global.npmrc");
  writeFileSync(env.NPM_CONFIG_USERCONFIG, "");
  writeFileSync(env.NPM_CONFIG_GLOBALCONFIG, "");
  writeFileSync(join(dir, "package.json"), JSON.stringify({ private: true, type: "module" }));
  try {
    run(["install", "--omit=dev", "--no-audit", "--no-fund", "--prefer-online", "--cache", join(dir, "cache"), spec], { cwd: dir, env });
    phase = "version";
    actual = JSON.parse(readFileSync(join(dir, "node_modules", name, "package.json"), "utf8")).version;
    if (actual !== expected) throw new Error("installed version does not match policy");
    phase = "runtime";
    const consumer = join(workspace, "packages", name.split("/")[1], "scripts", "pack-smoke-consumer.mjs");
    copyFileSync(consumer, join(dir, "smoke.mjs"));
    runtime(process.execPath, [join(dir, "smoke.mjs")], {
      cwd: dir, env: { ...env, NODE_ENV: "test" }, encoding: "utf8", timeout: 60_000,
    });
    console.log(`${name} channel=${tag} expected=${expected} actual=${actual}: install and runtime passed`);
  } catch (cause) {
    const error = new Error(`${name} channel=${tag} expected=${expected} actual=${actual} phase=${phase}: ${cause.message}`, { cause });
    // A broken installed artifact is not registry propagation.
    error.retryable = phase !== "runtime";
    throw error;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

export async function release({ publish = false, metadata = registryMetadata, run = npm, verify = verifyInstall, retryOptions } = {}) {
  const { version } = checkWorkspace();
  let plans = {};
  const history = {};
  // Preflight both packages before writing anything. Fail closed on rollback.
  for (const name of packages) {
    history[name] = await retry(() => metadata(name), retryOptions);
    plans[name] = plan(name, version, history[name]);
  }
  if (publish) {
    // Publishing must not move a consumer-facing tag before the rollback check
    // or before both packages exist. A version-specific staging tag is harmless
    // if a failed run needs to be retried.
    const staging = `release-${version}`;
    for (const name of packages) {
      if (!history[name].versions.includes(version)) {
        run(["publish", "--access", "public", "--provenance", "--tag", staging], {
          cwd: join(workspace, "packages", name.split("/")[1]), stdio: "inherit",
        });
      }
      await retry(() => {
        if (!metadata(name).versions.includes(version)) throw new Error(`${name}@${version} is not visible yet`);
      }, retryOptions);
    }
    // Re-read after publication, guarding against tag changes during upload.
    plans = {};
    for (const name of packages) {
      plans[name] = plan(name, version, await retry(() => metadata(name), retryOptions));
    }
    for (const name of packages) {
      for (const tag of plans[name].updates) {
        run(["dist-tag", "add", `${name}@${version}`, tag], { stdio: "inherit" });
      }
    }
    for (const name of packages) {
      if ((await retry(() => metadata(name), retryOptions))["dist-tags"][staging]) run(["dist-tag", "rm", name, staging], { stdio: "inherit" });
    }
  }
  // Verify unchanged channels too: after stable ships, beta releases must
  // leave unqualified installs on stable and stable releases must retain beta.
  for (const consumer of installCases(plans)) {
    await retry(() => verify(consumer), retryOptions);
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const command = process.argv[2];
  if (!["publish", "verify"].includes(command) || process.argv.length !== 3) {
    console.error("usage: npm-registry-release.mjs publish | verify");
    process.exitCode = 2;
  } else {
    try { await release({ publish: command === "publish" }); }
    catch (error) { console.error(error.message); process.exitCode = 1; }
  }
}
