# npm release policy

This policy covers the public `@tenuo/core` and `@tenuo/mcp` packages. The two
packages release in lockstep and use the same npm channel.

## Dist-tags

| Package version | Primary npm dist-tag | Meaning |
|---|---|---|
| `X.Y.Z-beta.N` | `beta` | Public preview; APIs may still change within the documented beta contract. |
| `X.Y.Z-rc.N` | `next` | Stable candidate undergoing final compatibility and packaging qualification. |
| `X.Y.Z` | `latest` | Stable release. |

Before the first stable npm release, `beta` and `latest` both point to the
recommended beta. New users should use the unqualified package names; explicit
`@beta` opts into the preview channel, including after stable ships. An
unqualified install is still beta software while `latest` names a beta version.

Once a stable version has been published, `latest` tracks stable releases and
`beta` tracks previews. Release candidates use `next` and never move `latest`.
The stable-release checks below apply to stable **versions**, not to a beta
being made available through the default install channel.

`scripts/npm-release-policy.mjs` derives the primary publish channel and plans
additional tag updates from registry history. Other prerelease identifiers and
build metadata are rejected. `scripts/npm-registry-release.mjs` publishes both
packages through version-specific staging tags, then advances the intended
channels only after both versions are visible. It refuses backward tag moves,
including old release reruns and stable versions below published stable history,
and checks published stable versions before
allowing a beta to advance `latest`. A broken stable/latest mapping fails closed. RC releases also reject drift
between pre-stable `latest` and `beta`, without promoting an RC to `latest`.
Missing required channels fail preflight; only a stable release without any
beta history may omit the beta channel.

The release workflow serializes publication and verification across release refs,
so a later release cannot advance tags while an earlier release is verifying. All publishers
must use this coordinated flow; npm has no compare-and-swap operation for tags,
so manual concurrent tag changes are not supported. Existing versions are not
republished on reruns. Staging tags from an interrupted run are cleaned up on retry. Cleanup failures
warn with the exact package and tag but do not block the separate consumer
verification job: an unused version-specific staging tag does not affect
`latest`, `beta`, or `next`. Publication and channel-promotion failures remain
fatal. A maintainer with sufficient npm permissions can remove a leftover tag
with the command in the warning.

After promotion, the publisher exports the exact expected versions to a separate
verification job. That job runs on a fresh runner with read-only contents
permission, no OIDC permission or npm secrets, and no persisted checkout
credentials. Post-publish consumer code never runs in the publishing process or runner.
Each package is installed from the public registry in its own
clean directory using its unqualified name and explicit `@beta` tag (and `@next`
for release candidates). A first stable release without any historical beta has no beta
channel to check. Installed versions must match the policy, including channels
that should remain unchanged. Each install has a fresh npm cache, no workspace
lockfile or npm/GitHub/OIDC credentials, and normal peer dependency resolution. The
same runtime consumers used by the pre-publish pack checks exercise imports,
WASM, and allow/deny behavior. Runtime failures stop immediately; registry
queries, install failures, and version mismatches retry at most 12 times with
10-second delays. Each npm command has a 120-second timeout with npm's internal
fetch retries disabled. Failures report package, channel, expected/actual
version, and whether installation, version verification, or runtime failed.

Both package-level `publish:npm` commands invoke the coordinated publisher for
**both** packages; run them only through the release workflow after its gates.

To verify the current workspace release without publishing or changing tags:

```bash
pnpm install --frozen-lockfile
node scripts/npm-registry-release.mjs verify
```

## Supported runtime and MCP versions

- Node.js 20 is the minimum supported runtime; CI also qualifies Node.js 22 and
  24, plus packed-package installation on Windows.
- `@tenuo/mcp` supports `@modelcontextprotocol/server` v2 according to the peer
  range in its published `package.json`.
- `@tenuo/mcp` must declare a peer range containing the exact `@tenuo/core`
  version being released. Core is published and confirmed visible before MCP.

## Every npm release

- [ ] `@tenuo/core` and `@tenuo/mcp` have the same valid semantic version.
- [ ] `pnpm test:release-policy` passes, including rollback and stable-channel protection cases.
- [ ] The coordinated repository release tag matches the package version or its
      stable base version. A release whose tag does not match skips npm only
      when both packages are already published at their current version.
- [ ] `TypeScript SDK`, `TypeScript SDK (Node 22)`, `TypeScript SDK (Node 24)`,
      and `TypeScript SDK (Windows pack smoke)` are green.
- [ ] `TypeScript Red Team Tests`, `TypeScript Differential Security`, and
      `TypeScript Mutation Security` are green.
- [ ] Rebuilt public WASM bindings have no generated drift.
- [ ] Core and MCP packed-package smoke tests install their tarballs as external
      consumers and pass.
- [ ] The runnable Node/MCP examples and compatibility lanes are green.
- [ ] Open runnable-example and compatibility blockers are resolved or
      explicitly waived: [#580](https://github.com/tenuo-ai/tenuo/issues/580),
      [#585](https://github.com/tenuo-ai/tenuo/issues/585), and
      [#640](https://github.com/tenuo-ai/tenuo/issues/640).
- [ ] Publishing uses npm provenance and the derived dist-tag.
- [ ] Registry installs and runtime smoke checks pass for both packages and all expected channels.

The named compatibility, packaging, and generated-WASM checks above are
enforced by `.github/workflows/ci.yml`; the three TypeScript security checks
are enforced by `.github/workflows/security.yml`. The version/channel check, packed
consumer smoke tests, provenance-enabled publish, publication ordering, and
registry verification are enforced again by `.github/workflows/release.yml`.
Before a stable publish, the release workflow also requires successful Node 20,
Node 22, Node 24, Windows pack-smoke, and TypeScript security check runs from
GitHub Actions for the exact tagged commit, waiting up to 30 minutes for them
to finish.

## Additional stable-release gate

Before changing the package versions to stable `X.Y.Z`:

- [ ] Public API changes are reviewed for semantic-version compatibility and
      documented in the changelog and package READMEs.
- [ ] The supported Node and MCP ranges above are still accurate.
- [ ] All security, differential, mutation, compatibility, and packed-consumer
      checks named above are required and green on the release commit.
- [ ] The published tarballs contain only the declared `files`, include licenses
      and type declarations, and load without the monorepo present.
- [ ] The generated WASM and JavaScript adapter correspond to the release commit.
- [ ] The channel plan reports `latest` for the stable version and keeps
      subsequent beta releases off `latest`.
- [ ] The release owner verifies the provenance attestations and final registry
      dist-tags for both packages.

Product adoption targets and private launch criteria are intentionally outside
this package-release gate.

## 0.3.8-beta.0 release scope

For the coordinated 0.3.8 release, the release owner explicitly deferred
[#580](https://github.com/tenuo-ai/tenuo/issues/580),
[#585](https://github.com/tenuo-ai/tenuo/issues/585), and
[#640](https://github.com/tenuo-ai/tenuo/issues/640) on 2026-11-24.
This satisfies the explicit-waiver option in the checklist for this release
only. The issues remain open for later work. Both npm packages remain on the
`beta` channel at `0.3.8-beta.0`; this does not qualify a stable npm release
or waive the CI, security, packaging, or provenance checks above.

## 0.3.9-beta.0 release scope

The coordinated 0.3.9 release retains the Node.js beta scope. The release
owner agreed on 2026-11-27 to defer the broader example and new-runtime
backlog: #580 (wrapped-tool example), #585 (Cloudflare Workers), and #640
(Hono Node example). These remain open and are not blockers for this release.
This does not waive CI, security, packaging, or provenance checks, and neither
package is promoted to the stable npm channel.

## 0.3.10-beta.0 release scope

The coordinated 0.3.10 release retains the Node.js beta scope. The release
plan dated 2026-12-04 explicitly defers #580 (wrapped-tool example),
#585 (Cloudflare Workers), and #640 (Hono Node example) for this release.
These issues remain open. Both packages publish as `0.3.10-beta.0` on the
`beta` channel. This waiver does not waive CI, security, packaging, or
provenance checks and does not qualify a stable npm release.
