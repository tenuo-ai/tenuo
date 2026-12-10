# AAT JWS vector interop

Results of running the AAT JWS test vectors
([`../../tests/vectors/aat-jws-vectors.json`](../../tests/vectors/aat-jws-vectors.json))
against implementations of `draft-niyikiza-oauth-attenuating-agent-tokens`.
An implementation is listed here only with its maintainers' agreement.

## Running the suite

For each vector, verify `chain_compact` and `pop.compact` as Section 8
describes, for the invocation `tool` with the arguments in `args_json`, at the
time `now`. The suite-level `trust_anchors` and `params` apply to every vector;
a vector's own `params` and `policy` override them, and `replay_state.before`
is the accepted PoP `jti` set when a vector tracks replay. Read `args_json`
and each token's `payload_json` with a parser that keeps a number's exact
value; [`README.md`](README.md) lists the conventions.

Record each verdict by vector id, as a JSON object:

```json
{"J.1": "PERMIT", "J.2": {"verdict": "DENY", "step": "2c"}}
```

Give the `step` for each DENY, as in the example, so the comparison can count
the denials that stop at the suite's expected step.

A vector your implementation does not support can be `"SKIP"`, with an
optional `"reason"`. An implementation with a different token format can
run the suite at the property level: express each scenario it can in its
own format, and record the rest as `"SKIP"` with a reason. Then compare:

```bash
python3 ietf/vectors/compare_results.py results.json
```

It prints the suite's SHA-256, so a report names the exact bytes it ran
against, then the count of agreements and every disagreement. Only verdicts
are compared: Section 8 permits some reordering, so a different failing step
is not a disagreement. The output also counts the agreed denials that stopped
at the suite's expected step, and `--steps` lists those that stopped at
another one. That count matters: an implementation that denies every vector at
an early step agrees with every DENY verdict without checking the fault a
vector was written for.

## Reporting

Open an issue or a pull request with the comparison output, and say:

- the implementation's name, language, version, and license;
- whether we may list it here and in the draft's Implementation Status
  section.

Report each disagreement, whether it is a bug on one side, an ambiguity in
the draft, or an intentional profile difference in a property-level run.
Describe profile differences explicitly; ambiguities are fixed in the draft.

## Results

The Same step column counts the agreed denials that failed at the suite's
expected step. It is n/a for a property-level run in another format, which
has no Section 8 step to report.

| Implementation | Language | Version | Suite SHA-256 | Agree | Same step | Skipped | Notes |
|---|---|---|---|---|---|---|---|
| `gen_vectors.py` self-check | Python | this repository | `b7a42e9dfdce7fbc…` | 229 / 229 | 175 / 175 | 0 | Generates the suite; its Section 8 verifier shares no code with Tenuo. |
| [VAID](https://github.com/solara-associates/vaid) (`vaid-mint`) | Rust | 0.11.0, Apache-2.0 | `b7a42e9dfdce7fbc…` | 22 / 229 | n/a | 207 | Property-level run in a different token format: VAID has no per-hop holder-key signing, JOSE headers, or constraint-predicate algebra, so most vectors testing those are `SKIP`, each with a per-scenario reason. 0 disagreements, 0 missing. [Harness](https://github.com/solara-associates/vaid/blob/254d7441e53df2d025311da73e81420c35b76959/crates/vaid-mint/examples/aat_interop_harness.rs), [results](https://github.com/solara-associates/vaid/blob/254d7441e53df2d025311da73e81420c35b76959/docs/aat-interop/s485-results.md). |
| [Mission-Bound Authorization reference architecture](https://github.com/mcguinness/mission-bound-authorization) (`mission-core`) | TypeScript | commit `020e7885`, BSD-2-Clause | `b7a42e9dfdce7fbc…` | 229 / 229 | not reported | 0 | Full run in the suite's token format: each vector's `presentation` goes through its Section 8 verifier, with no exclusions, in the project's CI. [Test](https://github.com/mcguinness/mission-bound-authorization/blob/020e78858199403903d5a873c7644523b965826a/src/packages/mission-core/test/aat-vectors.test.ts), [suite pin](https://github.com/mcguinness/mission-bound-authorization/blob/020e78858199403903d5a873c7644523b965826a/src/packages/mission-core/test/vectors/aat/README.md). |
| [aat](https://github.com/azatdavliatshin/aat) (`verifier`) | TypeScript | commit `d8131142`, Apache-2.0 | `b7a42e9dfdce7fbc…` | 229 / 229 | 175 / 175 | 0 | Full run in the suite's token format: the `aat-02` profile, written from the -02 text, follows Section 8 step by step with no exclusions, and every denial fails at the suite's expected step. Described in [draft-davliatshin-oauth-attenuation-chains-report](https://datatracker.ietf.org/doc/draft-davliatshin-oauth-attenuation-chains-report/). [Test](https://github.com/azatdavliatshin/aat/blob/d8131142742409889a8ec01fed3bf3de47aeafe0/verifier/test/aat02.suite.test.ts), [results](https://github.com/azatdavliatshin/aat/blob/d8131142742409889a8ec01fed3bf3de47aeafe0/verifier/results/aat02-results.json). |
| [Agent Passport System](https://github.com/agent-passport-system/agent-passport-system) (`agent-passport-system`) | TypeScript | 8.0.1, Apache-2.0 | `b7a42e9dfdce7fbc…` | 24 / 229 | n/a | 205 | Property-level run in a different format: APS does not implement AAT. Each scenario APS can express becomes an APS delegation record, checked with `verifyAuthorityDelegationChain`; the rest are `SKIP`, each with a reason. In five of the 24 (J.10.c, J.12, J.14, J.21.1, J.23.4) the harness caught the fault while translating, so those five do not show APS detecting it. 0 disagreements, 0 missing. [Report](https://github.com/tenuo-ai/tenuo/issues/1084), [harness and results](https://gist.github.com/aeoess/0595689da9721a3b78de2cc010382e36/8814dc6217dba87c90f9c530e56a916bc9fc2e01). |
| [visado](https://github.com/kanywst/visado) (`visado-chain-aat`) | Rust | commit `fe10b944`, Apache-2.0 | `b7a42e9dfdce7fbc…` | 229 / 229 | 175 / 175 | 0 | Full run in the suite's token format, with no exclusions, in the project's CI. `gen_vectors.py`'s verifier also agrees on nine chains minted by visado. [Report](https://github.com/tenuo-ai/tenuo/issues/1151), [test](https://github.com/kanywst/visado/blob/fe10b944a60d81db55f33e1c68d55bfa685488c6/crates/chain-aat/tests/vectors.rs), [results](https://github.com/kanywst/visado/tree/fe10b944a60d81db55f33e1c68d55bfa685488c6/interop/aat/results). |
| [CleiMesh](https://github.com/cleitonaugusto/cleimesh) (`cleimesh-aat`) | Rust | 0.2.9, commit `378d5ac`, MIT / Apache-2.0 | `b7a42e9dfdce7fbc…` | 229 / 229 | 148 / 175 | 0 | Full run in the suite's token format, with no exclusions. 27 agreed denials report a different step from the suite's expected step. The project's CI checks the suite's SHA-256 and regenerates the committed results, including steps. [Report](https://github.com/tenuo-ai/tenuo/issues/1206), [test](https://github.com/cleitonaugusto/cleimesh/blob/378d5ace2f12655ce8feb0987b659c5b02d1285b/cleimesh-aat/tests/vectors_02.rs), [results](https://github.com/cleitonaugusto/cleimesh/blob/378d5ace2f12655ce8feb0987b659c5b02d1285b/cleimesh-aat/interop/aat-jws/results.json), [CI run](https://github.com/cleitonaugusto/cleimesh/actions/runs/47034735197/job/144007981129). |
| [ADAE](https://github.com/shshhsdans-alt/ADAE) | Python | 0.21.2a1, commit `4e4bd126`, Apache-2.0 | `b7a42e9dfdce7fbc…` | 153 / 229 | n/a | 74 | Property-level run using `adae-delegation/1` and the experimental, opt-in `adae-argument-constraints/1` companion profile. 2 disagreements, 0 missing. See the scope and profile differences below. [Report](https://github.com/shshhsdans-alt/ADAE/blob/4e4bd12656908db931ae214b730f79af4b25dfae5f912670c3db61216c03a050/docs/evaluation/aat-interop-2026-12-08.md), [results](https://github.com/shshhsdans-alt/ADAE/blob/4e4bd12656908db931ae214b730f79af4b25dfae5f912670c3db61216c03a050/docs/evaluation/results/aat-interop-2026-12-08-results.json). |

### ADAE property-level comparison

The [maintainer's report](https://github.com/tenuo-ai/tenuo/issues/1227)
evaluates 155 mapped scenarios as synthetic signed ADAE envelopes, using
the -02 suite at Tenuo revision `c15cf5f1d4bc2a3f149e2052c4401efa58d5bfac`
(SHA-256 `b7a42e9dfdce7fbc1f623670bf060f90e6d6b25f64384cbab1bd79363e82209b`).
It does not pass the suite's compact AAT JWS tokens to ADAE or establish AAT
wire-format interoperability or conformance. AAT proof-of-possession,
nonce, and replay behavior are outside this run; Section 8 denial steps
are not reported. Skips are not passes.

The two disagreements are documented profile boundaries:

- `J.27.1`: AAT permits the unknown non-critical claim; ADAE's v1 signed
  delegation payload rejects unknown members.
- `J.27.6`: AAT permits optional holder JWK members; ADAE v1 permits
  exactly `kty`, `crv`, `kid`, and `x`.

For `J.21.22`, the adapter verifies once per original issuer/key pair and
permits if either call accepts. Both calls deny the mismatched root;
positive controls accept roots with the correct issuer/key pairing.
The pinned [per-case classifications](https://github.com/shshhsdans-alt/ADAE/blob/4e4bd12656908db931ae214b730f79af4b25dfae5f912670c3db61216c03a050/docs/evaluation/results/aat-interop-2026-12-08-cases.json)
and [adapter instructions](https://github.com/shshhsdans-alt/ADAE/blob/4e4bd12656908db931ae214b730f79af4b25dfae5f912670c3db61216c03a050/tools/aat_interop/README.md)
describe the mappings and reproduction procedure. The comparator exits
with status 1 because of the two reported disagreements.
