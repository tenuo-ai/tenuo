---
title: Attenuating Authorization Tokens for Agentic Delegation Chains
abbrev: Attenuating Agent Tokens
docname: draft-niyikiza-oauth-attenuating-agent-tokens-03
category: std
consensus: true
submissiontype: IETF
ipr: trust200902
area: Security
workgroup: Web Authorization Protocol (OAuth)

author:
  - fullname: Niki Aimable Niyikiza
    organization: Tenuo
    email: niki@tenuo.ai

normative:
  RFC8259:   # The JavaScript Object Notation (JSON) Data Interchange Format
  RFC3986:   # Uniform Resource Identifier (URI): Generic Syntax
  RFC7515:   # JWS
  RFC7517:   # JWK
  RFC7519:   # JWT
  RFC7638:   # JWK Thumbprint
  RFC8725:   # JSON Web Token Best Current Practices
  RFC7800:   # Proof-of-Possession Key Semantics for JWTs
  RFC8032:   # EdDSA
  RFC8037:   # CFRG ECDH and Signatures in JOSE (OKP keys)
  RFC9864:   # Fully-Specified Algorithms for JOSE and COSE
  RFC8785:   # JSON Canonicalization Scheme (JCS)
  RFC9278:   # JWK Thumbprint URI
  RFC9396:   # Rich Authorization Requests
  RFC9562:   # Universally Unique IDentifiers (UUIDs)
  RFC6749:   # OAuth 2.0 Authorization Framework
  RFC9201:   # OAuth Parameters for ACE
  RFC8414:   # OAuth 2.0 Authorization Server Metadata
  RFC8126:   # Guidelines for Writing an IANA Considerations Section

informative:
  I-D.ietf-oauth-status-list:
  I-D.ietf-oauth-transaction-tokens:
  I-D.ietf-oauth-identity-chaining:
  I-D.ietf-wimse-arch:
  I-D.li-oauth-delegated-authorization:
  I-D.mcguinness-oauth-mission:
  I-D.ietf-wimse-aims:
  I-D.asor-wimse-agent-delegation-chain:
  I-D.chen-oauth-agent-authz-use-cases:
  RFC2693:   # SPKI Certificate Theory
  RFC7942:   # Improving Awareness of Running Code: The Implementation Status Section
  RFC8949:   # Concise Binary Object Representation (CBOR)
  RFC8392:   # CBOR Web Token (CWT)
  RFC8693:   # OAuth 2.0 Token Exchange
  RFC9052:   # CBOR Object Signing and Encryption (COSE)
  RFC9334:   # Remote ATtestation procedureS (RATS) Architecture
  RFC9449:   # DPoP
  RFC9068:   # JWT Profile for OAuth 2.0 Access Tokens
  RFC8707:   # Resource Indicators for OAuth 2.0
  OIDC.Core:
    title: "OpenID Connect Core 1.0 incorporating errata set 2"
    author:
      - name: Nat Sakimura
      - name: John Bradley
      - name: Michael B. Jones
      - name: Breno de Medeiros
        ins: B. de Medeiros
      - name: Chuck Mortimore
    date: 2023
    target: https://openid.net/specs/openid-connect-core-1_0.html
  BISCUIT:
    title: "Biscuit: Distributed Authorization Tokens"
    target: https://doc.biscuitsec.org/reference/specifications.html
    author:
      - org: Eclipse Foundation
  UCAN:
    title: "User Controlled Authorization Network (UCAN) Specification, Version 1.0.0"
    author:
      - name: Brooklyn Zelenka
      - name: Irakli Gozalishvili
      - name: Daniel Holmgren
      - name: Philipp Krüger
    target: https://github.com/ucan-wg/spec
  MISSION-ATTENUATION:
    title: "Mission Offline Attenuation for OAuth 2.0"
    author:
      - name: Karl McGuinness
    date: 2026
    target: https://mcguinness.github.io/mission-bound-authorization/draft-mcguinness-oauth-mission-attenuation.html
  MISSION-RA:
    title: "Mission-Bound Authorization reference architecture"
    author:
      - name: Karl McGuinness
    target: https://github.com/mcguinness/mission-bound-authorization
  TENUO:
    title: "Tenuo"
    author:
      - org: Tenuo
    date: 2026
    target: https://github.com/tenuo-ai/tenuo
  VISADO:
    title: "visado"
    author:
      - name: kanywst
    target: https://github.com/kanywst/visado
  VISADO-INTEROP:
    title: "visado interop report against the -02 JWS vectors"
    author:
      - name: kanywst
    date: 2026-11-24
    target: https://github.com/tenuo-ai/tenuo/issues/1151
  VISADO-HARNESS:
    title: "visado AAT interop harness at commit fe10b944"
    author:
      - name: kanywst
    target: https://github.com/kanywst/visado/blob/fe10b944a60d81db55f33e1c68d55bfa685488c6/interop/aat/run.sh
  VISADO-RESULTS:
    title: "visado AAT interop results at commit fe10b944"
    author:
      - name: kanywst
    target: https://github.com/kanywst/visado/tree/fe10b944a60d81db55f33e1c68d55bfa685488c6/interop/aat/results
  WARDEN:
    title: "Warden"
    author:
      - name: Igor Kammer Grahl
    date: 2026
    target: https://github.com/IgorKammerGrahl/Warden
  ARCP:
    title: "Agent Runtime Controls Profile (ARCP)"
    author:
      - name: Udaykishore Resu
    date: 2026
    target: https://github.com/udaykishore-resu/arcp
  CEDAR:
    title: "Cedar Policy Language Reference Guide"
    target: https://docs.cedarpolicy.com/
    author:
      - org: Cedar Policy
  MACAROONS:
    title: "Macaroons: Cookies with Contextual Caveats for Decentralized Authorization in the Cloud"
    author:
      - name: Arnar Birgisson
      - name: Joe Gibbs Politz
      - name: Ulfar Erlingsson
      - name: Ankur Taly
      - name: Michael Vrable
      - name: Mark Lentczner
    date: 2014
    seriesinfo:
      NDSS: "2014"
    target: https://research.google/pubs/pub41892/
  SALTZER75:
    title: "The Protection of Information in Computer Systems"
    author:
      - name: Jerome H. Saltzer
      - name: Michael D. Schroeder
    date: 1975
    seriesinfo:
      Proceedings of the IEEE: "Vol. 63, No. 9"
    target: https://doi.org/10.1109/PROC.1975.9939
  HARDY88:
    title: "The Confused Deputy (or why capabilities might have been invented)"
    author:
      - name: Norm Hardy
    date: 1988
    seriesinfo:
      ACM SIGOPS Operating Systems Review: "Vol. 22, No. 4"
    target: https://dl.acm.org/doi/10.1145/54289.871709
  CAMEL25:
    title: "Defeating Prompt Injections by Design"
    author:
      - name: Edoardo Debenedetti
      - name: Ilia Shumailov
      - name: Tianqi Fan
      - name: Jamie Hayes
      - name: Nicholas Carlini
      - name: Daniel Fabian
      - name: Christoph Kern
      - name: Chongyang Shi
      - name: Andreas Terzis
      - name: Florian Tramèr
    date: 2025
    target: https://arxiv.org/abs/2503.18813
  DEEPMIND26:
    title: "Intelligent AI Delegation"
    author:
      - name: Nenad Tomašev
      - name: Matija Franklin
      - name: Simon Osindero
    date: 2026
    target: https://arxiv.org/abs/2602.11865
  MCP:
    title: "Model Context Protocol Specification"
    author:
      - org: Model Context Protocol
    target: https://modelcontextprotocol.io/specification
  A2A:
    title: "Agent2Agent (A2A) Protocol Specification"
    author:
      - org: A2A Project
    target: https://a2a-protocol.org/latest/specification/
  AAT-VECTORS:
    title: "AAT JWS test vector suite (JSON)"
    author:
      - org: Tenuo
    target: https://github.com/tenuo-ai/tenuo/blob/main/tests/vectors/aat-jws-vectors.json
  AAT-VECTOR-GEN:
    title: "AAT JWS test vectors: readable companion and generator"
    author:
      - org: Tenuo
    target: https://github.com/tenuo-ai/tenuo/tree/main/ietf/vectors
  DENNIS66:
    title: "Programming Semantics for Multiprogrammed Computations"
    author:
      - name: Jack B. Dennis
        ins: J. B. Dennis
      - name: Earl C. Van Horn
        ins: E. C. Van Horn
    date: 1966
    seriesinfo:
      "Communications of the ACM": "Vol. 9, No. 3"
    target: https://doi.org/10.1145/365230.365252
  MILLER06:
    title: "Robust Composition: Towards a Unified Approach to Access Control and Concurrency Control"
    author:
      - name: Mark S. Miller
        ins: M. S. Miller
    date: 2006
    seriesinfo:
      "PhD Dissertation": "Johns Hopkins University"
    target: http://www.erights.org/talks/thesis/
---

--- abstract

This document defines Attenuating Authorization Tokens (AATs), a signed
credential format for task-scoped delegation in AI agent systems. An AAT
encodes the tools an agent may invoke and the argument constraints that
apply to those invocations. A token holder authorized to delegate can
derive a token offline with equal or narrower authority, subject to the
parent token's depth and lifetime limits. The resulting delegation chain
is verifiable offline by any enforcement point that has the root
issuer's trust anchor key.

This specification profiles the OAuth Rich Authorization Requests format
(RFC 9396) for tool-level capability claims, adds delegation-chain
claims, and defines a core constraint vocabulary for argument
restrictions. The chain verification algorithm authenticates each
delegation step and enforces monotonic attenuation without network
contact with the root issuer.

--- middle

# Introduction

AI agent systems increasingly decompose a user request into delegated
steps performed by multiple agents, services, or tools. Each step may
need authority derived from the user or an originating service, but
rarely needs the full authority available to the workflow as a whole.

A token broad enough to support a multi-step workflow can carry more
authority than an intermediate agent needs for its current step. Prompt
injection, model hallucination, or compromise can then exercise that
excess authority. Attenuation limits this exposure by letting each
delegation step pass onward only the authority needed for the next step.

A gap analysis of agent authorization use cases
{{I-D.chen-oauth-agent-authz-use-cases}} describes a related gap: when
a task passes through several agents, a resource server has no standard
way to verify that the delegation chain is legitimate and authorized by
the user, which also complicates enforcing progressively narrower
permissions along it.

AATs let a token holder derive, without contacting the authorization
server, a token that constrains a receiving agent to specific tools and
argument values for a specific task, and let any enforcement point
verify offline that each token in the resulting chain is no broader than
its parent. Section 1.1 describes how AATs build on OAuth 2.0 Token
Exchange {{RFC8693}} and Rich Authorization Requests {{RFC9396}}.

AATs apply the capability model {{DENNIS66}} to OAuth-based agent
systems. Authority travels in unforgeable tokens scoped to specific
operations; a holder can attenuate a token before passing it on but
cannot amplify it {{SALTZER75}} {{MILLER06}}. Enforcement points verify
the leaf token and the delegation path that produced it offline, so the
authorization server is not a participant in each hop. That matters for
agentic workflows that invoke tools in rapid succession, cross trust
boundaries, or run with intermittent connectivity. AATs add this
delegation and attenuation layer to OAuth 2.0 {{RFC6749}} token issuance
and scoping and to WIMSE {{I-D.ietf-wimse-arch}} workload identity; they replace
neither.

The same structure addresses a distinct problem, the confused deputy
{{HARDY88}}: a deputy that combines a caller-supplied resource
designation with the deputy's own standing authority can be induced to
perform an action the caller could not perform directly. Capability
systems address this by carrying designation and authority together in
an unforgeable artifact. AATs apply that pattern to agentic delegation:
the invoker can derive a token whose tool and argument constraints
designate the task's resource and authority, and the agent acts under
that received token rather than under ambient authority of its own. AATs
make this possible but do not force it: an agent that also holds a
broader token can still act under that one. Deployments get the benefit
by giving each agent only the token derived for its task, under its own
holder key (Section 9.10); Section 9.1 describes the resulting
guarantees and limits.

An AAT combines four mechanisms that the rest of this document builds
on:

- **Capabilities as claims.** A profile of Rich Authorization Requests
  (RAR) `authorization_details` lists the tools a holder may invoke and
  typed constraints on each argument (Section 3).
- **Attenuation invariants.** A holder derives a child token offline,
  and the child can only narrow tools, argument constraints, delegation
  depth, and lifetime (Section 4).
- **Chain linkage.** Each child is signed by the key its parent names in
  `cnf.jwk` and carries a hash of its parent, so the chain verifies back
  to a trust anchor without contacting the issuer (Sections 4.2 and
  4.6).
- **Holder binding.** Every token names a holder key, and each tool
  invocation carries a proof-of-possession (PoP) JWT signed by the leaf
  holder over the tool and its exact arguments (Sections 3.2 and 7).

Root tokens are issued at an OAuth token endpoint and later tokens are
derived locally (Section 6); an enforcement point verifies the chain and
the proof in one algorithm (Section 8).

The following diagram shows the delegation flow this specification
enables:

~~~
Root Issuer
       |
       | issues root AAT (Section 6.1)
       v
Orchestrating Agent
       |
       | derives AAT (Section 6.2)
       v
Planning Agent
       |
       | derives AAT (Section 6.2)
       v
Tool-Invoking Agent
       |
       | presents AAT with PoP JWT (Section 7)
       v
Enforcement Point
  (verifies chain offline, Section 8)
~~~

At each derivation step, authority can stay the same or narrow, but
never widen. This document defines the token format, derivation, proof
of possession, the presentation an enforcement point receives (Section
7.4), and verification. It leaves four things to deployments or
companion specifications: token revocation, which would reintroduce the
online dependency that offline verification avoids (Section 9.8); a CBOR
encoding (Appendix D); where a presentation is carried, since agent
frameworks carry tool calls over different protocols, for example MCP
{{MCP}}, A2A {{A2A}}, or plain HTTP, and each needs its own binding;
and how a user's authority, obtained for example through an
authorization code grant with consent, is reflected in a root token.

## Building on OAuth

OAuth 2.0 Token Exchange {{RFC8693}} lets a client obtain a new token,
possibly with reduced scope, from the authorization server (AS), which
decides each reduction. Prior actors appear in nested `act` claims,
which are informational only and are not considered in access control
decisions ({{RFC8693}}, Section 4.1). AATs move the reduction to the
token holder: a holder derives a narrower token locally, every
derivation is signed and linked to its parent, and an enforcement point
verifies the whole chain offline. The AS takes part only in issuing the
root token.

Rich Authorization Requests (RAR) {{RFC9396}} give OAuth tokens
structured authorization details. AATs profile RAR for tool-level
claims (Section 3.3) and define how a holder derives narrower
authorization details and how an enforcement point verifies a chain of
such derivations.

Explicit agent consent in the authorization code flow establishes who
the agent is and that the user approved the delegation. AATs carry the
authority that follows: the tools the agent may invoke and the argument
values it may use.

## Design Goals

1. **Least privilege at the invocation boundary.** An agent's
   authorization token encodes which tools it may call and with what
   argument constraints, scoped to the task, not to the full authority
   of the user or agent that delegated it.

2. **Offline derivation.** A token holder can derive a more restrictive
   token without contacting the root issuer.

3. **Independent chain verification.** Any enforcement point holding
   the trust anchor can verify the complete delegation chain without
   network calls.

4. **Verifiable attenuation.** A derived token cannot grant broader
   authority than its parent, and this property can be verified from the
   signed chain.

5. **JWT/JWS interoperability.** AATs are JWS-signed JWTs {{RFC7519}}
   {{RFC7515}}, so deployments can verify chains with existing JSON
   Object Signing and Encryption (JOSE) infrastructure and no new
   cryptographic dependencies. Appendix D notes what a CBOR/CWT
   encoding would need.

## Relationship to Prior Work

Macaroons {{MACAROONS}} introduced contextual caveats: any holder
attenuates a token by appending a caveat, and the target service checks
every caveat at runtime. Macaroons chain HMACs, so verification uses the
root secret, and third-party caveats let a holder require proof from
another service. AATs verify against the root issuer's public key
alone, so enforcement points that are not the root issuer, including
ones in other trust domains, need no shared secret and no call back to
the issuer. AATs also bind every token to a holder key and express
attenuation as typed constraints whose narrowing any party can check
(Section 4.5). Section 9.4 discusses the re-keying that HMAC chaining
provides and how AATs approximate it.

SPKI/SDSI {{RFC2693}} established public keys as principals,
delegation certificates, and attenuation by reduction: a chain's
authority is the intersection of its certificates' tags. AATs carry the
same three ideas over JWT claims and typed tool constraints: holder keys
in `cnf.jwk`, chains verified against a root key, and narrowing by the
subsumption relation of Section 4.5. An enforcement point checks at each
hop that a derived token's tool and argument constraints are no broader
than its parent's, so the leaf token states the tool and argument
authority being exercised.

Biscuit {{BISCUIT}} replaces the Macaroons HMAC chain with public-key
signatures: each block after the first is signed with the private key
whose public key the previous block carries, so an attenuated token
verifies against the root public key alone. Biscuit expresses policies
in a Datalog variant evaluated at verification time. AATs use typed
constraints with structural subsumption, a bound on delegation depth,
and holder-bound proof of possession at each invocation.

UCAN {{UCAN}} chains signed delegations, links them by content hash,
and lets each delegation constrain the arguments of an invocation, which
the invoker signs; the arguments must satisfy the policy of every
delegation in the chain. AATs check at each hop that a derived token's
constraints are subsumed by its parent's (Section 4.5), so the leaf
token states the tool and argument authority exercised and the
enforcement point evaluates only the leaf's constraints. AAT root tokens
are issued by an OAuth authorization server, and AATs profile RAR.

Transaction tokens {{I-D.ietf-oauth-transaction-tokens}} and identity
and authorization chaining {{I-D.ietf-oauth-identity-chaining}} carry
identity, actor, transaction, and authorization context across services
and trust domains. Guidance on AI agent authentication and
authorization {{I-D.ietf-wimse-aims}} builds agent authorization on
OAuth 2.0 access tokens, token exchange {{RFC8693}}, and these two
specifications. AATs add holder-derivable attenuation of tool and
argument authority within a delegation chain, verified offline by the
enforcement point, and can be used alongside them.

Delegated Authorization Tokens {{I-D.li-oauth-delegated-authorization}}
are key-bound tokens that let an OAuth client delegate part of its
authorization to another client without contacting the authorization
server. The resource server checks the ordered chain, the restrictions
at each step, and a DPoP proof {{RFC9449}} signed with the leaf token's
key. Permissions are carried in `scope` and `authorization_details`;
an authorization details type can be narrowed along a chain only if
its specification defines containment rules for it. AATs define such a
type for tools and their arguments (Section 4.5).

The Agent Delegation Chain {{I-D.asor-wimse-agent-delegation-chain}}
profiles JWT access tokens {{RFC9068}} for offline delegation between
agents, with DPoP {{RFC9449}} for proof of possession and a token
status list {{I-D.ietf-oauth-status-list}} for revocation. Each token
names the accountable principal in `sub` and the acting agent in
`client_id`. It reuses this document's chain claim names, with
different semantics for `del_max_depth`.

Mission-Bound Authorization {{I-D.mcguinness-oauth-mission}} records an
approved task and its authority at the authorization server as a
Mission. Every access token issued under a Mission carries a subset of
that authority and is issued by the authorization server, gated on the
Mission's state. A companion profile, Mission Offline Attenuation
{{MISSION-ATTENUATION}}, profiles AATs so that holders can also narrow
offline: the authorization server issues an AAT root token from the
Mission's approved authority, holders derive narrower tokens without
contacting it, and enforcement re-checks the Mission's state at each
presentation, so revoking the Mission stops the whole chain.

Recent work argues that safe agent delegation needs an explicit,
bounded transfer of authority at each step {{DEEPMIND26}}, and that
capability controls enforced at the tool boundary can defend against
prompt injection {{CAMEL25}}. AATs carry tool and argument limits in the
token and enforce them at the tool boundary.

Appendix A relates the proof-of-possession mechanism to DPoP
{{RFC9449}}. Changes from the previous revision are listed in Appendix
F.


# Terminology

{::boilerplate bcp14-tagged}

**Attenuating Authorization Token (AAT):** A signed credential as defined
in this document. An AAT encodes tool-level capability claims and supports
offline derivation of derived tokens with authority equal to or narrower
than the parent's.

**Root Token:** An AAT with no parent token, `del_depth: 0`, and
`par_hash` absent. A root token is signed by the private key
corresponding to a trust anchor and establishes the authority ceiling for
all derived tokens. A root token is a chain position, not a distinct
token type.

**Root Issuer:** The entity that mints root tokens. The root issuer
holds the private key corresponding to a trust anchor and is responsible
for verifying agent identity and requested authority before issuance.
In the token endpoint profile of Section 6.1, the root issuer is an
OAuth authorization server (AS).

**Issuer:** The signer of an AAT: the root issuer for a root token, and
the deriver for a derived token.

**Presentation:** The chain and PoP JWT that a presenter sends to an
enforcement point for one tool invocation (Section 7.4).

**Binding:** A specification of how presentations are carried over a
particular protocol, such as MCP or HTTP. Bindings are outside the
scope of this document.

**Presenter:** The party that presents a chain and a PoP JWT to an
enforcement point. An invocation is authorized only when the presenter
is the holder of the leaf token.

**Token Holder:** The entity that possesses an AAT and the private key
corresponding to its `cnf.jwk` claim. The token holder is the party
authorized to derive further tokens from it, subject to the chain's depth
limits. The holder of the leaf token is also the party authorized to
present the chain for tool invocation by signing the PoP JWT. In agent
systems, a token holder is typically an agent.

**Derived Token:** An AAT produced by a token holder from a parent AAT,
also referred to as a child token. A derived token's authority is a
subset of its parent's authority (equal or narrower). Derivation does
not require a round-trip to the root issuer.

**Deriver:** The token holder that creates a derived token from its own
token (Section 6.2).

**Tool:** An addressable function or API operation that an agent may
invoke. A tool is identified by a string identifier. Tool identifiers
are compared as exact strings; see Section 3.3.1 for requirements.

**Argument Constraint:** A predicate over a tool argument value that the
argument MUST satisfy for the invocation to be authorized. Constraints
are evaluated at the enforcement point before invocation.

**Capability Claim:** The set of (tool, argument constraints) pairs
encoded in an AAT's `authorization_details` claim.

**Attenuation:** The process of deriving a token with a capability
claim that authorizes a subset of what the parent token's capability
claim authorizes.
Attenuation is the only permitted direction of derivation.

**Chain:** An ordered sequence of AATs from root to leaf, where each
token was derived from its predecessor.

**Leaf Token:** The last token in a chain. The leaf token is the one
presented to the enforcement point for authorization. The PoP JWT is
signed by the private key corresponding to the leaf token's `cnf.jwk`.

**Enforcement Point:** The component that receives a tool
invocation request, verifies the presented token chain, evaluates
argument constraints, and permits or denies execution. In OAuth terms,
it plays the role of a resource server for the tools it guards. In
agent systems, it typically fronts a tool server, such as an MCP server
{{MCP}}.

**Trust Anchor:** A public key, bound to the issuer identifier of the
root issuer that holds the corresponding private key, that enforcement
points are configured to trust as the root of a delegation chain. Root
tokens are signed by the private key corresponding to a trust anchor.

**Proof of Possession (PoP):** A cryptographic demonstration that the
presenter of a token controls the private key corresponding to the
public key bound in the token's `cnf` claim. In this specification, the
holder of the leaf token signs the PoP JWT with the private key
corresponding to the leaf token's `cnf.jwk`.


# Token Structure

## Chain Position and Invocation Semantics

This specification does not define separate token types for delegation
and execution. An AAT's role is determined by its position in the
presented chain.

The root token establishes the authority ceiling. Intermediate tokens
record attenuations made by holders along the delegation path. The leaf
token is the token whose holder presents a PoP JWT and whose capability
claims are evaluated against the requested tool invocation.

A holder of any AAT MAY derive a child token when `del_depth` is
strictly less than `del_max_depth`. The derived token MUST carry
authority equal to or narrower than the parent token, as enforced by the
capability monotonicity invariant (I4, Section 4.5). A token MUST NOT be
accepted for a tool invocation except as the leaf of a successfully
verified chain.

## Common Claims

The following claims are defined for AATs. All claims listed as
REQUIRED MUST be present. Claims listed as OPTIONAL MAY be omitted;
their absence carries the semantics described in the table.

| Claim | Type | Required | Description |
|---|---|---|---|
| `jti` | string | REQUIRED | Unique token identifier. SHOULD be a UUIDv7; a UUID MUST be encoded as a lowercase hyphenated string {{RFC9562}}. |
| `iss` | string | REQUIRED | The signer: the root issuer's URI, or for a derived token a JWK Thumbprint URI of the signing key (below). |
| `iat` | NumericDate | REQUIRED | Issuance time (Section 4.4). |
| `exp` | NumericDate | REQUIRED | Expiration time (Section 4.4). |
| `cnf` | object | REQUIRED | Confirmation claim {{RFC7800}} whose `jwk` member is the holder's public key. Private key members MUST NOT appear. |
| `aud` | string or array of strings | OPTIONAL | Enforcement points at which this token and its descendants may be presented (below). |
| `del_depth` | integer | REQUIRED | Delegation depth: 0 for root tokens, parent's plus 1 otherwise (Section 4.3). |
| `del_max_depth` | integer | REQUIRED | Maximum delegation depth permitted in this chain (Section 4.3). |
| `par_hash` | string | MUST (derived) / MUST NOT (root) | Digest of the parent token's signing input (Section 4.6). |
| `authorization_details` | array | REQUIRED | Tool capability claims (Section 3.3). |

Implementations MUST support Ed25519 {{RFC8032}}, JWS `alg` value
`"Ed25519"` ({{RFC9864}}), with keys represented as OKP JWKs
({{RFC8037}}), for token signing and verification.
Implementations MAY support additional asymmetric algorithms
(Section 9.11).

In AATs and PoP JWTs, NumericDate values and the integer claims
`del_depth` and `del_max_depth` are JSON numbers with no fraction or
exponent part. An `aud` value, or a PoP JWT's `aat_aud` (Section 7.2),
identifies an enforcement
point when it is identical, by exact string comparison, to an audience
identifier configured at that enforcement point.

`aud` has the semantics of {{RFC7519}} Section 4.1.3. A holder that
knows where a token will be presented SHOULD set `aud` when deriving it,
like a contextual caveat {{MACAROONS}} or a resource indicator
{{RFC8707}}; a holder that does not know leaves it unset, since a wrong
value makes the token unusable where it is presented. Every `aud` in a
chain is checked (Section 8, step 6c), so derivation can add or narrow
an audience restriction but cannot remove one.

{{RFC8725}} Section 3.9 asks that a JWT intended for more than one
relying party carry `aud`. An AAT may omit it because an AAT is never
presented alone: every invocation also carries a PoP JWT from the leaf
holder (I6), and when several enforcement points accept the same chain,
Section 9.5 ensures each proof is accepted by only one of them.

In both root and derived tokens, `iss` is a URI. For root tokens,
`iss` is a URI identifying the root issuer, consistent with
conventional OAuth usage. For derived tokens, `iss` is a JWK
Thumbprint URI {{RFC9278}} of the form
`urn:ietf:params:oauth:jwk-thumbprint:sha-256:<thumbprint>`, where
`<thumbprint>` is the SHA-256 JWK thumbprint ({{RFC7638}}) of the
signing key. This makes I1 verifiable offline: the enforcement
point can confirm that the thumbprint embedded in `derived.iss`
matches `parent.cnf.jwk` without any external lookup.

This specification intentionally omits the `sub` claim. In conventional
OAuth tokens, `sub` identifies the resource owner or principal on whose
behalf the token is issued. In an AAT chain, `cnf.jwk` identifies the
holder key and the presenter proves control of its private key; binding
that key to a human, service, or organization is deployment-specific.
A `sub` claim set by a delegating party would not create such a binding.
Profiles that require a subject identifier MAY define one in additional
JWT claims (see Appendix B.4).

## Capability Claims via `authorization_details`

This specification profiles {{RFC9396}} for tool-level capability
claims. An AAT capability entry is an `authorization_details` entry
whose `type` is set to `"attenuating_agent_token"`. Such an entry MUST
include a `tools` member that maps tool identifiers to constraint maps.
{{RFC9396}} Section 2.1 recommends collision-resistant type values and
establishes no registry of types; whether to register this type or use
a URI is an open issue for the working group.

~~~json
{
  "authorization_details": [
    {
      "type": "attenuating_agent_token",
      "tools": {
        "read_file": {
          "path": {
            "constraint_type": "one_of",
            "values": ["/data/q3-report.pdf", "/data/q4-report.pdf"]
          }
        },
        "search_index": {
          "query": {
            "constraint_type": "one_of",
            "values": ["public filings", "public releases"]
          },
          "limit": { "constraint_type": "range", "max": 100 }
        }
      }
    }
  ]
}
~~~

A tool entry with an empty constraint map `{}` is valid and indicates
that the tool is authorized without argument restrictions.

Enforcement points check every invocation against its tool's constraint
map in closed-world mode (Section 8, step 6b): an argument the map does
not name MUST be rejected unless the map carries the `"*"` entry
described below, and a named argument absent from the invocation MUST be
rejected unless its constraint is optional. Named arguments are
required by default, so an invocation cannot evade a constraint by
omitting its argument. To authorize an argument without restricting its value while keeping the
map closed, the issuer names it with a `wildcard` constraint (Section
3.4).

**Optional arguments.** A top-level entry in a constraint map MAY carry
the member `optional` with the boolean value `true`. The argument may
then be omitted; when present, it MUST satisfy the constraint.
`optional` defaults to `false` and MUST NOT appear on a constraint
nested inside `all` or `any`. Subsumption (Section 4.5) compares
constraints without this member; Section 4.5 states separately how it
attenuates.
An omitted argument takes the tool's own default, which the enforcement
point cannot see, so issuers SHOULD mark an argument optional only
when that default is acceptable (Section 9.12).

**Unnamed arguments.** The reserved key `"*"` in a constraint map gives
the constraint for every argument the map does not name. In this
specification its value MUST be a `wildcard` constraint without an
`optional` member, so `"*"` permits arguments the issuer did not name,
with any value. An empty constraint map is equivalent to `{"*":
{"constraint_type": "wildcard"}}`, and enforcement points treat it that
way (Section 8, steps 4p and 6b). The key `"*"` does not name a tool
argument; a tool argument literally named `"*"` is treated as unnamed.
Because `"*"` admits any argument the tool accepts, including arguments
added in later versions of the tool, issuers SHOULD NOT use it for tools
with side effects (Section 9.12).

For example, the following entry pins `path`, bounds the optional
`head` and `tail` line counts without requiring them, and permits any
other argument:

~~~json
{
  "https://tools.example.com/fs/read_text_file": {
    "path": { "constraint_type": "exact",
              "value": "/srv/api/README.md" },
    "head": { "constraint_type": "range", "max": 200,
              "optional": true },
    "tail": { "constraint_type": "range", "max": 200,
              "optional": true },
    "*": { "constraint_type": "wildcard" }
  }
}
~~~

The `authorization_details` array MAY contain entries of other types
alongside the `attenuating_agent_token` entry, consistent with the
extensibility model of {{RFC9396}}. Enforcement points implementing this
specification process only entries with `type` set to
`attenuating_agent_token` and MUST ignore entries of other types.
Although {{RFC9396}} Section 2 permits several entries of one type,
every AAT MUST contain exactly one entry with `type:
"attenuating_agent_token"`; its `tools` member holds all of the token's
tool-level capability claims.

Within `authorization_details`, derivation attenuates only the `tools`
member of the `attenuating_agent_token` entry. A holder can add or
change other members of that entry, other entries, and claims this
specification does not define, so an enforcement point MUST NOT derive
authority from them in a derived token unless a profile defines how they
attenuate.

### Tool Identifier Requirements

Tool identifiers are the keys of the `tools` map in an
`authorization_details` entry. The following requirements apply.

Tool identifiers MUST be unique within the `tools` map of a single
token. An `authorization_details` entry containing duplicate tool
identifier keys is malformed and MUST be rejected.

Tool identifiers are compared as exact strings. Enforcement points MUST
NOT apply Unicode normalization, URI normalization, case folding,
percent decoding, or alias resolution when matching tool identifiers in
the token, the PoP JWT, and the requested invocation. This rule applies
only to tool identifier matching. Argument values are evaluated
according to the semantics of their constraint type; a registered
constraint type MAY define normalization as part of its `check` or
`subsumes` procedure.

Tool identifiers SHOULD be URIs ({{RFC3986}}). URI-format identifiers
provide namespace isolation across agents and reduce semantic collision
when multiple agents expose tools with identical local names.
Deployments spanning multiple agents or trust domains SHOULD use
URI-format identifiers; single-agent deployments MAY use local
identifiers where collision is not a concern.

A tool identifier carries no inherent authorization semantics beyond
naming a capability. The root issuer is responsible for verifying that
requested tools are recognized and that the requester is authorized to
receive authority for them before minting a root token (Section 6.1.3).

## Argument Constraints

Each argument constraint is an object with a `constraint_type` member
and type-specific members. The following constraint types are defined
normatively. The `check` predicate and `subsumes` relation for each type
are normative and fully determined: independent implementations
evaluating either against the same inputs produce identical results.

The core constraint set is intentionally limited to constraint types
with simple, deterministic, format-independent `check` and `subsumes`
rules. Domain-specific matchers and policy-language constraints, such as
resource-identifier matchers, URI or path normalization rules, or
authorization policy expressions, are not core constraint types. They
MUST be defined as registered extension constraint types (Section 5;
see Appendix C for policy languages). The registration process confirms
that the extension defines an unambiguous runtime `check` predicate and
a decidable, sound, and deterministic `subsumes` procedure.

| `constraint_type` | Additional Members | Semantics |
|---|---|---|
| `exact` | `value` (any scalar) | Argument MUST equal `value` exactly. |
| `range` | `min` (number, optional), `max` (number, optional), `min_inclusive` (boolean, optional, default true), `max_inclusive` (boolean, optional, default true) | Argument MUST be a number satisfying the specified bounds. Both bounds are optional. `min_inclusive` and `max_inclusive` control whether the respective bound is included in the valid range; both default to true (closed interval). |
| `one_of` | `values` (array) | Argument MUST be a member of `values`. |
| `not_one_of` | `excluded` (array) | Argument MUST NOT be a member of `excluded`. |
| `contains` | `required` (array) | Argument, which MUST be an array, MUST contain every element listed in `required`. |
| `subset` | `allowed` (array) | Argument, which MUST be an array, MUST be a subset of `allowed`. |
| `wildcard` | (none) | Any value is accepted. |
| `all` | `constraints` (array) | Logical AND of nested constraints. See Section 4.5 for subsumption rules. |
| `any` | `constraints` (array) | Logical OR of nested constraints. See Section 4.5 for subsumption rules. |

Constraint values and arguments are compared by their JSON
Canonicalization Scheme (JCS) serializations ({{RFC8785}}), the same
canonical form used to compare a PoP JWT's arguments with the
invocation (Section 8, step 7f); `contains` and
`subset` treat their arrays as sets.

JCS serializes a number through its IEEE 754 double-precision value
({{RFC8785}} Section 3.2.2.3), so distinct JSON numbers can share a
canonical form: `9007199254740993` and `9007199254740992` both serialize
as `9007199254740992`. A tool that reads the original text would then
act on a value no constraint evaluated. A JSON number is admissible
when the JCS serialization of its double-precision value denotes the
same mathematical value as the input number: `0.1`, `1e20`, and
`9007199254740994` are admissible; `9007199254740993` and
`1.00000000000000001` are not. Arguments and constraint values MUST
contain only admissible numbers. A parser or protocol binding MUST
preserve the exact mathematical value until this check is complete;
once an input has been reduced to a double, lost precision cannot be
recovered. Values that need more precision, such as large identifiers,
are carried as strings.

A constraint is well-formed when:

- it has no members other than `constraint_type`, `optional`, and the
  members its type defines (the table above, or the type's registration
  for an extension type);
- `exact.value` is a string, number, boolean, or null, and the
  `constraints` member of `all` and `any` is an array;
- `one_of.values` is a non-empty array, and `excluded`, `required`, and
  `allowed` are arrays;
- in a `range`, `min` and `max` are numbers, `min` is not greater than
  `max`, and `min_inclusive` and `max_inclusive` are booleans present
  only with the corresponding bound;
- every number in it is admissible (above); and
- `optional`, where present, is a boolean on a top-level constraint-map
  entry, and a `"*"` entry is a `wildcard` constraint with no `optional`
  member (Section 3.3).

Enforcement points MUST reject a token containing a constraint that is
not well-formed (Section 8, steps 3n and 4o).

Enforcement points MUST reject invocations where any argument violates
its associated constraint. Enforcement points MUST deny authorization if
they encounter a `constraint_type` they do not recognize (fail-closed
behavior): an unrecognized constraint is a restriction the issuer
intended, and skipping it would remove that restriction. This
fail-closed rule applies only to constraint types within
`authorization_details`. Enforcement points MUST ignore unrecognized
top-level JWT claims; a token MUST NOT be rejected solely because it
contains claims outside those defined in this specification.

Composite constraint types (`all`, `any`) are recursive.
MAX_CONSTRAINT_DEPTH is an implementation-defined finite integer
specifying the maximum nesting depth of a constraint tree. A constraint
other than `all` or `any` has depth 1; an `all` or `any` has depth one
more than its deepest clause.
Implementations MUST enforce a finite MAX_CONSTRAINT_DEPTH to prevent
resource exhaustion from pathologically deep constraint trees. A value
of 32 is RECOMMENDED. Enforcement points MUST reject any constraint tree
whose nesting depth exceeds MAX_CONSTRAINT_DEPTH.

## JWS Protected Header

AATs are compact-serialization JWTs {{RFC7519}} signed as JWS
{{RFC7515}}. The JWS Protected Header of every AAT MUST contain:

| Header Parameter | Required | Description |
|---|---|---|
| `alg` | REQUIRED | Signature algorithm. MUST be on the enforcement point's allowlist (Section 9.11). |
| `typ` | REQUIRED | JWT type. MUST be `aat+jwt`. |

The JWS Protected Header of every PoP JWT MUST contain `alg` as above
and MUST contain `typ` set to `aat-pop+jwt`.

Enforcement points MUST reject an AAT whose `typ` is absent or is not
`aat+jwt`, and MUST reject a PoP JWT whose `typ` is absent or is not
`aat-pop+jwt`. Explicit typing follows {{RFC8725}} Section 3.11. It
prevents an AAT from being accepted where a PoP JWT is required, and
vice versa.

Additional header parameters MAY be present. The verification key for an
AAT or PoP JWT comes only from the configured trust anchors or from a
`cnf.jwk` in the chain: enforcement points MUST NOT use a key supplied
by a header parameter such as `jwk`, `jku`, `x5c`, or `x5u`; a token
carrying one is verified as if it were absent. Enforcement points MAY
use `kid` only to select among configured trust anchors. Enforcement
points MUST ignore other header parameters they do not recognize. If
`crit` is present, it MUST be processed per {{RFC7515}} Section 4.1.11:
an enforcement point MUST reject a token whose `crit` is not a non-empty
array of strings or lists a parameter the enforcement point does not
understand.

The JWS Payload is the serialized claims object. An enforcement point
MUST verify the signature over the JWS Signing Input exactly as
presented and MUST NOT re-serialize or canonicalize the payload before
verification. Issuers and derivers SHOULD serialize AAT payloads as
JCS-canonical JSON {{RFC8785}} so that the signing input, and therefore
`par_hash` (Section 4.6), is reproducible across implementations.

## Examples

### Root Token

Protected header:

~~~json
{"alg":"Ed25519","typ":"aat+jwt"}
~~~

Payload:

~~~json
{
  "jti": "01957a3f-4e23-7b01-a9d1-0050569c2e4f",
  "iss": "https://auth.example.com",
  "iat": 1741600000,
  "exp": 1741603600,
  "del_depth": 0,
  "del_max_depth": 3,
  "cnf": {
    "jwk": {
      "kty": "OKP",
      "crv": "Ed25519",
      "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
    }
  },
  "authorization_details": [
    {
      "type": "attenuating_agent_token",
      "tools": {
        "read_file": {
          "path": {
            "constraint_type": "one_of",
            "values": ["/data/q3-report.pdf", "/data/q4-report.pdf"]
          }
        },
        "search_index": {}
      }
    }
  ]
}
~~~

### Derived Token

The protected header is the same as the root token's. Payload:

~~~json
{
  "jti": "01957a41-0081-7c20-bf3a-00a0c91e1234",
  "iss": "urn:ietf:params:oauth:jwk-thumbprint:sha-256:kPrK...",
  "iat": 1741600120,
  "exp": 1741601920,
  "del_depth": 1,
  "del_max_depth": 3,
  "par_hash": "m-4p_oLqO3pUuExBdJy1oeWhSHqkHgkSU2CFl12csjM",
  "cnf": {
    "jwk": {
      "kty": "OKP",
      "crv": "Ed25519",
      "x": "rAl9xvTDAeUADPnIWlGpFHtGg4Y8OqcQE5N4XYNdLPs"
    }
  },
  "authorization_details": [
    {
      "type": "attenuating_agent_token",
      "tools": {
        "read_file": {
          "path": {
            "constraint_type": "exact",
            "value": "/data/q3-report.pdf"
          }
        }
      }
    }
  ]
}
~~~

Note that the derived token:

- Has `iss` set to the JWK Thumbprint URI of the root's `cnf.jwk`,
  abbreviated above; the full thumbprint is
  `kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k`.
- Carries a `par_hash` linking it to its parent, computed over the
  root token with its header and payload serialized as JCS as shown
  above.
- Has `del_depth` incremented to 1.
- Restricts `read_file` to a single file rather than either file
  authorized by the parent.
- Omits `search_index`, which the parent permitted. Tool omission
  is valid attenuation.
- Expires 1800s after its own issuance, versus the parent's 3600s
  window.

# Attenuation Invariants

Every presented chain MUST satisfy the following invariants: I1
through I5 at each derivation step, and I6 for the presentation. The
verification algorithm in Section 8 enforces these invariants;
enforcement points MUST reject any chain that violates any invariant.

## Capability Lattice Model (Non-Normative)

This subsection gives an informal model, a capability lattice, for
reading the normative invariants that follow. Verifiers check the
structural rules of Section 4.5, not this relation; those rules are
sound with respect to it, as Section 5.1 also requires of extension
types.

For a token `T`, define its capability set `C(T)` as the set of `(tool,
args)` pairs that `T` authorizes (that is, the pairs for which `T` would
permit invocation). The core security property of this specification is:

~~~
C(child) ⊆ C(parent)
~~~

Every delegation step moves down or stays at the same position in this
partial order. A derived token can only authorize a subset of what its
parent authorized. It cannot add tools, loosen argument constraints, or
extend the chain's authority in any dimension this specification
defines (Sections 3.3 and 4).

Argument spaces are typically infinite, so Section 4.5 defines `⊆`
structurally, and those rules alone decide validity. They are
conservative: some attenuations that are valid in the semantic sense
below, such as an `exact` under a parent `any`, are rejected.

A parent constraint `c_parent` semantically subsumes a derived
constraint `c_child` if every argument value that satisfies `c_child`
also satisfies `c_parent`. Section 4.5 defines the structural relation
`c_child ⊑ c_parent` that verifiers evaluate: it holds only for pairs
that are semantically subsuming, but some semantically subsuming pairs
fail it.

The root token's capability set is the ceiling for the entire chain:
no derived token at any depth can exceed what the root authorized.

Token lifetime (I3) is a mandatory attenuation dimension orthogonal to
the capability lattice. A derived token with `C(child) == C(parent)` is
still strictly more constrained if its `exp` is earlier than its
parent's. Time-to-live (TTL) bounds are enforced independently of
capability monotonicity. Both must hold for a chain to be valid.

Invariants I1 through I6 are the normative enforcement mechanism for
this property. I4 (Section 4.5) directly enforces `C(child) ⊆
C(parent)`. The remaining invariants enforce the conditions under which
that comparison is meaningful: that the chain is cryptographically
linked (I1, I5), that depth and time bounds are respected (I2, I3), and
that the presenter holds the key (I6).

## I1: Delegation Authority

~~~
derived.iss == jwk_thumbprint_uri(parent.cnf.jwk)
~~~

where `jwk_thumbprint_uri` constructs the {{RFC9278}} URI from the
key's SHA-256 thumbprint. The entity that signed the derived token
MUST be the holder of the parent token. Authority flows from parent
holder to derived token issuer. This invariant establishes a
cryptographic holder-key trail: each link in the chain was signed by the
party that held the preceding token. Attributing that key to a human,
service, organization, or control plane is a deployment responsibility.

## I2: Depth Monotonicity

~~~
derived.del_depth == parent.del_depth + 1
derived.del_depth <= parent.del_max_depth
derived.del_depth <= derived.del_max_depth
derived.del_depth <= MAX_DELEGATION_DEPTH
derived.del_max_depth <= parent.del_max_depth
~~~

Delegation depth increments exactly by one at each link. A presented
chain is a single linear path: it cannot skip depths or contain the same
token instance more than once. Broader delegation activity may form a
graph across multiple derived tokens and chains, but each invocation is
verified against one ordered root-to-leaf path. `del_max_depth` is an
absolute ceiling, not a remaining count. A token is terminal (its holder
cannot derive further tokens) when `del_depth == del_max_depth`. A root
token with `del_max_depth: 0` is therefore immediately terminal and
cannot produce any derived tokens.

The `del_max_depth` claim is an issuer-imposed bound on chain growth. It
limits resource exhaustion and bounds the number of offline trust
extensions that can occur under one root grant. Issuers use this value
to express the maximum delegation depth they are willing to authorize
for the grant. Intermediate token holders can only lower
`del_max_depth`, never raise it (I2), so the root issuer's depth bound
is enforced by chain verification across the entire chain.

Issuers SHOULD set `del_max_depth` to accommodate the expected
delegation topology (Appendix B.2). Once a chain reaches it, no
descendant can extend it; more depth requires a new root grant.

MAX_DELEGATION_DEPTH is an implementation-defined finite integer
specifying the maximum permitted delegation chain depth. Implementations
MUST enforce a finite maximum delegation depth to prevent resource
exhaustion, and SHOULD size it to their deployment topology (Appendix
B.2). So that chains verify across implementations, MAX_DELEGATION_DEPTH
MUST be at least 8, and root issuers SHOULD NOT set `del_max_depth`
above 8 unless every enforcement point that will verify the chain
accepts a larger value.

The `del_max_depth` claim in any token in the chain MUST NOT exceed the
implementation's MAX_DELEGATION_DEPTH.

### Implementation Resource Limits

MAX_TOKEN_SIZE is an implementation-defined finite integer specifying
the maximum encoded size of a single token in bytes. Implementations
MUST enforce this limit to prevent memory exhaustion from pathologically
large tokens. A value of 65536 bytes (64 KiB) is RECOMMENDED.

MAX_CHAIN_SIZE is an implementation-defined finite integer specifying
the maximum total encoded size of a chain in bytes. Implementations MUST
enforce this limit. A value of 262144 bytes (256 KiB) is RECOMMENDED.

## I3: TTL Monotonicity

~~~
derived.exp  <= parent.exp
derived.exp  >  now
derived.exp  >  derived.iat
derived.iat  >= parent.iat
derived.iat  <= now + MAX_IAT_SKEW
derived.exp  <= derived.iat + MAX_TOKEN_LIFETIME
~~~

MAX_IAT_SKEW is an implementation-defined finite integer specifying the
maximum number of seconds a token's `iat` may be in the future relative
to the enforcement point's clock. Implementations MUST enforce a finite
MAX_IAT_SKEW. A value of 30 seconds is RECOMMENDED.

MAX_TOKEN_LIFETIME is an implementation-defined finite integer
specifying the maximum permitted duration in seconds between a token's
`iat` and `exp`. Implementations MUST enforce a finite
MAX_TOKEN_LIFETIME. A value of 90 days is RECOMMENDED as an upper bound;
deployments SHOULD use significantly shorter lifetimes in practice (see
Appendix B.5).

A root token satisfies the relations that do not mention `parent`,
with `root` in place of `derived`. A token that violates these relations MUST be rejected; a
derived token cannot outlive its parent. A deriver whose clock lags the parent's
issuer sets `iat` to `parent.iat` (Section 6.2, step 2).

## I4: Capability Monotonicity

~~~
tools(derived) ⊆ tools(parent)
∀ tool ∈ tools(derived):
  constraints(derived, tool) ⊑ constraints(parent, tool)
~~~

A derived token MUST NOT authorize tools that the parent did not
authorize. For each tool that appears in both parent and derived token,
with both constraint maps normalized so that an empty map is
`{"*": {"constraint_type": "wildcard"}}` (Section 3.3):

- Each argument key the derived map names MUST also be named by the
  parent's map, unless the parent's map contains `"*"`. A key named only
  under the parent's `"*"` is an argument the parent already permitted
  with any value, so constraining it narrows.
- An argument the parent requires MUST remain required in the derived
  map. Making an optional argument required narrows; the reverse would
  admit invocations that omit an argument the parent requires.
- The derived map MAY omit a key other than `"*"` that the parent
  names only if the parent marks it optional and the derived map does
  not contain `"*"`. The omitted argument then becomes forbidden, which
  narrows; if the parent requires it, every derived invocation would
  lack it.
- The derived map MAY contain `"*"` only if the parent's map does.
  Dropping `"*"` narrows; adding it would admit arguments the parent
  forbids.

For each argument key named in both maps, the derived constraint MUST be
at least as restrictive as the parent's constraint.

These rules do not let a derived token forbid one argument while keeping
`"*"`: the argument would return under `"*"`. A deriver that needs this
drops `"*"` and names the arguments it keeps.

Constraint subsumption is defined per constraint type. The following
table lists every valid (parent, derived) pair of core types; each row
is a parent type, and each entry a derived type that the parent
subsumes, under the stated condition. Every other pair is invalid and
MUST be rejected, unless a registered extension constraint type
declares it (Section 5.1).

| Parent | Valid derived constraints |
|---|---|
| `exact` | `exact` with the same value |
| `range` | `range` at least as tight (below); `exact` whose value is a number the parent range accepts |
| `one_of` | `one_of` whose values are a non-empty subset of the parent's; `exact` whose value is a member of the parent's values |
| `not_one_of` | `not_one_of` whose excluded values are a superset of the parent's |
| `contains` | `contains` whose required elements are a superset of the parent's |
| `subset` | `subset` whose allowed elements are a subset of the parent's |
| `all` | `all` in which every parent clause subsumes at least one derived clause (below) |
| `any` | `any` in which every derived clause is subsumed by at least one parent clause (below) |
| `wildcard` | any constraint |

A derived `one_of` cannot be empty; to authorize no value, the deriver
omits the tool. A derived `not_one_of` under a parent `one_of` is
invalid: it accepts values outside the parent's set, and the parent
cannot be verified to subsume it without domain knowledge.

The rules for `range`, `all`, and `any` need more detail:

- **range:** A derived `range` constraint is valid only if its
  bounds are at least as restrictive as the parent's
  (derived `min >= parent min`, derived `max <= parent max`).
  A missing bound on the parent is treated as unbounded; a
  missing bound on the derived constraint is only valid if the parent
  bound is also missing. When a derived bound equals the parent's, it
  MUST NOT be inclusive where the parent's is exclusive; an exclusive
  derived bound under an inclusive parent bound is valid, since it is
  strictly tighter. A derived bound strictly inside the parent's may
  have either inclusivity. These rules apply to `min` and
  `min_inclusive` and to `max` and `max_inclusive` alike.

- **all:** A derived `all` constraint attenuates a parent `all`
  if every parent clause subsumes at least one derived clause.
  Formally: for each `clause_p` in `parent.all.constraints`, there
  MUST exist a `clause_d` in
  `derived.all.constraints` such that `clause_d ⊑ clause_p` per this
  section. A single derived clause MAY satisfy more than one parent
  clause. The derived constraint MAY add additional clauses, which
  only further restrict the accepted value set. If any parent clause
  subsumes no derived clause, the check MUST fail. An `all`
  constraint whose `constraints` array is empty is invalid in both
  the parent and the derived position and MUST be rejected; an empty
  conjunction would accept every value while appearing to constrain
  it.

  This matching rule is sound: if `C_d ⊑ C_p1` and `C_d ⊑ C_p2`, then
  `C_d.check(v)` implies both `C_p1.check(v)` and `C_p2.check(v)`, so
  `all([C_d])` is a valid attenuation of `all([C_p1, C_p2])`. Requiring a
  one-to-one assignment of derived clauses to parent clauses adds
  backtracking without adding soundness, and rejects valid
  attenuations such as `all([wildcard, wildcard])` to
  `all([exact(5)])`.

  ~~~
  function check_all_subsumption(parent_clauses, derived_clauses):
    for C_p in parent_clauses:
      if not any(subsumes(C_p, C_d) for C_d in derived_clauses):
        return FAIL
    return PASS
  ~~~

- **any:** A derived `any` constraint attenuates a parent `any`
  constraint if every clause in the derived constraint is
  subsumed by at least one clause in the parent constraint,
  using the per-type subsumption rules defined in this section.
  Formally: for each `clause_d` in
  `derived.any.constraints`, there MUST exist a `clause_p` in
  `parent.any.constraints` such that `clause_d ⊑ clause_p`.
  Dropping, narrowing, or splitting clauses is valid. A derived
  clause that no single parent clause subsumes is invalid, even when
  the parent's clauses together accept every value it accepts. An
  `any` constraint whose `constraints` array is empty is invalid in
  both the parent and the derived position and MUST be rejected.
  Cross-type subsumption
  between clauses is permitted: for example, a derived clause
  of `exact("pdf")` is subsumed by a parent clause of
  `one_of(["pdf", "csv"])` under the cross-type rules in this section.

  Example: a parent token carries
  `any([exact("pdf"), exact("csv"), exact("xlsx")])`. A derived
  token MAY carry `any([exact("pdf"), exact("csv")])` because
  each derived clause is subsumed by a parent clause. A derived
  token MUST NOT carry `any([exact("pdf"), exact("docx")])`
  because `exact("docx")` is not subsumed by any parent
  clause.

## I5: Cryptographic Linkage

~~~
derived.par_hash ==
  base64url-nopad(SHA-256(parent token signing input))
~~~

Token signatures and `par_hash` serve distinct security roles. Signature
verification authenticates each token under the verification key
selected for that token: a trust anchor for a root token, or the parent
token's `cnf.jwk` for a derived token. Delegation authority (I1) then
checks that the child issuer corresponds to the parent holder key.
However, these checks do not by themselves bind the child to a unique
parent token instance when the same holder key has multiple compatible
parent tokens. The `par_hash` claim provides that token-instance binding
by committing the child to exactly one parent token's signing input.

Each derived token is cryptographically bound to its parent by including
the SHA-256 digest of the parent token's signing input in the
`par_hash` claim, base64url-encoded without padding ({{RFC7515}}
Appendix C). For JWT/JWS AATs, the parent token signing input is
the JWS Signing Input: the ASCII string
`BASE64URL(JWS Protected Header) || '.' || BASE64URL(JWS Payload)` as
defined in {{RFC7515}} Section 5.1.

This binding prevents grant-context substitution: pairing a child with
a different parent held by the same key, which would discard
restrictions only the real parent carries (Section 9.1.1).

## I6: Proof of Possession

~~~
pop_signature verifies under leaf.cnf.jwk
~~~

The presenter of a token chain MUST demonstrate control of the private
key corresponding to the leaf token's `cnf.jwk`. Proof of Possession is
defined in Section 7.


# Extension Constraint Registry

Implementations MAY support extension constraint types beyond those
listed in Section 3.4. Every extension constraint type MUST be
registered in the IANA "Attenuating Authorization Token Constraint
Types" registry (Section 11.2), whose expert review checks that its
subsumption procedure is sound. An
implementation that evaluates an unregistered constraint type does not
conform to this specification for chains that contain it. The registry
does not require all implementations to support every registered
extension.

## Attenuation Compliance Requirement

The capability monotonicity invariant (I4, Section 4.5) applies to
extension constraint types without exception. An extension constraint
type MUST NOT be registered unless its registration defines all of the
following.

**A subsumption verification procedure.** The registration MUST provide
a complete, formal definition of what it means for one instance of the
constraint to be at least as restrictive as another instance of the same
constraint type. This procedure MUST satisfy three properties:

1. **Decidable.** The procedure MUST terminate in time polynomial
   in the size of its inputs. If deciding containment for the
   type's constraint language is more expensive than that, the
   registration MUST prescribe a conservative syntactic strategy
   that meets this bound and MUST formally justify that the
   strategy is sound (never accepts a non-subsuming pair). The
   registration MUST state the worst-case cost of both the
   procedure and the type's `check` predicate (Section 9.6).

2. **Sound.** The procedure MUST NOT return true unless the
   semantic subsumption relation holds. That is, if the procedure
   returns true for (C_parent, C_child), then for all argument
   values v: C_child.check(v) implies C_parent.check(v). The
   procedure MAY be conservative: it MAY return false for
   semantically subsuming pairs that it cannot verify, but it
   MUST NOT return true for non-subsuming pairs.

3. **Deterministic.** Two independent implementations of the
   procedure MUST produce identical results for the same inputs.
   The procedure MUST be specified precisely enough to ensure
   this. Ambiguity in the specification of the procedure is
   grounds for rejection of the registration.

This specification does not prescribe the internal mechanism of the
subsumption verification procedure. Registrations MAY use structural
comparison of token claims, formal type-checking, proof-carrying tokens,
or any other mechanism that satisfies the three properties above. See
Appendix C for non-normative guidance on policy languages with decidable
containment algorithms.

A registration MUST NOT define a member named `optional`, which Section
3.3 reserves.

**Cross-type subsumption rules.** The registration MUST list every
(parent type, child type) pair involving the new type and a core type
defined in Section 3.4 or a previously registered extension type that
is a valid attenuation, with its conditions. Enforcement points MUST
treat unlisted pairs as invalid. A parent `wildcard` subsumes every
type, including extension types, and need not be listed.

## Enforcement Point Obligations

When an enforcement point encounters an extension constraint type during
chain verification, it MUST:

1. Apply the type's subsumption procedure and `check` predicate as
   defined by its registration. An enforcement point that does not
   implement the type MUST reject the chain (fail-closed).

2. Evaluate the subsumption relation at every chain link where
   the constraint appears, as part of the I4 check. A chain link
   where the parent constraint does not subsume the derived
   constraint MUST be rejected.

3. Evaluate the constraint's `check` predicate against the
   presented argument value during authorization. If the predicate
   returns false, the invocation MUST be denied.

# Issuance and Derivation

## Root Issuer Support and Root Token Issuance

The token endpoint is used only for root AAT issuance. Derived tokens
are created locally by token holders as described in Section 6.2 and do
not require token endpoint interaction. Enforcement points verify
presented chains offline as described in Section 8.

### Root Issuer Discovery

A root issuer that supports AAT issuance SHOULD advertise this
capability by including `attenuating_agent_token` in the existing
`authorization_details_types_supported` authorization server metadata
parameter {{RFC9396}}, if it publishes metadata {{RFC8414}}.

### Agent Token Request

An agent requesting a root AAT MUST include a `req_cnf` parameter in its
token endpoint request (in the OAuth 2.0 sense, the agent acts as the
client for this request). This specification profiles the `req_cnf`
token request parameter defined by {{RFC9201}} for AAT root token
issuance. The parameter carries a key confirmation object whose JSON
syntax and semantics follow {{RFC7800}} Section 3.1. This document does
not define a new OAuth token endpoint key-confirmation parameter. The
value MUST be a JSON object containing a `jwk` member with the agent's
public key in JWK format {{RFC7517}}. In a form-encoded token request,
the parameter value is the JSON serialization of this object, encoded
as for `authorization_details` ({{RFC9396}} Section 3). This is the
key that the root issuer will bind into the root token's `cnf.jwk`
claim.

The key submitted in `req_cnf` is the AAT holder key that will be
embedded in the root token's `cnf.jwk`. This key is distinct from any
credential the client uses to authenticate to the token endpoint. Client
authentication establishes which OAuth client is requesting issuance;
`req_cnf` establishes which key will hold the issued AAT and derive or
present downstream tokens. Deployments MAY require these credentials to
be controlled by the same workload or agent.

~~~
POST /token HTTP/1.1
Host: as.example.com
Content-Type: application/x-www-form-urlencoded

grant_type=client_credentials
&authorization_details=%5B%7B%22type%22%3A%22attenuating_agent_
  token%22%2C...%7D%5D
&req_cnf=%7B%22jwk%22%3A%7B%22kty%22%3A%22OKP%22%2C...%7D%7D
~~~

The request MUST also include `authorization_details` in RAR format
{{RFC9396}} with `type` set to `attenuating_agent_token`, enumerating
the tools and argument constraints the agent is requesting authority to
invoke or delegate.

### Root Token Issuance

Upon a valid request, the AS constructs and returns a root AAT. The AS:

1. Sets `iss` to the AS's own URI.
2. Sets `jti` to a unique token identifier, RECOMMENDED to be
   a UUIDv7 value per {{RFC9562}}.
3. Sets `iat` to the current time and `exp` to the token's
   expiry time, subject to the constraints in Section 4.4.
4. Sets `del_depth` to 0, `del_max_depth` to the maximum
   delegation depth permitted for this grant, and omits
   `par_hash`.
5. Sets `cnf.jwk` to the public key submitted in the agent's
   `req_cnf` request parameter. The root issuer MUST validate that
   the submitted key is well-formed and is a public key. The root
   issuer MUST verify that the agent possesses the corresponding
   private key. The mechanism for this proof is deployment-specific,
   for example a signature by the `req_cnf` key over a challenge the
   root issuer supplies.
6. For each tool identifier in the requested `authorization_details`,
   verifies that the tool is recognized by the root issuer and that the
   requester is authorized to receive authority for it. The mechanism
   for mapping requester identity to tool authority is
   deployment-specific and outside the scope of this specification.
7. Sets `authorization_details` to the capability claims granted. The
   granted claims MUST attenuate the requested claims under the rules
   of Section 4.5, treating the request as the parent, and MUST NOT
   include a tool that failed verification in step 6. If no requested
   tool can be granted, the root issuer MUST reject the request with
   the `invalid_authorization_details` error ({{RFC9396}} Section 5).
8. Signs the token with the AS's own private key, using the JWS
   Protected Header defined in Section 3.5.

The AS returns the token in a standard OAuth 2.0 token endpoint response
({{RFC6749}} Section 5.1) with the following field values:

~~~
{
  "access_token": "<compact-serialized AAT JWT>",
  "token_type": "aat",
  "expires_in": <seconds until exp>,
  "authorization_details": [<the granted entries>]
}
~~~

As {{RFC9396}} Section 7 requires, the response carries the granted
`authorization_details`, which equal those in the token.

The `token_type` value `"aat"` is registered in Section 11.3. This
specification uses the token endpoint so that existing OAuth 2.0
deployments can issue root tokens; other issuance profiles are out of
scope. Clients MUST NOT treat the returned token as a bearer token: its
only valid use is as the root of an AAT delegation chain presented to
an enforcement point (Section 8). The AS does not store or track
derived tokens, which holders create without contacting it.


## Token Derivation

A holder of any AAT whose `del_depth` is strictly less than
`del_max_depth` MAY derive a child token as follows.

1. Set `jti` to a fresh unique token identifier, RECOMMENDED to
   be a UUIDv7 value per {{RFC9562}}.

2. Set `iat` to the current time, but not earlier than `parent.iat`.
   Set `exp` to any value <= `parent.exp`, subject to the
   constraints in Section 4.4 (see Appendix B.5 for guidance).

3. Select the set of tools to authorize. This set MUST be a
   subset of the tools authorized by the parent token.

4. For each tool, construct a constraint map whose keys satisfy
   the key rules of Section 4.5 relative to the parent's map, with
   each constraint at least as restrictive as the parent's
   corresponding constraint (or the parent's `"*"` constraint, for a
   key the parent does not name).

5. Set `authorization_details` to an array containing exactly one
   `attenuating_agent_token` entry whose `tools` member contains the
   tools and constraint maps selected in steps 3 and 4.

6. Set `del_depth` to `parent.del_depth + 1`.

7. Set `del_max_depth` to any integer value greater than or equal
   to `child.del_depth` and less than or equal to
   `parent.del_max_depth`. Setting `del_max_depth` equal to
   `child.del_depth` produces a terminal token that cannot be
   further delegated; higher values permit further delegation up
   to the parent's ceiling. Both bounds are inclusive; the upper
   bound enforces I2.

8. Set `par_hash` as defined in Section 4.6.

9. Set `cnf.jwk` to the intended holder's public key. The
   value MUST be a public key; private key material MUST NOT
   appear in this field. When the child is delivered across a
   process or trust boundary, `cnf.jwk` MUST NOT be the parent's
   key: a recipient holding the parent's key could also present
   the parent's token (Section 9.1.1).

10. Set `aud` if the holder knows where the token will be presented
   (Section 3.2). A parent's `aud` need not be copied.

11. Set `iss` as defined in Section 3.2.

12. Sign the token with the private key corresponding to the
    parent token's `cnf.jwk`, using the JWS Protected Header
    defined in Section 3.5.

Derivation is performed locally by the token holder. No authorization
server communication is required.

A derivation in which none of the authority dimensions is strictly
narrowed (the tool set is identical, all constraints are unchanged,
`del_max_depth` is unchanged, and `exp` is unchanged) is technically
valid by the invariants. Such a child has the same capability and
lifetime authority as its parent while consuming one delegation depth.
It does not improve least privilege, but deployments may use it for
holder-key handoff. Enforcement points MAY log same-scope derivations as
anomalous according to deployment policy.


# Proof of Possession

## Rationale

A token without proof of possession can be replayed by any party that
obtains a copy of the token. In agent systems, tokens flow through
model context, tool invocation results, and inter-agent message
channels, all of which are observable by other components. PoP
binds a specific invocation to the private key of the leaf
token's holder. It is also what makes attenuation hold: every token
in a chain names a holder key, so a party that obtains the bytes of
a broader ancestor token cannot invoke with it (Section 9.1.1).

## PoP JWT Structure

The holder of the leaf token produces a PoP JWT for each tool
invocation. The PoP JWT is a compact serialization signed with the
holder's private key. It MUST contain the required claims listed below.

| Claim | Type | Required | Description |
|---|---|---|---|
| `jti` | string | REQUIRED | Fresh random identifier. The holder MUST NOT reuse a `jti` value across PoP JWTs it produces. When a UUID is used, it MUST be encoded as a lowercase hyphenated string per {{RFC9562}}. Whether an enforcement point can detect reuse depends on whether stateful `jti` tracking is deployed (see Section 9.5). |
| `iat` | NumericDate | REQUIRED | Time of PoP creation. MUST reflect the actual time of creation. Enforcement points validate this against a clock tolerance window (Section 9.9). |
| `aat_id` | string | REQUIRED | The `jti` of the leaf token being presented. |
| `aat_hash` | string | REQUIRED | Base64url-encoded SHA-256 digest of the leaf token's signing input, computed as for `par_hash` (Section 4.6). Binds the proof to the exact leaf token presented, following the DPoP `ath` claim ({{RFC9449}} Section 4.2). |
| `aat_tool` | string | REQUIRED | The tool identifier being invoked. MUST exactly match a key in the `tools` map of the leaf token's `authorization_details`. Tool identifier matching follows the exact-string comparison rules in Section 3.3.1. |
| `aat_aud` | string | OPTIONAL | Presentation audience: identifies the party to which the holder presents this PoP JWT, with the semantics of the JWT `aud` claim ({{RFC7519}} Section 4.1.3) and the target binding of DPoP `htu` ({{RFC9449}}). It names the next hop, never a resource behind it that the holder cannot see (Section 9.5). When present, an enforcement point MUST reject a PoP JWT whose `aat_aud` does not identify itself. An enforcement point MAY require the claim. |
| `nonce` | string | OPTIONAL | A value previously supplied by this enforcement point, following the server-provided nonce pattern of DPoP ({{RFC9449}} Section 9). An enforcement point that requires a nonce MUST reject a PoP JWT that omits it or carries a value the enforcement point did not issue or no longer accepts. How the nonce reaches the holder is transport-specific and out of scope. The claim name is the registered `nonce` claim ({{OIDC.Core}}, as updated by {{RFC9449}} Section 12.7.1). |
| `hta` | object | REQUIRED | The tool arguments for this invocation. Keys are argument names; values are argument values. |

The PoP JWT MUST be signed using the private key corresponding to the
leaf token's `cnf.jwk`. The enforcement point verifies the PoP JWT
signature against the leaf token's `cnf.jwk`.

Protected header:

~~~json
{"alg":"Ed25519","typ":"aat-pop+jwt"}
~~~

Payload:

~~~json
{
  "jti": "c980f2a1-4a37-4e88-bb3c-9defd37c1a45",
  "iat": 1741600300,
  "aat_id": "01957a41-0081-7c20-bf3a-00a0c91e1234",
  "aat_hash": "sha256_base64url_of_leaf_token_signing_input",
  "aat_tool": "read_file",
  "aat_aud": "https://tools.example.com",
  "hta": { "path": "/data/q3-report.pdf" }
}
~~~

## Verification

PoP verification is only meaningful against a leaf token whose chain has
been fully verified per Section 8. An enforcement point MUST complete
chain verification (Section 8, steps 1-5) before evaluating the PoP JWT.
A valid PoP JWT against an unverified or invalid chain MUST NOT result
in authorization.

The enforcement point verifies the PoP JWT as specified in Section 8,
step 7; any failed check denies the invocation.

The `iat` check is stateless and bounds replay to the tolerance window:
a captured PoP JWT remains usable until its `iat` leaves the window. It
MUST NOT be the only replay control for tool invocations that have side
effects or are not idempotent. For those, the enforcement point MUST
track accepted `jti` values, retaining each one until its `iat`
leaves the window (Section 8, step 7i). The enforcement point
determines which of its tools have side effects; tokens do not carry
this. Replicas of one enforcement point, such as instances behind a
load balancer, MUST share `jti` state.

Accepting a PoP JWT at most once across a deployment additionally
requires that no other enforcement point accept the same proof: either
by sharing `jti` state or by binding the proof to one enforcement point
through chain audience, `aat_aud`, or a nonce (Section 9.5).

## Presentation

A presentation is what a holder sends to an enforcement point for one
tool invocation: the delegation chain and the PoP JWT for that
invocation. This specification defines what a presentation contains, not
how it is carried; a binding to a particular protocol defines where the
presentation travels and how the enforcement point obtains the
invocation's tool identifier and arguments (Section 1).

When a binding carries a presentation as JSON, it uses an object with
these members:

| Member | Type | Description |
|---|---|---|
| `aat_chain` | array of strings | The chain in root-to-leaf order, each token in JWS Compact Serialization. |
| `aat_pop` | string | The PoP JWT in JWS Compact Serialization. |

~~~json
{
  "aat_chain": [
    "eyJhbGciOiJFZDI1NTE5Ii...",
    "eyJhbGciOiJFZDI1NTE5Ii..."
  ],
  "aat_pop": "eyJhbGciOiJFZDI1NTE5Ii..."
}
~~~

The two members are the `chain` and `pop_jwt` inputs of the Section 8
algorithm. A binding MUST preserve the order of the chain and MUST NOT
separate a PoP JWT from the chain it was produced for. Enforcement
points MUST ignore members they do not recognize. A chain of several
tokens can exceed the header size limits of common HTTP intermediaries
(Appendix B.3), so bindings SHOULD carry the presentation in a message
body or in protocol metadata rather than in an HTTP header field.


# Chain Verification Algorithm

The enforcement point receives a chain of tokens ordered from root to
leaf and MUST execute the following algorithm. Any failure MUST result
in denial.

Verification requires only the token chain and the configured trust
anchors; no network calls or authorization server availability are
required. An enforcement point that tracks PoP `jti` values (Section
7.3) or issues nonces (step 7h) maintains that state outside the
inputs of this algorithm.

~~~
Inputs:
  chain:         ordered array of signed JWTs, [root, ..., leaf]
                 (aat_chain in a presentation, Section 7.4)
  trust_anchors: set of (issuer, public key) pairs trusted as
                 root issuers
  tool:          the tool being invoked
  args:          the arguments being passed to the tool
  pop_jwt:       the PoP JWT for this invocation
                 (aat_pop in a presentation, Section 7.4)

Algorithm:

1. If chain is empty, DENY.

2. Verify chain size limits:
   a. Verify the encoded size of each token does not exceed
      MAX_TOKEN_SIZE. If any token exceeds this limit, DENY.
   b. Verify the total encoded size of the chain does not exceed
      MAX_CHAIN_SIZE. If the chain exceeds this limit, DENY.
   c. For each token, decode the base64url payload segment and
      extract only the top-level `jti` member using minimal JSON
      parsing.
      If a string-valued `jti` field cannot be extracted, DENY.
      Collect all extracted `jti` values; if any value appears
      more than once in the presented chain, DENY (token-instance
      cycle detection). The extracted `jti` values MUST be treated
      as untrusted until each token's signature is verified.

3. Verify root token:
   a. Verify the root token's JWS alg header is on the
      implementation's permitted algorithm allowlist and is
      consistent with the verifying trust anchor key's kty and
      crv parameters. Verify the JWS typ header equals
      "aat+jwt". If alg is "none", not on the allowlist,
      inconsistent with the key type, or typ is absent or not
      "aat+jwt", DENY. If a crit header is not a non-empty
      array of strings, or lists a parameter this enforcement
      point does not understand, DENY.               (Sec 3.5)
   b. Verify the root token signature against the public key
      of a trust anchor. After signature verification succeeds,
      parse the root token's claims, rejecting any JSON object
      with duplicate member names, and verify root.iat and
      root.exp are present and are NumericDate values (Section
      3.2). If not, DENY. All subsequent root checks (3c through
      3n) operate on parsed claims.
   c. Verify root.del_depth is an integer (Section 3.2) equal to
      0.
   d. Verify root.par_hash is absent.
   e. Verify root.exp > now.
   f. Verify root.iat <= now + MAX_IAT_SKEW.
   g. Verify root.exp > root.iat.
   h. Verify root.exp <= root.iat + MAX_TOKEN_LIFETIME.
   i. Verify root.del_max_depth is a non-negative integer
      (Section 3.2) not exceeding MAX_DELEGATION_DEPTH. If absent
      or invalid, DENY.
   j. Verify root.jti is present and is a non-empty string.
      If absent or not a string, DENY.
   k. Verify root.iss is present, is a URI, and equals the
      issuer of the trust anchor whose key verified the
      signature in step 3b (RFC 8725, Section 3.8). If
      absent, not a URI-formatted string, or not equal, DENY.
   l. Verify root.cnf is present, contains a `jwk` member, and
      that the `jwk` encodes a public key (MUST NOT contain a
      private key parameter such as `d` for EC/OKP keys or
      `p`, `q` for RSA keys). If absent or invalid, DENY.
   m. Verify root.authorization_details is present and is a
      non-empty array containing exactly one entry with type
      "attenuating_agent_token", and that the entry's `tools`
      member is present and is a JSON object whose values are
      JSON objects. If not, DENY.
   n. For each constraint in each constraint map in the root
      token's attenuating_agent_token entry, verify the
      constraint tree depth does not exceed MAX_CONSTRAINT_DEPTH,
      that every constraint in it is of a type this enforcement
      point implements (Sections 3.4 and 5.2) and is well-formed
      (Section 3.4), and that no `all` or `any` constraint has an
      empty `constraints` array. If any check fails, DENY.

4. For each adjacent pair (parent, child) in chain:
   a. Verify child token's JWS alg header is on the
      implementation's permitted algorithm allowlist and is
      consistent with parent.cnf.jwk's kty and crv parameters.
      Verify the JWS typ header equals "aat+jwt". If alg is
      "none", not on the allowlist, inconsistent with the key
      type, or typ is absent or not "aat+jwt", DENY. If a crit
      header is not a non-empty array of strings, or lists a
      parameter this enforcement point does not understand,
      DENY.                                          (Sec 3.5)
   b. Verify child signature under the key in parent.cnf.jwk. (I1)
      After signature verification succeeds, parse the child
      token's claims, rejecting any JSON object with duplicate
      member names, and verify required claims are present:
      b1. Verify child.jti is present and is a non-empty
          string. If absent or not a string, DENY.
      b2. Verify child.cnf is present, contains a `jwk`
          member, and that the `jwk` encodes a public key
          (MUST NOT contain a private key parameter such as
          `d` for EC/OKP keys or `p`, `q` for RSA keys). If
          absent or invalid, DENY.
      b3. Verify child.authorization_details is present and
          is an array. If absent or not an array, DENY.
      b4. Verify child.del_depth and child.del_max_depth are
          both present and are non-negative integers
          (Section 3.2). If absent or not integers, DENY.
      b5. Verify child.iss and child.par_hash are present and are
          strings, and child.iat and child.exp are present and are
          NumericDate values (Section 3.2). If not, DENY.
   c. Verify child.iss equals jwk_thumbprint_uri(parent.cnf.jwk). (I1)
   d. Verify child.del_depth == parent.del_depth + 1.    (I2)
   e. Verify child.del_depth <= parent.del_max_depth.    (I2)
   f. Verify child.del_depth <= MAX_DELEGATION_DEPTH.    (I2)
   g. Verify child.del_max_depth <= parent.del_max_depth. (I2)
   h. Verify child.exp <= parent.exp.                    (I3)
   i. Verify child.exp > now.                            (I3)
   j. Verify child.iat >= parent.iat.                    (I3)
   k. Verify child.iat <= now + MAX_IAT_SKEW.            (I3)
   l. Verify child.exp > child.iat.                      (I3)
   m. Verify child.del_depth <= child.del_max_depth.     (I2)
   n. Verify child.authorization_details contains exactly
      one entry with type "attenuating_agent_token", and that
      the entry's `tools` member is present and is a JSON
      object whose values are JSON objects. If not, DENY. For the
      remaining checks in this step, define child_aat and
      parent_aat as the child's and the parent's
      "attenuating_agent_token" entry. Entries of other types are
      ignored.
   o. For each constraint in each constraint map in child_aat.tools,
      verify the constraint tree depth does not exceed
      MAX_CONSTRAINT_DEPTH, that every constraint in it is of a
      type this enforcement point implements (Sections 3.4 and 5.2)
      and is well-formed (Section 3.4),
      and that no `all` or `any` constraint has an empty
      `constraints` array. If any check fails, DENY.
   p. Verify capability monotonicity (Section 4.5):   (I4)
      p1. Verify every tool in child_aat.tools
          is also present in parent_aat.tools.
          If any child tool is absent from the parent, DENY.
      p2. For each tool present in both parent_aat.tools and
          child_aat.tools, normalize both constraint maps (Section
          3.3) and verify the key rules of Section 4.5: every key
          the child names is named by the parent unless the parent
          contains `"*"`; every key other than `"*"` that the parent
          names and the child omits is optional in the parent, and
          the child then does not contain `"*"`; and the child
          contains `"*"` only if the parent does. If any rule fails,
          DENY.
      p3. For each argument key named in both maps, verify that
          the child's constraint is required if the parent's is.
          If not, DENY.
      p4. For each argument key named in the child's map, verify
          that the parent's constraint for that key, or the
          parent's `"*"` constraint if the parent does not name it,
          subsumes the child's per the per-type rules in Section
          4.5, ignoring `optional`. If any child constraint does
          not attenuate its parent constraint, DENY.
   q. Verify child.par_hash equals base64url-nopad(      (I5)
      SHA-256(parent token signing input)), where
      base64url-nopad denotes base64url encoding without
      padding as described in JWS Appendix C. For JWT/JWS AATs,
      the parent token signing input is the JWS Signing Input.

5. (Defense in depth) Verify len(chain) equals
   leaf.del_depth + 1. A mismatch indicates a malformed
   or incorrectly assembled chain.

6. Verify leaf token:
   a. Verify leaf.authorization_details contains exactly one
      entry with type "attenuating_agent_token". If zero or
      more than one such entry is present, DENY.
      Define leaf_aat as that entry. Entries of other types in
      `authorization_details` are ignored by this algorithm.
   b. Verify tool is present in leaf_aat.tools, and that every
      number in args, as written in the invocation, is admissible
      (Section 3.4). If any JSON object in args, as written in the
      invocation, has duplicate member names, DENY. Let M be the
      tool's constraint map, normalized (Section 3.3). For each
      argument in args: if M names it, verify its value satisfies
      that constraint; otherwise, if M contains `"*"`, verify the
      value satisfies M's `"*"` constraint; otherwise DENY
      (closed-world mode). For each argument M names that is
      required, if it is absent from args, DENY. If any constraint
      check fails, DENY.
   c. For each token in chain that carries an `aud` claim, verify
      that the claim is a string or an array of strings and that
      at least one of its values identifies this enforcement point
      (RFC 7519 Section 4.1.3). If any such token fails either
      check, DENY. If this enforcement point requires chain audience
      restriction (Sec 9.5) and no token in chain carries `aud`,
      DENY.

7. Verify PoP JWT:
   a. Verify the PoP JWT's JWS alg header is on the
      implementation's permitted algorithm allowlist and is
      consistent with leaf.cnf.jwk's kty and crv parameters.
      Verify the JWS typ header equals "aat-pop+jwt". If alg
      is "none", not on the allowlist, inconsistent with the
      key type, or typ is absent or not "aat-pop+jwt", DENY.
      If a crit header is not a non-empty array of strings, or
      lists a parameter this enforcement point does not
      understand, DENY.                              (Sec 3.5)
   b. Verify pop_jwt signature under leaf.cnf.jwk. After
      signature verification succeeds, parse the PoP JWT claims,
      rejecting any JSON object with duplicate member names. (I6)
   c. Verify pop_jwt.jti, pop_jwt.aat_id, pop_jwt.aat_hash, and
      pop_jwt.aat_tool are present and are non-empty strings,
      pop_jwt.iat is a NumericDate value (Section 3.2), and
      pop_jwt.hta is
      present and is a JSON object; then verify pop_jwt.aat_id ==
      leaf.jti and pop_jwt.aat_hash equals
      base64url-nopad(SHA-256(leaf token signing input)). If not,
      DENY.
   d. If pop_jwt.aat_aud is present, verify it identifies this
      enforcement point. If it does not, DENY. If it is absent
      and this enforcement point requires PoP audience binding
      (Sec 9.5), DENY.
   e. Verify pop_jwt.aat_tool equals tool using the exact-string
      matching rules in Section 3.3.1.
   f. Verify that every number in pop_jwt.hta, as written in the
      PoP JWT, is admissible (Section 3.4), and that pop_jwt.hta,
      when JCS-canonicalized, equals the JCS-canonical form of the
      args map for this invocation. If either check fails, DENY.
   g. Verify pop_jwt.iat is within the clock tolerance
      window (Section 9.9). If outside the window, DENY.
   h. If this enforcement point requires a nonce (Sec 9.5),
      verify pop_jwt.nonce is present and is a value this
      enforcement point issued and still accepts. If absent,
      unknown, or expired, DENY.
   i. If this enforcement point tracks PoP `jti` values for the
      invoked tool (Section 7.3), verify pop_jwt.jti is not among
      the jti values it has accepted from PoP JWTs whose iat is
      still within the tolerance window. If it is, DENY. Otherwise
      record pop_jwt.jti, retaining it until pop_jwt.iat leaves
      the window. This check-and-record MUST be atomic across
      replicas sharing the enforcement point's identity, and occurs
      only after every other authorization check passes.

8. PERMIT.
~~~

Notes on the algorithm:

- For a single-token chain (root = leaf), step 4 does not run; steps 3,
  5, 6, and 7 carry the checks, and steps 3b, 3c, and 3i-3m ensure
  required claims are present before later steps use them.
- Two requirements hold by induction and need no step of their own:
  every `del_max_depth` is at most MAX_DELEGATION_DEPTH (steps 3i and
  4g), and every `exp` is at most its token's `iat` plus
  MAX_TOKEN_LIFETIME (steps 3h, 4h, and 4j). Implementations MAY check
  them explicitly.
- The lowercase form of UUID `jti` values (Section 3.2) binds producers
  and has no verification step.
- Step 2c detects a token instance presented twice. The same holder key
  or actor may still appear more than once, through distinct tokens.

Every step denies on failure, so the verdict does not depend on the
order of steps 6 and 7; step 7i, which records state, still runs after
every other check. Enforcement points SHOULD verify the PoP
signature (steps 7a and 7b) before evaluating argument constraints
(step 6b), so that a presenter who does not hold the leaf key cannot
trigger constraint evaluation.

Enforcement points MUST verify the JWS signature of each token before
deserializing its payload claims into application-layer data structures.
Signature verification operates on the raw encoded header and payload
bytes (the JWS Signing Input) and does not require claim parsing. Full
claim parsing MUST NOT occur until after signature verification succeeds
for that token. This ordering prevents parser-based denial-of-service
attacks on maliciously crafted payloads. The sole exception is step 2c:
extracting only the `jti` string field for cycle detection prior to
signature verification is permitted, provided the implementation treats
the extracted value as untrusted until the corresponding signature is
verified. Steps 3b, 4b, 6b, and 7b reject duplicate JSON member names
in claims and in arguments, because parsers differ in which duplicate
they keep ({{RFC8259}}, Section 4).


# Security Considerations

## Threat Model

This section characterizes the threats that AATs mitigate and the
threats that are outside the scope of this mechanism. Deployments can
use this characterization to identify the complementary controls their
threat environment requires.

### Threats Mitigated

**Prompt injection leading to unauthorized tool invocation.** An
attacker who injects instructions into an agent's input cannot cause the
agent to invoke tools outside the scope encoded in its token. The
enforcement point rejects any invocation of an unauthorized tool
regardless of the agent's stated rationale. This holds only while the
holder private key is out of the model's reach: an agent that can read
or exfiltrate its key can act with the full scope of every token bound
to it.

**Hallucinated tool invocations with out-of-scope arguments.** Even
when an agent invokes an authorized tool, argument constraints in the
leaf token restrict the argument values the enforcement point will
accept. An agent that hallucinates an argument value outside the
authorized range is denied at the enforcement point before the tool
executes.

**Confused deputy attacks.** In agentic systems, the designation a
confused deputy acts on (Section 1) can come from an invoking principal,
prompt injection, tool output, or model error. AATs avoid relying on
standing authority: an agent acts under a token presented for the
current invocation. When the invoker derives that token to designate the
task's resource, designation and authority travel together, and the
agent cannot be steered outside the authority carried by the token. A
token authorizing more than one resource can still be steered within its
scope, so the holder deriving a leaf token SHOULD scope it as narrowly
as the task permits. How a constraint value maps to the resource the
tool acts on is defined by the tool contract: an AAT authorizes the
presented invocation, and the tool remains responsible for resolving
it to the correct resource.

**Privilege escalation and compromised sub-agents.** Authority can only
narrow at each delegation step (I4). A compromised or misbehaving
sub-agent is bounded by the scope of the token it holds: it cannot
invoke tools outside that scope, and any token it derives with broader
scope fails chain verification.

**Replay of a parent or intermediate token.** Derivation is additive:
a parent token remains valid after a child is derived from it, and an
orchestrator commonly derives several narrower tokens while retaining
its own. Every AAT in a chain, not only the leaf, carries a `cnf.jwk`
holder key, and an invocation is authorized only when the presenter
proves possession of the leaf token's key (I6, Section 7). A
sub-agent that obtains the bytes of its parent's token, or of the
root token, therefore cannot invoke with that token's authority and
cannot present it as the leaf of a chain: doing either requires the
parent holder's private key, which this specification assumes is never
shared across a delegation boundary (Section 9.4).

**Grant-context substitution.** The `par_hash` claim (I5) binds each
derived token to the specific bytes of its parent token. Suppose a
holder key holds two parent tokens, `A` and `B`, issued for different
tasks but authorizing compatible capabilities. The holder derives child
token `C` from `A`. Without `par_hash`, a presenter could assemble the
chain `(B, C)`. The link may satisfy delegation authority, depth,
lifetime, and capability monotonicity: `C` is signed by the key named in
`B.cnf.jwk`, has the expected depth, does not outlive `B`, and
authorizes no capability outside `B`. However, the chain has been
re-associated with task `B` rather than task `A`, and any restriction
only `A` carries, such as an `aud`, no longer applies. The `par_hash`
check rejects this because `C` commits to the signing input of `A`, not
`B`.

**PoP JWT replay.** For tool invocations with side effects, stateful
`jti` tracking at the enforcement point prevents PoP JWT replay
(Section 7.3); Section 9.5 covers replay across enforcement points.

### Threats Not Mitigated

**Malicious or compromised root issuer.** A root issuer that mints
tokens with overly broad scopes, or whose key is compromised,
undermines the authorization guarantees of every chain it anchors, and
AATs provide no mechanism to detect or constrain it. Root issuer
accountability is a deployment concern; key compromise and rotation are
discussed in Section 9.3.

**Compromised enforcement point.** An enforcement point that skips chain
verification, ignores constraint evaluation, or accepts forged tokens
provides no security guarantee regardless of the token format. AATs
assume enforcement points are honest and implement the verification
algorithm in Section 8 correctly. Enforcement point integrity is a
deployment concern.

**Actions within authorized argument constraints.** AATs restrict which
tools an agent may invoke and what argument values are permitted. They
do not restrict which authorized invocations an agent chooses to make,
in what order, or how many times. An agent that makes excessive or
unintended use of its authorized tools within the bounds of its token is
not detectable at the enforcement point. Rate limiting, audit logging,
and behavioral monitoring are complementary controls for this threat.
The constraint vocabulary cannot express them, because constraints apply
to argument values, not to sequences of invocations; a profile that
defines invocation-level controls needs its own attenuation rules and
enforcement state, as a profile defining approval gates would.

**Compromised holder key.** Tokens bound to a stolen holder key are
usable at their full scope until they expire or are revoked; short
lifetimes bound the window (Section 9.4).

**Data exfiltration through authorized invocations.** An agent that can
read sensitive data and also holds a token for a tool that sends data
outward can leak that data in argument values the constraints permit,
for example in the body of a message to an allowed recipient.
Constraints can narrow where data goes, such as to exact recipients or
hosts, but not what a permitted value encodes. Deployments that combine
access to sensitive data with an outward channel need controls beyond
AATs.

## Attenuation as the Security Invariant

The capability-containment guarantee of this specification rests on the
enforcement of the capability monotonicity invariant (I4). An
enforcement point that fails to check I4, or that checks it incorrectly,
provides no blast radius containment. Implementers should test I4
enforcement against every (parent type, child type) pair in Section 4.5,
including the pairs that enforcement points MUST reject.

The remaining invariants (I1-I3, I5, I6) rely on well-established
cryptographic primitives and validation patterns with substantial prior
art in deployed systems. I4 carries this specification's main
contribution: SPKI/SDSI (Section 1.3) established attenuation by
reduction, and this document defines typed subsumption rules over tool
arguments that make it checkable offline. Implementers are encouraged to
publish independent analyses of both the core subsumption rules and any
extension constraint types they deploy. Implementation status is
described in Appendix E.

## Root Key Compromise

A compromised trust anchor key allows an attacker to issue arbitrary
root tokens. This breaks the security guarantees of all chains anchored
to that key.

In the base chain verification algorithm, configured trust anchors are
used to verify root tokens. Establishing, rotating, or revoking those
trust anchors is outside the scope of this specification. Remote
attestation mechanisms, such as the RATS architecture {{RFC9334}}, can
complement AAT deployments by providing evidence about root issuer or
enforcement point environments.

Deployments SHOULD implement key rotation and revocation procedures
appropriate to their risk model. Rotating a compromised trust anchor
means replacing its key and re-issuing root tokens; enforcement points
SHOULD support configurable trust-anchor sets so rotation needs no
downtime. Revocation list formats and distribution are outside the
scope of this specification.

## Holder Key Compromise

A compromised holder key allows an attacker to present existing tokens
issued to that holder, but not to derive broader ones. The response is
revoking tokens bound to that key where the deployment supports
revocation (Section 9.8), or letting short-lived tokens expire.

AATs do not provide the re-keying property of HMAC-chained designs
such as Macaroons {{MACAROONS}}, where adding a caveat replaces the
signing key so that the less-attenuated token can no longer be
produced from the more-attenuated one. In an AAT chain the parent
token continues to exist and remains valid until it expires or is
revoked, and its use is controlled by the parent holder's key rather
than by replacement of the signing key. Compromise of a holder key
therefore exposes every token bound to that key, at that token's full
scope, for the remainder of its lifetime. The design bounds this
exposure with holder binding on every chain position, attenuation at
every hop, and short lifetimes (Appendix B.5), rather than by making
parent tokens unrecoverable. Deployments that require a holder to be
unable to exercise a parent's authority after delegating SHOULD derive
the child to a fresh holder key (Section 9.10) and then destroy the
private key bound to the parent token. The parent token remains
cryptographically valid until its `exp`, but it can no longer be
presented or used to derive further tokens. A holder that destroys
that key also gives up deriving further children from the parent, so
this approximation of re-keying suits single-delegation hops.

Derivation times are asserted by the deriver: a stolen holder key can
be used to derive children with any `iat` at or after the parent's,
until the parent expires, so I3 bounds how long authority lasts but not
when a derivation happened.

This specification assumes that holder private keys are not shared across
delegation boundaries. Key generation, storage, rotation, and recovery
are deployment concerns and are outside the semantics of chain
verification.

## Replay Attacks

The `iat` window alone bounds replay in time but does not prevent it: a
captured PoP JWT can be replayed for up to about twice the clock tolerance, roughly 60
seconds at the RECOMMENDED setting (Section 9.9). Section 7.3
therefore requires `jti` tracking for tool invocations that have side
effects or are not idempotent, such as financial transactions, data
deletion, writes to external systems, or anything that cannot be
undone. Replaying a read-only invocation returns its result to whoever
replays it, so enforcement points SHOULD also track `jti` values, or
require a nonce, for tools whose responses are sensitive.

PoP JWTs are scoped to the invocation data they contain. Without
further binding, a PoP JWT captured at one enforcement point may be
replayable at another enforcement point that accepts the same chain,
tool identifier, and argument map within the timestamp window. This
specification provides three protections against that replay, each
borrowed from an existing mechanism:

- **Chain audience.** `aud` (Section 3.2). Because every `aud` in the
  chain is checked, holders further down the chain need not know the
  target.
- **Presentation audience.** `aat_aud` names the party the holder
  hands the PoP JWT to, like DPoP `htu` {{RFC9449}}: the next hop,
  never a resource behind it. The holder always
  knows its next hop, so it can set the claim whenever that hop is
  the enforcement point. It is OPTIONAL because when an intermediary
  forwards the presentation unchanged, the next hop is not the
  enforcement point, and the holder omits the claim (see below).
- **Enforcement-point nonce.** The enforcement point supplies a
  nonce and requires the PoP JWT to carry it, following the DPoP
  server-provided nonce pattern ({{RFC9449}} Section 9). A proof
  bound to one enforcement point's nonce cannot be replayed at
  another, and the holder never needs to name or know the
  enforcement point.

An intermediary, a party that relays a presentation without being its
target, MUST either present under its own AAT with its own PoP JWT, as
in token exchange {{RFC8693}}, or forward the presentation unchanged. A
forwarded presentation is accepted only if its `aat_aud` is absent or
identifies the receiving enforcement point (Section 8, step 7d). A
holder whose presentation may be forwarded therefore omits `aat_aud`,
and an enforcement point that requires `aat_aud` does not accept
forwarded presentations.

A deployment in which more than one enforcement point, resource
server, or tenant can accept the same chain MUST ensure that each of
them does at least one of the following: require a chain audience or
an `aat_aud` that no other of them accepts, require a nonce, or share
`jti` tracking state with the others.

This specification does not define the storage backend or
distribution protocol for `jti` state. Beyond the atomic
check-and-record of Section 8, step 7i, the required consistency
depends on the deployment topology. Deployments SHOULD
layer application-level idempotency mechanisms for high-value
operations.

## Constraint Evaluation

The core constraint types are intended to have predictable evaluation
cost. Extension constraint types can introduce parser complexity,
algorithmic cost, normalization requirements, or external policy-engine
dependencies, so each registration states its worst-case cost
(Section 5.1).
Enforcement points SHOULD impose evaluation timeouts on any extension
constraint type whose `check` predicate is not O(n) in the length of the
argument value. A constraint type the enforcement point does not
recognize or implement fails closed (Sections 3.4 and 5.2).

## Depth Limit

Each delegation hop introduces an additional agent into the trust chain:
the enforcement point necessarily trusts not only that the leaf token
holder is honest, but that every intermediate holder made sound
attenuation decisions. A compromised or misdirected intermediate agent
can narrow constraints in ways that serve an attacker's goals while
remaining within the invariants. The depth limit bounds the number of
such trust extensions that a single root grant can produce. Enforcement
points MUST check both `del_max_depth`, which is the root issuer's
policy for the chain, and their own MAX_DELEGATION_DEPTH, which protects
the enforcement point (Section 8, steps 3i, 4e-4g, and 4m); enforcing
only one ignores the other.

## Token Revocation

This document defines no revocation mechanism. The offline delegation
model trades per-token revocation granularity for verifiability without
authorization server availability. Because an enforcement point
verifies every token in a chain, a status mechanism for root tokens,
such as {{I-D.ietf-oauth-status-list}}, revokes every chain that starts
at a revoked root, and so every token derived from it.

Deployments SHOULD use short token lifetimes to bound exposure after key
compromise, token theft, or scope misconfiguration. A short-lived leaf
token provides a bounded damage window even when no revocation mechanism
is deployed. Root tokens SHOULD be issued with the shortest lifetime
that covers the delegated task (Appendix B.5).

A companion document may define revocation enforced by the enforcement
point that accepts a chain, invalidating a token and its descendants,
but not unrelated tokens held by the same key, without requiring the
root issuer to track derived tokens.

## Clock Skew

This specification uses clock-based checks in two distinct contexts with
different semantics. MAX_IAT_SKEW (Section 4.4) is a one-sided
future-dating tolerance applied to token `iat` values: it prevents a
token issued slightly in the future from being rejected due to minor
clock drift between issuer and enforcement point. The PoP JWT timestamp
window (Section 8, step 7g) is a bilateral replay window applied to PoP
JWT `iat` values: it bounds how long a captured PoP JWT remains usable.
These are independent parameters enforced at different points in the
verification algorithm and SHOULD be configured separately.

PoP JWT timestamp verification requires synchronized clocks. The
RECOMMENDED window is ±30 seconds, which accommodates typical
NTP-synchronized deployments; deployments with well-synchronized clocks
can use ±5 to ±10 seconds, or less. Implementations MUST enforce a
finite window. Values beyond ±60 seconds add little clock-skew tolerance
while widening the replay window and are NOT RECOMMENDED; values near
±60 seconds suit only heterogeneous environments such as embedded
systems or degraded connectivity.

## Role-Based Key Separation

Deployments that distinguish planning agents from tool-invoking agents
SHOULD use distinct holder keys for
those runtime roles and SHOULD derive across that boundary with a fresh
`cnf.jwk` (required across a process or trust boundary; Section 6.2,
step 9). This limits the blast radius of a compromised planning
component and preserves operational accountability between components
that decide what work should be done and components that invoke tools.

Role-based key separation is deployment guidance, not an invariant of
this specification. Enforcement points implementing this specification verify the
holder-key chain, attenuation invariants, parent-token linkage, and leaf
PoP proof; they do not infer agent runtime roles from token claims
unless a deployment-specific profile defines such claims and
verification rules.

## Algorithm Confusion

JWT/JWS AATs are signed JWTs. Implementations are subject to the full
class of JWT algorithm confusion attacks, including `alg: "none"`
acceptance, symmetric/asymmetric key confusion (RS256/HS256 key reuse),
and algorithm substitution across tokens in the same chain.

Enforcement points MUST maintain an explicit allowlist of permitted
signature algorithms and MUST reject any token whose `alg` header value
is not on that list. Implementations MUST NOT treat the absence of an
`alg` header as equivalent to any permitted algorithm. An `alg`
inconsistent with the verifying key's `kty` and `crv` is rejected even
when the signature would verify under another interpretation (Section
8, steps 3a, 4a, and 7a); for example, `"Ed25519"` requires an OKP key
with `"crv": "Ed25519"`.

Implementations MUST apply the algorithm allowlist independently to each
AAT in the chain and to the PoP JWT. Accepting a weaker algorithm on an
intermediate token because the leaf token used a strong algorithm is a
verification failure.

AATs and PoP JWTs MUST be signed with an asymmetric algorithm; `none`
and MAC algorithms MUST NOT be used ({{RFC9449}} Section 4.2). Any key
that can verify a MAC can also forge one. Ed25519 is mandatory to
implement (Section 3.2). ES256 is RECOMMENDED as the second algorithm,
and PS256 for root issuers with RSA keys. Algorithms are identified by
fully-specified values ({{RFC9864}}): Ed25519 is `"Ed25519"`, and the
deprecated polymorphic `"EdDSA"` MUST NOT be used or accepted.

## Optional and Unnamed Arguments

Optional and unnamed arguments trade enforcement for compatibility with
real tools, and each has a cost the enforcement point cannot see. When
an optional argument is omitted, the tool applies its own default: an
optional `head` on a file-reading tool lets a caller read the whole
file. Issuers SHOULD mark an argument optional only when the tool's
default for it is acceptable for the token's purpose. The `"*"` entry
admits any argument the tool accepts, including arguments that later
versions of the tool add, which a token issued earlier then authorizes
without anyone having reviewed them. Issuers SHOULD NOT use `"*"` for
tools with side effects, and enforcement points MAY reject arguments
absent from the tool's published input schema.

# Privacy Considerations

AAT payloads are integrity-protected but not encrypted. In cross-domain
deployments, an AAT chain can reveal delegation topology, task context,
tool identifiers, argument constraints, and holder-key correlation
information. Deployments SHOULD minimize disclosure of AAT chains to
parties that do not perform chain verification or invocation
authorization. Deployments SHOULD transmit AAT chains over encrypted
transport (e.g., TLS) and SHOULD protect stored tokens as sensitive
authorization metadata. A stored AAT is not usable without the
corresponding holder private key, but it can disclose authorization
scope and delegation structure. Token encryption is outside the scope of
this specification.

A PoP JWT's `hta` carries the invocation's argument values, which may
be personal data, to every enforcement point that verifies it.
Enforcement points SHOULD retain `jti` state and logged PoP JWTs no
longer than replay protection and audit require. A holder key reused
across tasks appears in each derived `iss` and links those tasks; fresh
holder keys per task prevent this.

# IANA Considerations

## JWT Claims Registry

This document requests registration of the following claims in the IANA
JSON Web Token Claims Registry {{RFC7519}}.

**AAT claims:**

| Claim Name | Claim Description | Change Controller | Reference |
|---|---|---|---|
| `del_depth` | Delegation chain depth | IETF | This document |
| `del_max_depth` | Maximum delegation chain depth | IETF | This document |
| `par_hash` | Parent token signing input hash | IETF | This document |

The `tools` map is not a top-level JWT claim; it is a member nested
inside the `authorization_details` array entry with `type:
"attenuating_agent_token"`, as defined in Section 3.3. Its structure and
semantics are governed by the "Attenuating Authorization Token
Constraint Types" registry (Section 11.2) and the RAR profile defined
in this document, not by the JWT Claims Registry.

**PoP JWT claims:**

| Claim Name | Claim Description | Change Controller | Reference |
|---|---|---|---|
| `aat_id` | AAT `jti` being presented | IETF | This document |
| `aat_hash` | Signing input hash of the AAT being presented | IETF | This document |
| `aat_tool` | Tool identifier for PoP binding | IETF | This document |
| `aat_aud` | Presentation audience for PoP binding | IETF | This document |
| `hta` | Tool arguments for PoP binding | IETF | This document |

The `aud` claim on AATs (Section 3.2) and the `nonce` claim on PoP JWTs
(Section 7.2) are existing registered claims, from {{RFC7519}} and
{{OIDC.Core}} (as updated by {{RFC9449}}) respectively, and are not
re-registered.

## AAT Constraint Type Registry

This document requests IANA create the "Attenuating Authorization Token
Constraint Types" registry. The registration policy for this registry is
Specification Required {{RFC8126}}.

### Designated Expert Instructions

Designated experts MUST verify that a registration:

1. has a type name that is a lowercase string of letters, digits, and
   underscores and does not conflict with a registered name;
2. specifies its members and its `check` predicate precisely enough
   that independent implementations agree on every argument value;
3. meets the requirements of Section 5.1; and
4. has a stable, publicly accessible reference.

Designated experts SHOULD request clarification when cross-type rules
are incomplete, when soundness is not formally justified, or when the
`check` predicate leaves cases unresolved.

### Registration Template

~~~
Type name:
Additional members:   (name, JSON type, required or optional,
                       default, semantics)
check predicate:
subsumes procedure:   (Section 5.1, including whether it is
                       conservative and its soundness argument)
cross-type rules:     (Section 5.1)
cost:                 (Section 5.1)
security considerations:
reference:
~~~

### Initial Registry Entries

The initial entries are the core types `exact`, `range`, `one_of`,
`not_one_of`, `contains`, `subset`, `wildcard`, `all`, and `any`, each
with reference "This document (Sections 3.4 and 4.5)".

## OAuth Token Type Registration

This document requests registration of the following token type in the
OAuth Access Token Types registry ({{RFC6749}} Section 11.1):

- Type name: `aat`
- Additional Token Endpoint Response Parameters: (none)
- HTTP Authentication Scheme(s): (none; not a bearer token)
- Change controller: IETF
- Specification document(s): This document

## Media Type Registration

This section registers the `application/aat+jwt` and
`application/aat-pop+jwt` media types in the IANA Media Types registry.

The `typ` header values `aat+jwt` and `aat-pop+jwt` are the JWT type
identifiers corresponding to these media types, following the
structured-syntax convention used by DPoP {{RFC9449}}.

**Type name:** application

**Subtype name:** aat+jwt

**Required parameters:** n/a

**Optional parameters:** n/a

**Encoding considerations:** binary; JWT values are encoded as a series
of base64url-encoded values (some of which may be the empty string)
separated by period ('.') characters.

**Security considerations:** See Section 9 of this document.

**Interoperability considerations:** n/a

**Published specification:** This document

**Applications that use this media type:** Applications issuing,
deriving, or verifying Attenuating Authorization Tokens

**Fragment identifier considerations:** n/a

**Additional information:**

- Magic number(s): n/a
- File extension(s): n/a
- Macintosh file type code(s): n/a
- Deprecated alias names for this type: n/a

**Person & email address to contact for further information:**
Niki Aimable Niyikiza, niki@tenuo.ai

**Intended usage:** COMMON

**Restrictions on usage:** none

**Provisional registration?** No

**Author:** Niki Aimable Niyikiza

**Change controller:** IETF

**Type name:** application

**Subtype name:** aat-pop+jwt

**Required parameters:** n/a

**Optional parameters:** n/a

**Encoding considerations:** binary; JWT values are encoded as a series
of base64url-encoded values (some of which may be the empty string)
separated by period ('.') characters.

**Security considerations:** See Section 7 and Section 9 of this document.

**Interoperability considerations:** n/a

**Published specification:** This document

**Applications that use this media type:** Applications producing or
verifying AAT proof-of-possession JWTs

**Fragment identifier considerations:** n/a

**Additional information:**

- Magic number(s): n/a
- File extension(s): n/a
- Macintosh file type code(s): n/a
- Deprecated alias names for this type: n/a

**Person & email address to contact for further information:**
Niki Aimable Niyikiza, niki@tenuo.ai

**Intended usage:** COMMON

**Restrictions on usage:** none

**Provisional registration?** No

**Author:** Niki Aimable Niyikiza

**Change controller:** IETF

## OAuth Parameters Registry

This document makes no request to the OAuth Parameters Registry. Root
token issuance uses the existing `req_cnf` token request parameter.

--- back

# Relationship to DPoP (Non-Normative)

DPoP ({{RFC9449}}) binds an OAuth access token to a holder key without
changing what the token authorizes. AATs encode authorization and add
holder-derivable attenuation, a parent-child chain, and chain
invariants. The AAT PoP JWT serves DPoP's proof role at the leaf of that
chain.

DPoP binds to an HTTP method (`htm`) and URI (`htu`). AAT PoP JWTs bind
instead to a tool (`aat_tool`) and argument map (`hta`); `aat_id` names
the leaf token, and `aat_hash` serves the role of DPoP's `ath` by
binding the proof to that token's signing input. `aat_aud` follows
DPoP's target-binding model, and the optional `nonce` claim follows its
server-provided nonce pattern ({{RFC9449}} Section 9). Layering DPoP
alongside AATs as a transport binding is outside scope.

# Implementation Notes (Non-Normative)

## Recognizing Derived Token `iss` Values in Middleware

A derived token's `iss` is a JWK Thumbprint URI (Section 3.2).
Middleware that routes or policy-evaluates based on `iss` should
recognize the JWK Thumbprint URI scheme and apply chain-aware
processing rather than attempting to resolve the URI as an issuer
endpoint. The verification key for derived tokens is
`parent.cnf.jwk`, resolved from the preceding chain link.

## Delegation Depth Guidance

Issuers should set `del_max_depth` to the expected workflow depth, with
margin for operational and holder-key handoffs. Overly tight values can
suppress attenuation and encourage broader token reuse.

## Implementation Size Limits

Implementations concerned about parser exposure on unverified
payloads in step 2c of the chain verification algorithm (Section 8)
may extract `jti` using a length-limited byte scan rather than a
full JSON parser, provided the extraction correctly handles JSON
whitespace and string escaping and reads only the top-level `jti`
member, skipping members of nested objects and arrays.

A single AAT is typically 1-4 KB when base64url-encoded. Chains of two
or more tokens will commonly exceed the 4-8 KB header size limits
enforced by common reverse proxies and load balancers, resulting in 431
errors, which is why Section 7.4 recommends carrying presentations in a
message body or protocol metadata. For size-constrained environments,
Appendix D notes considerations for a future CBOR/CWT profile.

## Signed Passthrough Metadata

Implementations may include additional JWT claims in AATs beyond those
defined in Section 3, using collision-resistant names for passthrough
metadata such as request trace identifiers or tenant context. Such
claims are integrity-protected within each token, but the base chain
verification algorithm does not preserve or interpret them across
derivation steps, and they carry no authority in derived tokens (Section
3.3). Deployments that require chain-wide preservation of passthrough
metadata must define their own derivation and verification rules, either
through deployment-specific policy or a companion profile.

## TTL Guidance

Root tokens should last only for the task's orchestration and execution
window, and leaf tokens only for the expected invocation. Environments
with intermittent connectivity may require longer lifetimes, which
expand the compromise window regardless of capability scope.


# Policy Languages with Decidable Containment (Non-Normative)

The core constraint set is intentionally limited to structural
constraint types. A policy-language extension, for example one based on
Cedar {{CEDAR}}, must define not only runtime authorization but also a
sound, deterministic subsumption procedure. If full containment exceeds
Section 5.1's polynomial bound, the registration uses a conservative
syntactic check; derivers may still use fuller analysis when constructing
a child token.

# CBOR/CWT Considerations (Non-Normative)

The claim semantics, attenuation invariants, constraint subsumption
rules, and chain verification algorithm defined in this document are
independent of the token encoding. This document specifies AATs only as
JWS-signed JWTs.

A future CWT/COSE profile could represent the same semantic content
using CBOR Web Tokens {{RFC8392}} and COSE message signing {{RFC9052}}.
Such a profile would need to define CWT claim-key assignments, COSE
algorithm requirements, deterministic CBOR serialization rules per
{{RFC8949}}, the CWT parent token signing input used for `par_hash`, and
the deterministic encoding of PoP `hta` values. This appendix does not
define a CWT serialization, CWT claim-key mapping, COSE algorithm
profile, or CWT `par_hash` signing input. Those details are deferred to
a companion document.

# Implementation Status (Non-Normative)

RFC Editor Note: Please remove this section and the reference to
{{RFC7942}} before publication.

This section records the status of known implementations of the
protocol defined by this specification at the time of posting of this
Internet-Draft, and is based on a proposal described in {{RFC7942}}.
The description of implementations in this section is intended to
assist the IETF in its decision processes in progressing drafts to
RFCs. Please note that the listing of any individual implementation
here does not imply endorsement by the IETF. Unless noted below, no effort
has been spent to verify the information presented here that was
supplied by IETF contributors. This is not intended as, and must not
be construed to be, a catalog of available implementations or their
features. Readers are advised to note that other implementations may
exist.

The visado entry was added in December 2026. The other implementation
entries were last updated in October 2026.

## Tenuo

Tenuo {{TENUO}} (Rust, Apache-2.0) implements the attenuation model of
this document in its production authorization engine: the Section 4
invariants, the Section 4.5 subsumption relation, chain verification,
and holder-bound proof of possession. The engine encodes tokens in CBOR
with its own signed envelope (Appendix D); a JWS implementation of -02
is in progress. Property-based tests check monotonicity over generated
constraint pairs and derivation sequences, and that normalization and
constraint evaluation are stable across encode/decode round trips.

## Warden

Warden {{WARDEN}} (Go, Apache-2.0), by Igor Kammer Grahl, is an
independent implementation of -01: a library for the token format,
derivation, and chain verification, and an enforcement point for MCP
tool calls.

## Mission-Bound Authorization Reference Architecture

The Mission-Bound Authorization reference architecture {{MISSION-RA}}
(TypeScript) implements AATs as profiled by Mission Offline Attenuation
{{MISSION-ATTENUATION}}. It mints root tokens from an approved Mission's
authority and derives child tokens offline; its verifier checks
capability narrowing, `par_hash` linkage, delegation depth, and audience
and expiry nesting. It binds holder keys with `cnf.jkt` and proves
possession with DPoP {{RFC9449}}, rather than with this document's
`cnf.jwk` and PoP JWT.

## Agent Runtime Controls Profile (ARCP)

The Agent Runtime Controls Profile (ARCP) {{ARCP}}, by Udaykishore
Resu, is an experimental profile of AAT with an MIT-licensed Go
implementation. The profile leaves capability narrowing to the
invariants of Section 4 and defines cumulative runtime controls for
chain-wide budgets, instruction-provenance gating, single-use approval
bound to a leaf token, tool, and argument set, and revocation through
OpenID Shared Signals. The implementation includes an AAT core based on
-01, runtime-control enforcement, and MCP middleware. Its AAT core
supports chain verification, proof of possession, and the `exact`,
`one_of`, `not_one_of`, `range`, and `wildcard` constraint types.

## visado

visado {{VISADO}} (`visado-chain-aat`, Rust, Apache-2.0) is an
independent implementation of the -02 JWS format. The interop report
{{VISADO-INTEROP}} tests commit
`fe10b944a60d81db55f33e1c68d55bfa685488c6` against the 229-vector
-02 suite with SHA-256
`b7a42e9dfdce7fbc1f623670bf060f90e6d6b25f64384cbab1bd79363e82209b`.
All 229 verdicts agree, with no skipped or missing vectors, and all 175
denials fail at the suite's expected step. In the reverse direction,
the vector generator's `verify_chain` agrees on all nine chains minted
by visado; the seven denials fail at the same step. The draft author
re-scored the published results and re-ran the reverse-direction checks,
confirming the report. The harness {{VISADO-HARNESS}} and results
{{VISADO-RESULTS}} are pinned to the tested commit.

These results describe interoperability with this suite, not full
conformance to -02. As documented in the report's discussion, visado's
`max_constraint_nodes` cap rejects some tokens that -02 permits.
Whether to specify such a limit remains an open question for -03.

## Test Vectors

Byte-exact JWS test vectors for Section 8 are published as a
machine-readable suite {{AAT-VECTORS}} and a readable companion with its
generator {{AAT-VECTOR-GEN}}. Expected verdicts come from the
generator's own implementation of Section 8, which shares no code with
the implementations above. Because Section 8 permits some steps to be
reordered, harnesses compare verdicts rather than failing steps.

# Changes from draft-niyikiza-oauth-attenuating-agent-tokens-02

RFC Editor Note: This section is to be removed before publication.

- Added visado to Implementation Status, including its verified -02
  interop results and its constraint-node-limit divergence. This change
  does not alter the protocol requirements.

# Changes from draft-niyikiza-oauth-attenuating-agent-tokens-01

RFC Editor Note: This section is to be removed before publication.

The -02 revision reorganized the specification and made normative changes
that break -01 implementations:

- JWT processing now requires explicit `typ`, uses `Ed25519` rather than
  `EdDSA`, restricts verification-key sources, binds root `iss` to its
  trust anchor, rejects duplicate JSON members, processes `crit`, and
  binds each PoP JWT to the leaf with `aat_hash`.
- Claim, constraint, number, composite, and subsumption validation is
  fully specified; extension registrations receive stricter requirements.
- Optional and unnamed arguments, chain and presentation audiences,
  enforcement-point nonces, and the `aat_chain`/`aat_pop` presentation
  object are defined.
- Root grants must attenuate requests, and issuers verify possession of
  the requested holder key. Cross-boundary derivation uses a new holder
  key, and non-AAT authorization-detail entries carry no derived authority.
- Verdicts that differ from -01: one derived `all` clause may satisfy
  several parent clauses; a PoP `aat_aud` that does not identify the
  enforcement point always denies; MAX_DELEGATION_DEPTH is at least 8;
  NumericDate and depth values have no fraction or exponent; invocation
  arguments and the PoP's `hta` are checked as written, including for
  duplicate member names and number admissibility; `crit` must be a
  non-empty array of understood parameters and `aud` a string or an
  array of strings; every AAT carries exactly one
  `attenuating_agent_token` entry. PoP payloads no longer need to be
  JCS-canonical.
- Sections now follow the token lifecycle, repeated rules are
  consolidated in the verification algorithm, and discovery uses RAR's
  existing metadata.
- IANA: the `aat_hash` claim and the `application/aat+jwt` and
  `application/aat-pop+jwt` media types are added; the `aat_issuer`
  metadata and authorization details type registry requests are
  withdrawn.

Byte-exact JWS vectors covering the verifier changes are published in
the suite described in Appendix E ({{AAT-VECTORS}}).

Review of -01 on the OAuth list is addressed in Section 1.3 (the
comparison with HMAC-chained Macaroons and SPKI/SDSI), Section 9.1.1
(replay of parent and intermediate tokens), and Section 9.4 (no
re-keying on attenuation).

# Acknowledgments
{:numbered="false"}

The author thanks Alan Karp for detailed review and discussion of
capability-system semantics, confused deputy framing, delegation depth,
revocation, and the relationship between AATs and prior capability
systems.

The author thanks Antoine Fressancourt for review and discussion of
cross-domain privacy, transport binding, remote attestation, and
constraint expressiveness.

The author thanks Igor Kammer Grahl, whose independent implementation
of -01 identified that closed-world mode left no way to constrain an
optional argument and that JCS number canonicalization lets distinct
integers collide, and documented several other places where -01
underdetermined behavior.

The author thanks Neil Madden for review of -01 on the OAuth list,
including the comparison with HMAC-chained Macaroons, replay of parent
and intermediate tokens, the absence of re-keying on attenuation, and
the pointer to SPKI/SDSI.
