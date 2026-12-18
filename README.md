# Dennis — The Forge of Information Integrity

**Discover what exists. Know what changes. Preserve the evidence.**

[Release 0.9.4.2](https://github.com/crevilla2050/string-audit/releases/tag/v0.9.4.2) · [MIT License](LICENSE) · Python 3.11+ · CLI-first · [Website](https://www.dennis-forge.com/)

Information changes every day. Source code evolves, documents are revised, collections are reorganized, records are corrected, and systems move from one state to another.

But how do we know exactly what changed? What was the original state? What was intended? Can we verify the result, trace its provenance, and recover the information independently of the application that produced it?

**Dennis is an open-source toolkit for information integrity, deterministic change, and verifiable digital artifacts.** It gives people and applications a common language for describing change, preserving information, and verifying evidence.

Dennis began as a tool for finding hardcoded strings and planning internationalization migrations. It has grown into a standalone integrity engine with canonical hashing, generic transformation plans, portable DEX artifacts, scoped state recovery, lineage, cryptographic signatures, trust management, and execution-evidence validation.

Its companion service, **Dennis Forge**, provides an authenticated online repository for publishing and retrieving artifacts. The local CLI remains sovereign: supported offline operations do not require a Forge account, a subscription, or an Internet connection.

> Information deserves more than a filename. Change deserves more than a timestamp.

## Beyond source code

Dennis is built around two complementary pillars:

### Discovery — establish what exists

Inspect supported targets, identify relevant information, and capture an explicit baseline. Discovery is about knowledge before action. The available observations depend on the scanner, plugin, and target being used.

### Controlled change — establish what should happen

Represent proposed operations as reviewable data. Validate the plan, bind it to the relevant context, and compare the intended result with observed evidence. Preserve what is needed to inspect and recover the information later.

This separates three questions that are often conflated:

- **Intent:** What did we propose to change?
- **State:** What information actually exists in the captured scope?
- **Evidence:** What can we verify about the outcome and its provenance?

The same architecture can support very different applications without forcing them to share an execution engine or data model.

## What Dennis can do today

| Capability | What it provides |
| --- | --- |
| Discovery and scope | Project scanning, architecture inspection, configurable file scope, and plugin-based observations. |
| Transformation planning | Explicit, reviewable plans for supported source transformations, internationalization, and helper-code insertion. |
| Generic plans | Versioned declarative operations with preconditions and postconditions, deterministic validation, and machine-readable results. |
| Canonical hashing | SHA-256 over canonical JSON, with versioned profiles including strict RFC 8785 canonicalization. |
| DEX v2 artifacts | Portable packages with an independently verifiable core identity, payload integrity, and scoped file-state inventories where included. |
| Opaque data | Package and recover application bytes without requiring Dennis to understand their internal format. |
| Lineage | Explicit root artifacts and verified parent-bound derivation. |
| Comparison | Git diffs, directory comparison, artifact comparison, and verified scoped-state comparison for supported DEX v2 artifacts. |
| Execution evidence | Validate generic execution evidence against a declared plan; compare supported expected and observed diffs. |
| Inverse proposals | Generate declarative inverse plans for supported operations and identify unresolved or irreversible effects. |
| Signatures and trust | Ed25519 artifact signing, local key approval, strict trust evaluation, and independently pinned trust-root records. |
| Portable trust evidence | Issue and attach supported signed evidence documents and evaluate their trust context. |
| Signature-event history | Authenticated event chains for history-enabled artifacts, with distinct reporting for legacy artifacts and historical completeness. |
| Recovery | Rehydrate supported artifacts into a new destination using verified staged recovery; extract opaque bytes independently. |
| Confidentiality | Encrypt and decrypt DEX artifacts using the XDEX format. |
| Forge integration | Authenticated artifact publication and retrieval, project-related workflows, TOTP enrollment and recovery, and session management. |

**Release boundary:** In 0.9.4.2, `dennis apply` is preview-only. Confirmed file-mutating plans are rejected. Planning, artifact construction, verification, comparison, inverse proposals, and recovery remain available. Recovery is an explicit operation that writes recovered data to a new destination; it is not execution of a transformation plan.

## DEX: information that can travel with its evidence

A DEX is more than a compressed file containing a plan. It provides a portable, versioned representation of digital information and the integrity information associated with it. Different payload contracts serve different purposes.

A scoped transformation artifact may contain a structure like this:

```text
artifact.dex
├── manifest.json
├── payload/
│   ├── plan.json
│   ├── files/
│   └── helpers/
├── meta/
├── signatures/
└── evidence/
```

This is a conceptual layout; actual members depend on the artifact type, scope, and whether signatures or evidence have been added.

DEX v2 binds its core identity to the protected information defined by the artifact's format, including the scoped file-state inventory when present. Scope is explicit: a captured project state is not a claim to contain every file on the system.

An artifact can establish a root baseline or describe a derivation from a verified parent. A descendant retains its relationship to the prior artifact rather than becoming an isolated object with no context.

### Integrity is not the same as trust

Dennis distinguishes:

- **Core identity:** the identity of the protected DEX v2 information.
- **Physical digest:** the SHA-256 of the serialized archive bytes, useful when checking an exact transfer or copy.
- **Signature validity:** whether a cryptographic signature verifies.
- **Signer trust:** whether the signer is accepted under the applicable trust policy.
- **Historical assurance:** what can actually be established about signature-event history, authorization, and completeness.

A valid signature does not automatically make its signer trusted. An authenticated history does not prove that every historical event is known. Legacy artifacts are reported as such rather than being assigned guarantees they cannot establish.

The current Forge Beta retains legacy registry payload hashes for addressing DEX uploads. These identifiers are distinct from the DEX v2 core identity and the physical archive digest.

## Get started

### Install the current release

Dennis 0.9.4.2 is available on [GitHub Releases](https://github.com/crevilla2050/string-audit/releases/tag/v0.9.4.2), with a Python wheel, source distribution, and SHA-256 checksums.

With Python 3.11 or newer and `pipx` installed:

```bash
pipx install https://github.com/crevilla2050/string-audit/releases/download/v0.9.4.2/dennis-0.9.4.2-py3-none-any.whl
dennis --version
dennis --help
```

For development from a source checkout, use a virtual environment and `python -m pip install -e .`.

### Example 1 — preserve information without understanding its format

In a new disposable working directory, create a small file and package its contents as an opaque DEX payload:

```bash
printf 'Information worth preserving.\n' > note.txt

dennis generic pack note.txt note.dex --media-type text/plain --root
dennis generic extract note.dex recovered-note.txt
cmp note.txt recovered-note.txt
```

Dennis preserves the original bytes, records their integrity information, and verifies the artifact before extraction. The recovered file can be compared byte for byte with the original. Extraction does not overwrite an existing destination.

This workflow does not require a translation dictionary, source code, a Forge account, or knowledge of the application's internal format. Opaque payloads are subject to size and format limits of the implemented contract.

### Example 2 — from a software project to a portable artifact

Using the [Hello Dennis example project](https://github.com/crevilla2050/hello-dennis) or a compatible project with a translation dictionary:

```bash
dennis plan . --dict messages_en.json --out plan.json
dennis pack plan.json project.dex
dennis validate-plan project.dex
dennis inspect project.dex
```

Copy the DEX into an independent directory and recover its captured project state. The recovery destination must not already exist:

```bash
dennis rehydrate project.dex --out restored
dennis apply restored/rehydrated-plan.json
```

The final command previews the recovered plan without changing the restored source files. The Linux-based scoped recovery implementation stages and verifies the recovered data before publishing the destination; it does not merge into an existing directory. Other operating systems may not support this recovery path.

## A toolkit for other applications

Not every transformation is a source-code rewrite. Dennis's generic interfaces allow applications to describe their own supported operations and execution evidence while retaining a shared integrity vocabulary.

For example, a program can canonicalize a JSON document independently of superficial formatting:

```bash
dennis generic hash --profile rfc8785-strict-v1 --digest-only record.json
```

The versioned generic interface includes:

| Command | Purpose |
| --- | --- |
| `generic hash` | Canonicalize and hash JSON under an explicit profile. |
| `generic pack` / `generic extract` | Preserve and recover opaque application payloads. |
| `generic validate-plan` | Validate a generic declarative plan. |
| `generic validate-evidence` | Check reported observations and outcomes against a plan. |
| `generic inverse` | Derive a supported inverse proposal from the plan and its execution evidence. |

These commands expose structured, versioned JSON results for scripting and application integration. The generic interface validates the evidence supplied to it; it does not independently observe every external operation or automatically execute the proposed inverse.

Software development remains the primary mature transformation-planning application. Other potential applications include knowledge preservation, research records, document revision, configuration management, and digital collection organization. Domain-specific discovery, permissions, execution and validation belong in the corresponding integrations. Dennis does not claim to be a universal executor or an out-of-the-box solution for every information domain.

## Sign, verify, compare

Once a signing identity has been configured, Dennis can sign an artifact locally and evaluate the result:

```bash
dennis dex sign project.dex
dennis dex verify project.dex
```

Trust is evaluated separately from cryptographic validity. A valid artifact signed with an untrusted key may be rejected under strict policy.

Compare two verified scoped-state artifacts:

```bash
dennis diff before.dex after.dex --scoped-state
```

Explore additional signing, portable evidence and trust-root operations with:

```bash
dennis dex --help
dennis trust-root --help
dennis key --help
```

For workflows requiring confidentiality, the `encrypt` and `decrypt` commands support XDEX. Encryption addresses confidentiality; signature verification and trust evaluation remain separate concerns.

## Dennis Forge — the online repository

**Dennis is the engine. The Forge is the companion service.**

The Forge Beta connects local work to an online artifact repository. Users can authenticate, publish locally validated and trusted DEX artifacts, retrieve permitted artifacts by registry identifier, and organize their work using projects. An artifact upload does not require a project.

### Account security: two-factor authentication

Forge account authentication from the CLI supports time-based one-time passwords (TOTP), enrollment with an authenticator app, resumption of interrupted enrollment, and recovery using a recovery code. TOTP protects online account access; it is not the same mechanism as signing a DEX.

For a verified Forge account that needs authenticator setup:

```bash
dennis totp enroll --server https://dennis-forge.com --email you@example.com
```

For an existing enrolled account:

```bash
dennis login --server https://dennis-forge.com --email you@example.com
```

The CLI prompts for the password and six-digit authenticator code. Sessions are bound to the selected server; credentials are not passed as plaintext command-line arguments. Store enrollment and recovery information privately.

Additional account commands:

| Command | Purpose |
| --- | --- |
| `dennis totp enroll --help` | Start, resume, or reset a pending authenticator enrollment. |
| `dennis totp recover --help` | Replace an authenticator using a recovery code. |
| `dennis logout` | Request remote session revocation and clear local credentials; report if revocation could not be confirmed. |

### Publish and retrieve

After logging in, publish a signed artifact that passes the local validation and trust policy:

```bash
dennis publish project.dex --remote https://dennis-forge.com
```

Use the full registry identifier returned by publication to retrieve it into a directory without an existing destination file:

```bash
dennis pull "$ARTIFACT_ID" --remote https://dennis-forge.com
```

Set `ARTIFACT_ID` to the returned identifier first. The download path verifies the DEX and registry payload hash before placing the file in the destination. Signature trust can then be checked explicitly with `dennis dex verify`.

Forge is optional. A DEX workflow can remain entirely local, and publication is an explicit user action. The online service is in Beta and has its own access policies and release lifecycle.

## CLI reference at a glance

| Operation | Commands |
| --- | --- |
| Discover and plan | `architecture scan`, `plan`, `plan --scan`, `scope` |
| Validate and inspect | `validate`, `validate-plan`, `inspect`, `hash` |
| Package and recover | `pack`, `unpack`, `rehydrate`, `generic pack`, `generic extract` |
| Review and compare | `apply` (preview), `invert`, `diff`, `git-diff`, `diff-directories`, `compare`, `verify-execution` |
| Secure and attest | `keygen`, `key`, `dex sign`, `dex verify`, `dex issue-evidence-v2`, `dex attach-evidence`, `trust-root`, `encrypt`, `decrypt` |
| Online workflow | `login`, `logout`, `totp`, `projects`, `publish`, `pull` |

Use `dennis <command> --help` for exact options, supported inputs and subcommands in the installed release.

## Our engineering philosophy

- **Knowledge before action.** Understand the existing state before deciding how to change it.
- **Explicit over implicit.** A plan is inspectable data, not a hidden sequence of mutations.
- **Determinism over guesswork.** Equivalent supported inputs and conditions should lead to reproducible results.
- **Evidence over assertion.** A claim of success is not a substitute for verifiable information.
- **Local sovereignty.** The CLI is the foundation; connected services complement it rather than becoming mandatory dependencies.
- **Human authority.** Review, approval and destructive decisions must not disappear behind automation.
- **Fail closed.** When a capability cannot be executed safely, make that limitation visible rather than pretending it is supported.

Dennis supports auditability and reproducibility. Its cryptographic and evidence mechanisms do not, by themselves, certify regulatory compliance, establish legal authorship, or guarantee forensic admissibility.

## Explore the Forge

- [Dennis 0.9.4.2 — latest release](https://github.com/crevilla2050/string-audit/releases/tag/v0.9.4.2)
- [Dennis Forge website](https://www.dennis-forge.com/)
- [Forge project repository](https://github.com/crevilla2050/dennis-forge)
- [Hello Dennis — an example project](https://github.com/crevilla2050/hello-dennis)
- [What the Hex Is a DEX? Introducing Deterministic Transformation Artifacts](https://dev.to/crevilla2050/what-the-hex-is-a-dex-introducing-deterministic-transformation-artifacts-397d)
- [The DEX Was Not a Hex: Why Deterministic Artifacts Depend on Deterministic Classification](https://dev.to/crevilla2050/the-dex-was-not-a-hex-why-deterministic-artifacts-depend-on-deterministic-classification-2728)

Ideas, integrations, bug reports and contributions are welcome. See the repository's [issues](https://github.com/crevilla2050/string-audit/issues) to join the discussion.

---

Dennis is built for developers, creators, researchers, archivists, and anyone who believes that information deserves to be understood, preserved and treated with care.

The future of information integrity should not depend on proprietary black boxes or blind faith in an application.

**No hidden mutations. No magic. Just steel.**

Licensed under the MIT License.
