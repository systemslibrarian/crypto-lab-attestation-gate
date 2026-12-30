# Attestation Gate

Browser demo: measured boot into PCRs, a real TPMS_ATTEST quote, and a verifier with reference values — then execute something outside the measured set after the final boot measurement and watch every check pass. It also compares that stable attestation identity with a bounded, executable Direct Anonymous Attestation membership proof, and seals a synthetic secret to a PCR policy the TPM model enforces locally. A boot quote proves what was measured, not what is running — and a sealed secret is released to a machine whose registers match, which is the same limit arriving from the other direction.

**Live demo:** https://systemslibrarian.github.io/crypto-lab-attestation-gate/

---

## What It Is

A working model of remote attestation, built from the actual specifications rather than from an
analogy to them.

**The primitives, exactly.**

| Piece | Standard | What this repo does |
|---|---|---|
| PCR extension | TPM 2.0 Library Part 1, "PCR Operations" | Hand-rolled `PCR_new := H(PCR_old ‖ measurement)` over a hand-rolled SHA-256 (FIPS 180-4), so the exact 64-byte preimage can be shown |
| `TPMS_ATTEST` | TPM 2.0 Library Part 2, `TPMS_ATTEST` / `TPMS_QUOTE_INFO` / `TPML_PCR_SELECTION` | Hand-rolled marshaller with a per-field byte map, plus a strict fail-closed parser |
| Restricted signing | TPM 2.0 Part 1 §8.4.6.1, §22.1.3; Part 3 §15.4, §17.8, §20.5 (Version 185 numbering; the same clauses are 1.83 Part 1 §11.4.6.1, §25.1.3 and Part 3 §15.4, §17.6, §20.2) | `TicketIsSafe()`, the NULL validation ticket, and `TPM_RC_TICKET` on `TPM2_Sign` |
| Quote signature | ECDSA on NIST P-256 (FIPS 186-5 §6; curve per SP 800-186 §3.2.1.3) | `@noble/curves`, deterministic per RFC 6979 so every byte on the page is reproducible |
| Anonymous membership | Camenisch–Drijvers–Lehmann `Pi_DAA+`, full version of IACR ePrint 2016/663 §5.1 | Zero-application-attribute Setup, Join proof, BBS+ credential, randomized Sign/Verify, basename Link, and private-key rogue-list check over BLS12-381 |
| Hash to curve | RFC 9380 | Separate DAA-specific BLS12-381 G1 domain-separation tags for the public generators and basename map |
| Credential activation | TPM 2.0 Part 3 §12.6–12.7; TCG EK Credential Profile | Real ECDH on P-256, real `KDFa`/`KDFe`, real AES-128-CFB, real HMAC-SHA-256 |
| Enhanced authorization | TPM 2.0 Part 3 §5.6, §23.2.3, §23.6, §23.7, §23.11, §23.16 | `TPM2_PolicyPCR`, `TPM2_PolicyOR`, `TPM2_PolicyCommandCode` and `TPM2_PolicyAuthorize`, transcribed from the reference implementation's own hashing order, with `PolicyUpdate` pinned to the published TCG EK Credential Profile `authPolicy` constant |
| Sealed data objects | TPM 2.0 Part 1 §19.4, §19.5, §24.3.3, §24.5.3.2; Part 2 §12.2.4, §12.3.2.4, §12.3.7; Part 3 §12.1, §12.2, §12.7 (Version 185 numbering); 1.83 Part 4 `PrivateToSensitive`, `UnwrapOuter`, `ObjectLoad`, and `CryptValidateKeys` reference code | A `TPM_ALG_KEYEDHASH` `TPMT_PUBLIC`, `unique := H(obfuscate ‖ secret)`, and a private blob built by `KDFa`/AES-128-CFB/outer HMAC over `symIv ‖ encSensitive ‖ Name`; the load model preserves the fixedTPM-parent validation shortcut |
| Attestation architecture | **RFC 9334** — RATS Architecture (Informational, January 2023) | Attester → Evidence → Verifier → Attestation Result → Relying Party, with Endorsements and Reference Values as separate inputs |
| Evidence format | **RFC 9711** — Entity Attestation Token (Standards Track, April 2025) | Unsigned views of the modeled claims, integer-keyed in CBOR and name-keyed in JSON |
| Measurement encoding | **RFC 10013** — EAT Measured Component (Standards Track, July 2026) | The `measured-component` data item, both serializations |
| CBOR | **RFC 8949** | Hand-rolled deterministic encoder (§4.2.1 core deterministic encoding) |

**Standards reviewed 15 November 2026:** ECDSA is cited to
[FIPS 186-5](https://csrc.nist.gov/pubs/fips/186-5/final) (February 2023, §6), which superseded
FIPS 186-4 — [withdrawn 3 February 2024](https://csrc.nist.gov/pubs/fips/186-4/final); the P-256
domain parameters now live in [SP 800-186 §3.2.1.3](https://csrc.nist.gov/pubs/sp/800/186/final).

**The maths, in one paragraph.** During this measured boot each selected register updates by
`PCR ← H(PCR ‖ d)`. Each register records the order of its own extensions. Finding an input
for a specified SHA-256 digest is a preimage problem. Given a particular input, finding a
different one with its digest is a second-preimage problem. The attestation key signs the
hash of the marshalled `TPMS_ATTEST`, which begins with `FF 54 43 47` and contains the
challenge nonce and a composite digest `H(PCR_a ‖ PCR_b ‖ …)` over the selected PCRs in
ascending index order. The unsigned event log supplies the measurement digests and PCR
indices. The verifier replays those extensions and compares the resulting composite
digest with the one in the signed quote. Agreement establishes that the supplied measurement digests reproduce the quoted register values. An event that was never measured can be absent from both the log and the register. A deployment appraiser must identify which sources its policy expects, for example the firmware measurement log, Linux IMA or systemd measurements, and check that evidence against a reference policy. Additional event descriptions outside the measured bytes require separate evidence. [TPMSpy, validation of measured boot systems](https://arxiv.org/abs/2609.05011). The page shows every one of
those steps with its inputs.

The anonymous path uses the same additive/multiplicative translation throughout: the paper's
`g^x h^y` is `x·g + y·h` in the elliptic-curve code. The issuer issues
`A = (e+x)^−1·(g1 + s·h0 + gsk·h1)`. Signing randomizes that credential and proves the three
relations from CDL §5.1; verification separately checks `e(A′, w) = e(A-bar, g2)` and reconstructs
the Fiat–Shamir commitments. Under one basename, `nym = gsk·H1(basename)` is stable and Link can
compare two valid proofs. Across different basenames Link is undefined; unequal pseudonyms in one
run are not, by themselves, a proof that ancillary metadata is unlinkable.

**The security model.** The attester is untrusted; the TPM inside it is trusted to the extent that
its keys never leave it. The verifier is trusted by the relying party. The verifier's trust anchors
are supplied out of band and are never established by Evidence. Nothing here defends against a
compromised verifier, and nothing here defends against physical attack on a TPM.

For the DAA panel, CDL assumes an authenticated Join channel and an issuer admission rule. This
repo verifies the nonce-bound proof of `gsk`; it does not implement unique-TPM admission inside the
DAA module. The existing endorsement-key/credential-activation exhibit models that prerequisite as
an enrollment adapter, not as part of CDL's algebra. The paper's Theorem 1 additionally relies on
DDH, the JOC qSDH assumption, random oracles, static corruptions, online-extractable proofs, and
idealized hybrid functionalities. This browser run does not prove those assumptions and does not
claim UC security.

**Not production cryptography.** This is a teaching demo. It runs entirely in your browser, with no
backend, no network calls and nothing persisted. There is no TPM anywhere near it — a TPM is
hardware, and this page models one in software, so every protection that comes from a key
physically never leaving a chip is described here rather than enforced. That applies most sharply
to the sealed-storage act: the storage parent's `seedValue` is a value in the page's own memory,
and in hardware it never leaves the chip. No command buffer, session HMAC, parameter encryption or
transport is built, so nothing here is wire interoperable even where the structures are byte-exact,
and no `TPM2_*` command is executed or transmitted anywhere.
The BLS12-381 choice is a Type-3 algebraic teaching instantiation, not the paper's benchmark curve,
not a TPM 2.0 or ISO ECDAA wire profile, and not interoperable with hardware commands. Fixture
values are reproducible: proof nonces are secret-keyed with HMAC-SHA-256 and bind the complete
framed context so reusing an external fixture seed does not repeat Schnorr proof randomness. The
JavaScript bigint/group operations remain variable-time and are not side-channel-hardened secret
handling. All fixture seeds ship in the source; “secret” describes the protocol role, not secrecy
enforced against someone inspecting the browser bundle.

## Exhibits

1. **Measured Boot** — step the chain firmware → EV_SEPARATOR → boot loader → kernel command line →
   kernel → initrd, one extension at a time, with the exact 64 bytes hashed shown as two tinted
   halves. Edit any measured value and watch which registers move and which do not. Includes the
   reset-authority table, because "you can never rewind a PCR" is false as a general claim about
   TPMs and true only for PCR 0–15.
2. **Quote & Verify** — the relying party issues a nonce, the attester returns a signed
   `TPMS_ATTEST`, and the verifier appraises it. Every check is shown, passing ones included. Behind
   disclosures: the signed structure, field by field, and unsigned CBOR and JSON views of the
   modeled claims. The verifier compares the in-memory nonce and component digests. The relying
   party uses the appraisal to make its access decision.
3. **The Magic Value** — hand a restricted attestation key a byte-perfect `TPMS_ATTEST` built
   outside the TPM and watch `TPM2_Sign` answer `TPM_RC_TICKET`. Clear one attribute bit and watch
   the same forgery become both signable and verifiable. The verifier-side magic check is shown as
   the backstop it is.
4. **Break It** — change one byte of the boot loader (`PCR_MISMATCH`, with the diverged register and
   the named stage); replay yesterday's genuine quote (`NONCE_STALE`, with a perfect signature); let
   a different machine with identical PCRs answer (`TRUST_ANCHOR_UNKNOWN`).
5. **Time of Use** — a clean boot, a clean quote, a clean appraisal, and then something outside the
   measured set runs. Every register is byte-identical afterwards. Verdict:
   **ATTESTED — AND COMPROMISED.**
6. **Whose Signature** — a stolen attestation key signing statements it wrote itself; a software key
   at a CA that never proved TPM residency, with the relying party checking and then not checking; a
   real `TPM2_MakeCredential` / `TPM2_ActivateCredential` run completed **in software** with a stolen
   endorsement key; and the hostile-trust-anchor fixture that appraises completely clean.
7. **Anonymous Membership** — compare two stable-AK quotes with an empty-`qualifiedSigner`
   DAA-shaped attestation statement; execute issuer Setup, Join proof, credential issuance,
   randomized Sign/Verify and basename Link; then change the credential, issuer epoch, re-Join
   state, and private-key rogue list and recompute acceptance. The existing PCR/runtime limitation
   remains visible: anonymous provenance is not runtime integrity.
8. **Sealed Storage** — seal a synthetic secret to PCRs 0, 4, 8 and 9 under a policy that is an
   OR of the sealed state and an explicitly authorized recovery route. Unseal in the matching
   state; change the firmware and watch `TPM2_PolicyPCR` refuse from the actual composite digest;
   assert the wrong PCR selection; tamper with the public metadata or the ciphertext and watch
   `TPM2_Load` refuse before it decrypts anything; attempt recovery with the wrong authority, the
   wrong purpose, the wrong state and no signature at all; extract the modelled fixedTPM storage
   parent's seed and watch an authenticated replacement blob load (the original secret remains
   hidden); then recover correctly and watch the same `authPolicy` accept a state it was never
   sealed to. The last case releases the secret and
   then compromises the machine, which is a statement about what was already handed over rather
   than about the policy.
9. **Challenge** — write a Python program that predicts which quotes are accepted and which secrets
   are released.

## Challenge: What Gets Through?

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-attestation-gate/#challenge) lets students write and run Python in the page. It has one exercise, at advanced level.

| The program receives | It must return |
| --- | --- |
| eight machines, each with its changed parts, the registers that the quote covers, the quote and log that it sends, and the states to which its secret is bound | a list of eight texts: `"both"`, `"quote only"`, `"secret only"` or `"neither"` |

A game is won only when all answers agree with the lab. The lab computes no outcome before it has the answers. It then boots every machine, lets the verifier of this page appraise the quote, and runs the page's sealed-storage model.

| Program | Predicted wins | Why |
| --- | --- | --- |
| The worked solution | every game | It keeps two questions apart: what the quote covers, and in which state the secret was sealed or approved. |
| The starter, which answers `"neither"` for everything | none | In every game each of the four answers is right for exactly two machines. |
| A program that takes the reference state as the sealed state | none | In every game some secret was sealed to another state. |
| The best guess without the facts | 1 in 2,520 | The answers are drawn first, and the 2,520 possible lists are equally likely. |

The page counts wins over 10 to 20 fresh games and shows the success rate with a 95% interval. An exception, a wrong return type or a timeout stops the run as an error and is never counted as a win. Break It, Time of Use and Sealed Storage show one case at a time. The game mixes them, so that the verifier and the TPM judge the same machine.

The rules of the game are in `src/challenge/what-gets-through.ts`. Python runs in the browser with Pyodide, which is served from this site and is loaded only after the first run.

**Python kit.** The panel links to `attestation-gate-python-kit.zip`, which plays the same game on your own computer. It needs Python 3.10 or newer and nothing else. Its source is in [`python/`](python/), with its own [README](python/README.md).

## When to Use It

Use remote attestation when a relying party must make a decision about a machine it does not
administer, and the machine's own assertions about itself are worthless. Network access control,
confidential computing, fleet compliance, and key release conditional on platform state are all real
and load-bearing uses.

**Do NOT use a static measured-boot quote as evidence that a machine is currently safe to talk to.**
It is evidence about a set of measurements at the time they were taken. Exhibit 5 is a complete,
honest, passing attestation of a compromised machine. If runtime state matters, you need runtime
measurement (Linux IMA extends PCR 10 for the lifetime of the system), and you need to quote the
register it uses.

Two more do-nots, both of which have real CVEs behind them: do not treat the `TPM_GENERATED_VALUE`
prefix as an authenticity marker a verifier can rely on, and do not accept an attestation key
without checking that a CA proved its TPM residency.

Use DAA-style membership when a verifier needs proof that an issuer approved a platform but does
not need one universal attestation-key identifier. Choose basenames deliberately: reuse gives the
verifier linkability inside that scope, while a fresh one-use basename avoids that deliberate
pseudonym reuse. Do not describe different-basename pseudonyms as universally unlinkable, and do
not claim this browser adaptation is a TPM deployment profile.

## Live Demo

https://systemslibrarian.github.io/crypto-lab-attestation-gate/

Step the boot chain and edit a measured value to see one register move. Open the byte map in
Quote & Verify and read a real `TPMS_ATTEST` field by field. Then go to Time of Use, press the
button, and read the check rows.

## What Can Go Wrong

**The measurement is a scope, not a guarantee.** A quote says nothing whatever about a PCR whose
selection bit is clear, and nothing about anything that was never measured into a PCR at all.
Exhibit 5 is that failure, performed. The correct mitigation is to widen the measured set (runtime
measurement) and to state the scope of what a given quote covers, not to describe attestation as
proving more than it does.

**The trust anchors are an input.** Evidence never establishes who to trust. A quote signed under an
attacker-controlled CA verifies completely clean, and there is nothing in the bytes that could
reveal it. Whatever process puts a CA into a verifier's trusted list is the real strength of the
system. Exhibit 6's last branch is the fixture.

**Key extraction removes the only real defence against quote forgery.** The `TPM_GENERATED_VALUE`
rule is enforced by the TPM refusing to sign, not by anything a verifier inspects. Once the
attestation key's private half is outside the TPM, plain ECDSA has no opinion about what it is
signing. This is what `fixedTPM` is for.

**A verifier-side magic check is a backstop, not the mechanism.** `tpm2_checkquote` stopped comparing
the magic field in 4.1-rc0 and was not fixed until 5.5.1 / 5.6.1 / 5.7 (CVE-2024-29038); its sibling
CVE-2024-29039 is the same shape, with the `TPML_PCR_SELECTION` in a supplied PCR file never compared
against the one inside the signed structure. Both are checks a verifier must perform because nothing
about the bytes performs them for it.

**An uncertified attestation key produces no error at all.** There is no TPM response code and no
protocol signal for "nobody proved this key is in a TPM". TCG has to phrase the countermeasure as a
normative MUST on the relying party — check for the `tcg-cap-verifiedTPMRestricted` policy OID
2.23.133.11.1.3 — precisely because the absence is silent. CVE-2021-3406 is that check missing in
production: a registrar's omissions invalidated the chain of trust from the endorsement certificate
to every agent attestation.

**The endorsement key is not the attestation key.** The EK cannot sign quotes — the standard
templates have `sign` CLEAR, and asking returns `TPM_RC_KEY`. But an attacker holding the EK private
key can complete a CA's credential-activation challenge in software and have a hostile key certified
as TPM-resident. Same end state, different mechanism.

**A replayed quote is a genuine quote.** Signatures do not expire. Freshness comes from the relying
party's nonce inside the signed bytes, and from nowhere else.

**A sealed secret is released, and then it is somewhere else.** Sealing enforces a condition at
the moment of release and has no further say. Exhibit 8's last case passes every TPM check,
returns `TPM_RC_SUCCESS`, and is then read out of the platform's memory by something running in
the state the policy approved. The policy was satisfied, not defeated; what is exposed is the
material already released, and the sealed object on disk is unchanged and still requires the
policy.

**A PCR policy is brittle, and the cure has a cost the specification states.** TPM 2.0 Part 1
§16.7.11 names the problem — a firmware update changes the PCRs and the sealed value becomes
unrecoverable — and gives `TPM2_PolicyAuthorize` as the answer. That command resets `policyDigest`
and replaces it with a digest over the AUTHORITY'S NAME and a purpose string, so the recovery
branch says "a state this authority approved" rather than "this state". The authority's signature
is then the entire security of that branch. Exhibit 8 shows both halves: four cases fail the
recovery route (wrong key, wrong purpose, wrong state, no signature) and one succeeds.
The bounded browser model retains only the owner hierarchy proof and therefore rejects tickets
that name any other hierarchy; a real TPM selects the proof named by the ticket inside the TPM.

**A policy over PCRs is not secure boot, rollback prevention, or anti-hammering.** Nothing in a
PCR policy verifies a signature on firmware; nothing stops an old sealed blob being paired with an
old measured state unless a second assertion such as `TPM2_PolicyNV` says so; and a `noDA` object
has no lockout at all. Exhibit 8 states all three as non-claims rather than leaving them to be
inferred.

**`fixedTPM` is a confinement premise, not an extra MAC.** The TPM reference `ObjectLoad` path
skips `CryptValidateKeys` for a child under a `fixedTPM` parent because it assumes that this TPM
created the blob or validated it during import. If the storage parent's protection seed is
extracted, an attacker can make the outer HMAC for a substitute sensitive area; the fixed-parent
load accepts it. Exhibit 8 executes that consequence and distinguishes it from the non-fixed-parent
path, where the same public/sensitive mismatch returns `TPM_RC_BINDING`. The original sealed value
is not disclosed by this substitution, but the integrity of what a valid policy releases is lost.

**DAA revocation is not one generic feature.** This lesson implements CDL's private-key rogue-list
check only. It can revoke a platform after its `gsk` is known; an unrelated listed secret must not
reject it. Publishing `gsk` also lets verifiers calculate that revoked platform's pseudonym for
every known basename, sacrificing its privacy. This is not credential-serial revocation, and the
optional signature-revocation construction is deliberately out of scope.

**Issuer rotation is trust policy, not retroactive erasure.** An epoch-1 credential fails when
checked under the epoch-2 key, but remains valid wherever the epoch-1 key is still trusted. A member
must re-Join to obtain an epoch-2 credential.

## DAA Sources and Exact Scope

- [Camenisch, Drijvers, and Lehmann, full version, IACR ePrint 2016/663](https://eprint.iacr.org/2016/663.pdf),
  especially §§4–6 and the construction in §5.1. The lab specializes it to zero application
  attributes while retaining the `h1/gsk` platform-secret term.
- [RFC 9380](https://www.rfc-editor.org/rfc/rfc9380.html), especially §§2.2.3, 2.2.5, 3.1, and
  8.8.1, for hash-to-curve and domain separation.
- Wesemeyer, Newton, Treharne, Chen, Sasse, and Whitefield,
  ["Formal Analysis and Implementation of a TPM 2.0-based Direct Anonymous Attestation Scheme"](https://ethz.ch/content/dam/ethz/special-interest/infk/inst-infsec/information-security-group-dam/research/publications/pub2020/eccdaaimp-asiaccs20.pdf),
  Appendix A.2 and §§3.5–3.7, for the TPM-facing empty-`qualifiedSigner`, Quote integration, and
  EK-bound Join context. It informs the adapter and statement shape; it is not mixed into the CDL
  cryptographic core.

Omitted features are explicit: `bsn = bottom`, application attributes, signature-based revocation,
TPM command execution, hardware confinement, UC security, and post-quantum security.

## Real-World Usage

TPM-based measured boot and attestation are deployed at scale. Windows uses PCR-bound sealing for
BitLocker and reports measured-boot state through Device Health Attestation. Linux fleets use
[Keylime](https://keylime.dev/) for continuous attestation, and `tpm2-tools` for the underlying
operations. Cloud providers expose vTPM attestation for confidential VMs. The IETF RATS working
group standardised the roles and the evidence formats used here. Every failure code in this demo
carries the name a real implementation would give the same condition.

## How to Run Locally

```
npm install
npm run dev          # vite dev server
npm test             # the unit and known-answer suites
npm run build        # typecheck, then a production build
npm run test:a11y    # the axe WCAG 2.1 A/AA gate against the built site
npm run test:e2e     # the claims suite
npm run mutations    # named DAA and sealed-storage source mutations; baseline must pass first
```

Playwright needs a browser once: `npx playwright install chromium`.

## Build & Verify

Standard primitive implementations are pinned to published vectors where those vectors apply. The
custom BLS12-381 DAA adaptation is pinned to deterministic regression vectors and independently
checked protocol equations.

| Suite | What it checks |
|---|---|
| `src/core/sha256.test.ts` | FIPS 180-4 vectors, plus agreement with `@noble/hashes` on every length across four block boundaries and on a 1 MiB message |
| `src/core/hmac.test.ts` | RFC 4231 HMAC-SHA-256 test cases |
| `src/core/cbor.test.ts` | RFC 8949 Appendix A, the specification's own encoding table |
| `src/tpm/marshal.test.ts` | A **real captured `tpm2_quote` blob**, parsed field by field and re-marshalled to the identical 116 bytes; its `pcrDigest` recomputed from the ten published PCR values; a **real Windows Hello `TPM_ST_ATTEST_CERTIFY`** header; the spec's own `pcrSelect` bitmap examples |
| `src/tpm/key.test.ts` | RFC 6979 §A.2.5 ECDSA P-256 vectors; the EK template's `authPolicy` derived from scratch and compared to the published constant; the restricted-signing rule in both directions |
| `src/tpm/credential.test.ts` | NIST SP 800-38A CFB128-AES128 vectors; KDFa and KDFe re-derived by hand; the full activation path, including the software one |
| `src/eat/measured-component.test.ts` | RFC 10013's own worked examples, including the base64url strings the RFC prints in Figure 4 |
| `src/boot/stages.test.ts` | The published EV_SEPARATOR digest constants |
| `src/rats/verify.test.ts` | Every failure path, the two negative-claim fixtures, and the failure-code table |
| `src/daa/protocol.test.ts` | CDL equations, Join/credential/signature negatives, canonical points/scalars, basename Link, rogue-list semantics, issuer rotation, deterministic vectors, and proof-randomness/credential-interpolation extraction regressions |
| `src/daa/attestation.test.ts` | Empty anonymous `qualifiedSigner`, byte-level statement vector, PCR/nonce binding, and credential/issuer/revocation lesson outcomes |
| `src/tpm/policy.test.ts` | The published TCG EK Credential Profile `authPolicy` re-derived from scratch through `policyUpdate`; Part 2's own worked response-code composition (`0x080 + 0x004 + 0x140 = 0x1c4`); both published `pcrSelect` bitmap examples inside a full `TPML_PCR_SELECTION`; every policy equation recomputed by a second implementation using `@noble/hashes`; every refusal path of `TPM2_PolicyPCR`, `TPM2_PolicyOR`, `TPM2_PolicyCommandCode`, `TPM2_PolicyAuthorize` and the Part 3 §5.6 authorization checks |
| `src/tpm/seal.test.ts` | The sealed `TPMT_PUBLIC` tiled field by field and its Name re-derived; `unique := H(obfuscate ‖ secret)` and the bare-digest version it is not; `KDFa` STORAGE/INTEGRITY re-derived independently; the sensitive area recovered with `@noble/ciphers` rather than this module's wrapping; fixedTPM-parent validation skipping compared with the non-fixed-parent `TPM_RC_BINDING` path; unsupported `nameAlg` returned as `TPM_RC_HASH` rather than an exception; and the remaining response-code paths reached by their own causes |
| `src/acts/sealing.test.ts` | All fifteen named scenarios run to a verdict; the eight required controls asserted as outcomes; the policy proven to bind the selection, the expected digest, the authority and the purpose; branch B proven independent of the state; and every response code the scenarios emit proven to have a row in the act's own reference table |
| `e2e/claims.spec.ts` | Does the page tell the truth — every printed extension re-derived with OpenSSL's SHA-256, the byte map tiled against the blob it describes, each failure path naming its actual cause, DAA statement hash and pairing recomputed independently, verdict retirement, the NEG-1 / THREAT-1 fixtures, and every policy-digest hash stage on the sealed-storage page re-derived with OpenSSL including both halves of the two-hash `PolicyUpdate` |
| `e2e/a11y.spec.ts` | Zero axe WCAG 2.1 A/AA violations across every driven state, at desktop and 380px, with arithmetic contrast and non-text contrast oracles axe does not have |

The Challenge adds:

- 11 unit tests: scenarios worked out by hand and run with the lab's own code, the win and lose check, fresh scenarios, and every refused answer.
- 16 tests of the Python kit, which run with `npm test` and need only Python 3.10 or newer.
- 14 browser tests that run real Python in the page, with an axe check of the finished panel at three widths.
- `npm run test:challenge-mutations`, which makes 5 deliberate mistakes in the rules, one at a time, and requires a named test to fail for each. The record is `mutation-evidence-challenge.json`.

The GitHub Pages deploy runs all of it except `npm run test:challenge-mutations`, and is blocked if any of it fails.

## Performance

Everything runs synchronously in the main thread. The original measured-boot, quote, and appraisal
path remains small. The lazily rendered DAA panel adds several BLS12-381 pairings and is a bounded
teaching transcript, not a throughput or hardware-performance benchmark. It runs only when the
Anonymous Membership tab is first opened; no timing result is presented as a security claim.

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Remote attestation architecture.** H. Birkholz, D. Thaler, M. Richardson, N. Smith, W. Pan. Remote ATtestation procedureS (RATS) Architecture. RFC 9334, 2023. [doi:10.17487/RFC9334](https://doi.org/10.17487/RFC9334). The architecture and terminology reference for attester, verifier and relying party roles.
- **PCR reset attack on measured boot.** S. Han, W. Shin, J.-H. Park, H. Kim. A Bad Dream: Subverting Trusted Platform Module While You Are Sleeping. 27th USENIX Security Symposium, pp. 1229–1246, 2018. [USENIX Security 2018 paper (PDF)](https://www.usenix.org/system/files/conference/usenixsecurity18/sec18-han.pdf). Reports two TPM power-management attacks, one through a design flaw in the TPM 2.0 static root of trust for measurement and one through an implementation flaw in tboot, that let an adversary reset and forge the platform configuration registers: the boot registers that Exhibit 1’s reset-authority table says only a TPM Reset restarts, and the values a quote in Exhibits 2 and 4 vouches for.
- **Time-of-check, time-of-use gap in remote attestation.** I. De Oliveira Nunes, S. Jakkamsetti, N. Rattanavipanon, G. Tsudik. On the TOCTOU Problem in Remote Attestation. ACM SIGSAC Conference on Computer and Communications Security (CCS), pp. 2921–2936, 2021. [doi:10.1145/3460120.3484532](https://doi.org/10.1145/3460120.3484532). Explains why attestation that checks a device’s software only when the check runs says nothing about the time before or between checks, so malware that erases itself in time goes undetected, and proposes RATA to close that gap on low-end embedded devices: the same gap Exhibit 5 shows for a boot-time TPM quote.
- **Timing attack that extracts TPM signing keys.** D. Moghimi, B. Sunar, T. Eisenbarth, N. Heninger. TPM-FAIL: TPM meets Timing and Lattice Attacks. arXiv:1911.05673, 2019; published at the 29th USENIX Security Symposium, 2020. [doi:10.48550/arxiv.1911.05673](https://doi.org/10.48550/arxiv.1911.05673). Finds secret-dependent timing in elliptic-curve signing on Intel’s firmware TPM and on a Common Criteria certified hardware TPM, then recovers 256-bit ECDSA and ECSchnorr private keys with lattice techniques: elliptic-curve signing keys taken out of real TPMs, the kind of extraction that leaves an attacker holding a stolen attestation key, as in Exhibit 6.
- **Original Direct Anonymous Attestation paper.** E. Brickell, J. Camenisch, L. Chen. Direct Anonymous Attestation. ACM Conference on Computer and Communications Security (CCS), pp. 132–145, 2004. [doi:10.1145/1030083.1030103](https://doi.org/10.1145/1030083.1030103). The scheme the Trusted Computing Group adopted so a TPM can attest without being identified: a group signature that cannot be opened, pseudonyms that decide when two signatures link, and detection of signatures made with extracted keys once those keys are published. Exhibit 7 runs a later pairing-based scheme with the same basename linking and rogue-list check.
- **Digital signature standard.** National Institute of Standards and Technology (US). Digital Signature Standard (DSS). FIPS 186-5, 2023. [doi:10.6028/NIST.FIPS.186-5](https://doi.org/10.6028/NIST.FIPS.186-5). The signature standard for the ECDSA component described by the lab.
- **SHA-256 hash function.** National Institute of Standards and Technology (US). Secure Hash Standard (SHS). FIPS 180-4, NIST, 2015. [doi:10.6028/NIST.FIPS.180-4](https://doi.org/10.6028/NIST.FIPS.180-4). The hash specification for measured-data digests.
- **Reproducible ECDSA signing.** T. Pornin. Deterministic Usage of the Digital Signature Algorithm (DSA) and Elliptic Curve Digital Signature Algorithm (ECDSA). RFC 6979, RFC Editor, 2013. [doi:10.17487/RFC6979](https://doi.org/10.17487/RFC6979). The deterministic ECDSA procedure used to make the quote-signature bytes reproducible. Read it alongside FIPS 186-5 and the lab’s explicit TPM model; repeatable signatures do not establish hardware-backed key protection.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Context Ward](https://systemslibrarian.github.io/crypto-lab-context-ward/)
- [Signed Bytes](https://systemslibrarian.github.io/crypto-lab-signed-bytes/)
- [Chain of Trust](https://systemslibrarian.github.io/crypto-lab-chain-of-trust/)
- [Model Breach](https://systemslibrarian.github.io/crypto-lab-model-breach/)
- [Merkle Vault](https://systemslibrarian.github.io/crypto-lab-merkle-vault/)

<!-- END GENERATED RELATED DEMOS -->

---

*One of the browser demos in the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
