# Maintaining the release authority

Use `POLICY.md` for trust and signing rules. This guide owns release-tool usage.
Host operations, storage decisions and handset acceptance belong to the private
homelab repository's Teleagent operations runbooks. Do not infer live state here.

## Inspect the portable pilot

The read-only comparison in `scripts/portable-review.py` accepts the three
ZIP files pinned by `scripts/fixtures/portable-trial.json`. Use Python 3.11
or later in a disposable workspace. Keep the original ZIPs intact.

```sh
set -eu
dir=$(mktemp -d)
for key in a b scan; do
  id=$(jq -er --arg key "$key" '.artifacts[$key]' scripts/fixtures/portable-trial.json)
  gh api "repos/javAlborz/teleagent/actions/artifacts/$id/zip" > "$dir/$key.zip"
done
python3 -I -B scripts/portable-review.py "$dir"
```

The script compares the uncompressed bundles byte for byte and validates
both image indexes, layer digests, runtime identities and package inventory
digests against the recorded application scan. It never unpacks or runs
the application. GitHub artifacts expire. A missing input ends the check.
The inventory and scan come from the application workflow. They cannot
establish independent scan freshness, source provenance or build isolation.

The pilot has no release record. Before a production release, apply the
requirements in `POLICY.md` to all three images, offline packages and the
installer, including independent builds and a verifier for the new format.
Do not pass the pilot to the single-voice release workflow or the installer
on an existing host.

## Rebuild the portable pilot

The `Portable offline diagnostics` workflow runs on the
`ops/portable-offline` branch in the authority repository. It has read-only
access and uses the public application tree pinned by the trial record.
Inspect the exact pushed revision and both runner identities in Actions.

Each replica obtains the base image by digest. The acquisition stage uses
the base image's APT tools to verify Ubuntu's signatures and the three
pinned InRelease hashes, then downloads the packages without installing
them. The build reuses the authenticated APT lists. Package scripts see
only loopback and a temporary package cache. A missing package fails the
build. The separate comparison job checks both input lists, the 24 guest
packages and the entire result against the existing application trial.
It scans the exact images on a fresh machine and rejects reported high or
critical findings, detected secrets or a changed image selection.

Save the small `portable-offline-observation` artifact with its run,
commit and ZIP hash before expiry. It records the candidate input hashes
and package inventories. It contains no signature and has no path to a
production installer. These are measurements of the existing pilot.
They do not satisfy the pre-execution quota, isolation, lifetime and cleanup
evidence required for a release build by `POLICY.md`.

## Release records and common code

`releases/vN.json` is the reviewed source of release-specific verification data:
application revision/tree, bundle and manifest hashes, size/counts, image and
SBOM identities, scanner report/check/source hashes, selected input manifests,
scan coverage and complete source-run identities. Repository identity, protected
main, hosted execution and the predicate type are fixed in the engine; a release
record cannot override them. Unknown fields and malformed or conflicting records
are rejected. The signing workflow name is derived from the version.

`scripts/release_engine.py` contains common bundle, input, decision and consumer
checks. `scripts/release-tool.py` provides one entry point. They use only the
Python standard library and the already used `gh` command. V85 is the migration
reference; its original versioned scripts and signed workflow remain unchanged.
The shared engine is available for adoption by a reviewed future workflow. Its
existence does not change an installed release or retroactively sign old evidence.

```bash
python3 -I -B scripts/release-tool.py --release v85 check
python3 -I -B scripts/test_release_engine.py
```

`check` validates local record/input/scanner-source bindings with no network and
reports `releaseApproved=false`, `liveStateInspected=false`. It is not a scan or
an attestation check. Historical records may intentionally refuse against a
later checkout's changed input set; inspect their exact authority revision.
Tests isolate V85's input set so adding a future release does not require
loosening that production guard.

## Common workflow commands

On a disposable hosted authority runner with the normal read-only GitHub token:

```bash
python3 -I -B scripts/release-tool.py --release "$RELEASE" fetch \
  --destination "$RUNNER_TEMP/release-inputs"
python3 -I -B scripts/release-tool.py --release "$RELEASE" verify \
  --bundle-a "$RUNNER_TEMP/release-inputs/bundle-a/teleagent-release.diagnostic.tar" \
  --bundle-b "$RUNNER_TEMP/release-inputs/bundle-b/teleagent-release.diagnostic.tar" \
  --summary-a "$RUNNER_TEMP/release-inputs/bundle-a/summary.json" \
  --summary-b "$RUNNER_TEMP/release-inputs/bundle-b/summary.json" \
  --voice-image "$RUNNER_TEMP/release-inputs/image/teleagent-$RELEASE-voice-image.docker.tar" \
  --scan-report "$RUNNER_TEMP/release-inputs/scan/scan.json" \
  --scan-metadata "$RUNNER_TEMP/release-inputs/scan/db-metadata.json" \
  --scan-check "$RUNNER_TEMP/release-inputs/scan/scan-check.json" \
  --output "$RUNNER_TEMP/decision.json"
```

Set `RELEASE` to one reviewed name such as `v85`; this is not an input for an
arbitrary branch, script or URL. `fetch` requires the hosted authority context,
at least 5 GiB available and a new directory directly under `RUNNER_TEMP`.
Every source run must match its ID, revision, branch, first attempt, repository,
workflow, event and completed-success state. Only failed read-only API transport
is retried, at most three times. Conflicting metadata fails immediately. Partial
downloads are retained and never overwritten or silently retried.

The default decision is diagnostic. A future reviewed signing workflow may add
`--authorize` only in its protected-main signing job. The common engine requires
the exact version-derived workflow, repository ID, hosted context, protected
main, workflow-dispatch event and full authority revision. It also rechecks the
complete independent bundles, selected inputs and fresh scan. Do not replace
those checks with a successful exit from an earlier job.

The consuming job must first run the existing **cryptographic** `gh attestation
verify` command with exact signer/source digests, protected-main ref, hosted
runner restriction, OIDC issuer and predicate type. Then pass that verified JSON
to the common consumer:

```bash
python3 -I -B scripts/release-tool.py --release "$RELEASE" consume \
  --verified "$RUNNER_TEMP/verified-attestation.json" \
  --decision "$RUNNER_TEMP/consumed/decision.json" \
  --bundle "$RUNNER_TEMP/consumed/teleagent-release.tar" \
  --approval "$RUNNER_TEMP/consumed/release-approval.json"
```

`consume` does not perform cryptography or contact GitHub. A JSON object that
resembles verification output is not signature evidence. Keep the separately
isolated signer and consumer jobs, exact artifact handoff and workflow permission
boundaries. No tool here installs software, alters retention or activates services.

## Prove compatibility before adoption

The ordinary PR workflow runs small offline contract tests. They compare V85
policy fields, complete decision/approval encodings and refusal behavior against
the frozen implementation. They cover protected context, changed signed fields,
expiry, scan coverage, source metadata, same-inode replicas, unsafe record files,
scanner source substitution and interrupted downloads. Synthetic attestation
fixtures are explicitly not cryptographic signature tests.

The manually dispatched `Release maintenance validation` workflow additionally
retrieves actual pinned V85 evidence on a hosted runner and runs both verifiers
against the same complete artifacts and the same current time. It requires fresh
scan evidence and keeps only a small comparison receipt for 30 days. It has read
permissions only: no OIDC, attestation write, installation or service credentials.
An expired scan should fail; never freeze the production clock to get a pass.

```bash
gh workflow run release-maintenance-validation.yml \
  --repo javAlborz/teleagent-release-authority --ref main -f release=v85
```

Frozen reference file hashes are in `scripts/fixtures/v85-engine-reference.json`.
Do not rewrite them merely to make a comparison pass. A deliberate semantic
change needs its own reviewed tests and policy decision, not a false equivalence
claim. Preserve historical scripts and manifests referenced by signed releases.

## Prepare the next release

1. Bind the checked app main revision and exact package/lock changes. Measure
   eventual host capacity before downloading or extracting large artifacts.
2. Build two hosted images, compare, scan with fresh complete evidence, compare
   SBOMs, then build and compare both complete bundles. Observe every new hash,
   count and run identity; never globally replace version strings in old scripts.
3. Add the new validated release record. Its workflow and scanner filename are
   version-derived, and the scanner source is independently hash-bound. Validate
   the record locally, including exact selected input files.
4. Prepare the version's workflow using the common fetch/verify/consume commands.
   Image construction, package projections, scanner policy and host authorities
   still need their own review; this migration does not generalize those stages.
5. Run contract tests and hosted diagnostic verification without signing. Review
   source and all evidence, merge, then dispatch the protected signing workflow.
6. Hand off the exact accepted artifact, revisions, checks, scan freshness and
   artifact expiry. Stage only after the matching reviewed host capacity and
   installation gates pass. Record storage/retention completion separately.

Keep preparation remote and small on Hermes: source, manifests and receipts are
enough until staging is admitted. Do not keep another bundle/image download for
each diagnostic run. Never remove archives, extracted releases, runtime images,
session state or incident evidence based on this guide alone.

## Portable Compose and Kubernetes qualification

The Portable KVM qualification workflow runs two independent hosted builds.
Use manual dispatch on main to replay the pinned trial. The trial branch may
also run while preparing a review. All jobs have read-only repository access.
The application, Ubuntu guest, package inventory, source and tool hashes are
fixed for this diagnostic. Check the upstream origin and changes individually
before refreshing a pin. Never update a hash to silence an unexpected mismatch.

Acquisition uses the runner network to retrieve data. Package installation
and application builds run in disposable KVM guests with no network adapter.
Before export each guest uses the application installer to load the bundle
and check Docker's reported identity for all three roles. On fresh Docker 29
installations this covers the containerd manifest descriptor. The classic
Docker image store reports the configuration digest. Preserve both tests.
The host verifies the output digest before parsing it, checks every OCI role,
and packages source blobs directly from Git. Each candidate contains lab.tar,
the installer, the two deployment profiles, and the locked owner broker source.
Dependencies for the optional broker still require a separately trusted
installation on the agent host. No private infrastructure or live state is
included. The two candidate archives and all deterministic receipts must
match byte for byte. The comparison retains the small unsigned-qualification
artifact for 30 days and the two large build artifacts for three days.

Review candidate-summary.json and candidate.json alongside the specific
workflow run, repository identities and source revision. A successful trial
supplies reproducibility evidence only. It has no signer, no permission to
approve a release and no consumer or node admission. The complete requirements
in POLICY.md, including the independent fresh inventory review, still apply.

## First portable decision

The portable decision workflow accepts a single archived qualification.
The signed subject contains the same phone images, operator files, standalone
installer and owner broker source used for both deployment profiles. Its
portable predicate is separate from the existing voice-only decisions.
Do not feed a portable archive to a Hermes voice upgrade operator.

The selected fixture commits to the local review, the private infrastructure
revision and file set, public source tree, build policy, pinned upstream
roots, two isolated jobs, complete archive, source manifest and all three
package inventories. The local review preserves the original failed scan.
No earlier report authorizes signing. Any change to these inputs requires
new review and updated selection. A fresh scanner database is expected.

1. Review the exact fixture and source review hash with the owner. Check
   the private infrastructure file set locally. Keep private repository
   credentials out of the public jobs.
2. Run the evidence job on a PR before merging. It downloads both exact builds
   and the comparison record and verifies the archive without executing it.
3. After merge, dispatch from protected main with the review digest and
   authorization disabled. The read-only scanner uses the pinned script in
   the checked archive on a fresh runner. It checks all raw Trivy reports
   against the reviewed package hashes. Resolve findings without exceptions.
4. Confirm the application PR is merged with the exact selected tree.
   Dispatch anew with the selected review digest and authorization enabled.
   Each signing attempt requires a new run, two unexpired build artifacts,
   the fresh scan and the merged application. Never reuse an earlier attempt.
5. The signing job rechecks the hosted jobs, input subjects and reports on
   its own runner. A third runner checks the Sigstore issuer, signer workflow,
   protected revision, exact file, decision, report freshness and selection.
   Only portable-verified-release has the consumer record. Verify the archive
   and attestation again on receipt and require separate host admission.
   Keep the single-writer, local recovery and handset checks in force.
