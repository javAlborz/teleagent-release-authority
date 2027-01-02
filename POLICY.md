# Teleagent release policy

Current procedure: versioned protected-main release decisions implement the
required evidence below. Historical candidate identities are dated observations.
They do not establish current Hermes selection or acceptance.

## Repository identities

| Role | Repository | GitHub repository ID | Visibility |
| --- | --- | ---: | --- |
| Application source | `javAlborz/teleagent` | `1205004484` | public |
| Infrastructure source | `javAlborz/homelab-infrastructure` | `1080013406` | private |
| Independent authority | `javAlborz/teleagent-release-authority` | `1383172221` | public |

These IDs were observed from GitHub's repository API on 2026-09-23. A future
verifier must compare them to current authenticated metadata and bind an exact
   workflow path, revision and run identity. A repository name by itself is not
   sufficient. The temporary read-only deploy key in the branch-restricted
   `teleagent-private-source-read` Actions environment permits this authority
   workflow to read the private infrastructure repository. Its sparse checkout
   reduces copied content but the key can read the whole repository. Run
   `35900580601` proved a pinned read-only checkout and five file hashes on a
   public hosted runner without executing source. This does not admit that
   source as a release or authorize a build. Revoke the key and environment
   secret after the reviewed build path no longer needs them.

## Required evidence before signing

1. An owner-selected, machine-verified source and input manifest binds the exact application and
   infrastructure commits, offline material and engine digests, payload source
   closure, base-image manifests, epoch, and build policy revision. Refresh
   time-sensitive scanner data. Record the selected upstream roots and exact
   digests; verify upstream signatures where available and explicitly record
   any digest-pinned origin accepted without an independently verified signature.
2. Two fresh, isolated GitHub-hosted build jobs independently construct the
   same unsigned release from the same admitted inputs. Each job proves its
   namespace, network, cgroup, filesystem, storage quota, process-lifetime and
   cleanup boundaries before acquired code runs. A persistent private runner
   does not count as either independent job.
3. Compare the deterministic image, release manifest, bundle and dependency
   inventories byte for byte or by their exact bound digests. Keep variable
   receipts, logs and measured resource peaks separate from deterministic
   subjects. A mismatched or incomplete comparison refuses signing.
4. A separate signing job on a fresh hosted runner verifies both build
   receipts, accepted source/artifact subjects, repository and workflow
   identities, trusted roots and policy revision. It signs only the compared
   release digest. The application repository cannot approve or sign itself;
   no long-lived signing key is stored on Hermes or a persistent runner.
5. A consuming verifier checks the resulting signature and full identity
   policy before accepting any artifact. Publication or a signed predicate
   alone never authorizes installation. The Hermes shared-host profile,
   recovery controls, state migration, disabled install and attended handset
   acceptance remain separate gates.

## Historical release state, September 24

Protected-main run `36033577203` signed and independently consumed the first
exact release. Before Hermes selection, host integration found that its app
aggregate parsed a version 1 boot gate while the host verifier emits version
3. That artifact is staged but unselected and cannot complete the disabled
installation. The application fix is revision
`fd254f37a3017ad3475449987197706bbdbe7be7`.

The corrected candidate has two fresh, separate hosted voice image builds with
identical complete archives and image blobs, two fresh matching complete
release builds, a matching normalized SBOM, and a fresh zero-finding scan.
The older private offline voice build covered the previous app revision; its
expired pinned database prevented a new private diagnostic before execution.
The current decision relies on the two fresh hosted image and complete release
replicas. It makes no claim that the corrected image was compared to a new
private offline build. Protected-main signing, independent consumption, Hermes
approval pinning, disabled installation and live phone acceptance are still
required. The live phone remains locked until those gates pass.

## Historical candidate selection, September 24

The corrected candidate is application revision
`fd254f37a3017ad3475449987197706bbdbe7be7` and complete bundle
SHA-256 `fcbc477da5fc456e43f89a92192de414436a394833221fbcd03c85d28af23257`.
The authority selects the exact checked-in `apk.json`, `engine.json`,
`indexes.json`, patched source-pair, and `tools.json` input manifests by full
SHA-256. Their canonical selection digest remains
`bb2a08960b9ef3b6279920a083eea4ba1fc45fe7c9a2e5713bbe12028f3caa59`.
The older `trivy.json` is excluded because its database expired. The current
scan is bound separately to run `36041325195`, its exact report and metadata,
and its 2026-09-25 13:23:01 UTC database expiry.

Hosted run `36041611475` compared the two corrected image archives and every
image blob. Run `36041801158` compared the two complete release bundles,
including their bound summaries. The decision source checks exact successful
hosted run IDs, revisions, workflow paths, events and first attempts before
fetching artifacts. A successful diagnostic run does not itself grant release
approval.

For this single-user release, the owner policy selects the digest-pinned
BuildKit asset from the upstream GitHub release and the fresh Trivy database
from its official container repository as roots. Their acquisition manifests
report `signatureVerified=false`; this decision makes transport/origin and
full digest the trust boundary and does not claim upstream signature
verification. The APK indexes and packages have separately verified Alpine
signatures. The corrected bundle still needs the protected-main signer,
independent consuming verifier, and updated Hermes host profile before
installation.

## Solo-owner source governance

The three repositories currently have one collaborator, `javAlborz`. The
authority `main` branch still requires a pull request, applies its protection
to administrators, requires linear history, and forbids force pushes and
deletion. It requires zero approving reviews and does not require approval
of the last push. A second human maintainer is not a prerequisite for a
solo-owner project. This source-governance setting grants no signing or
deployment authority: the two fresh isolated builds, exact comparison,
separate signer and consuming verifier above remain mandatory.


## V84 runtime package and scanner completeness, October 23

The first V84 image and its nominal zero-finding scan are superseded and cannot
be signed by the V84 decision. The scanner warned that vulnerability details for
CVE-2026-107891 were unavailable; musl 1.2.6-r2 was actually affected. A scanner's
success exit alone is insufficient evidence of a complete vulnerability check.

The replacement uses Alpine 3.24 main/x86_64 signed index
`e9f0f0546a3bad03fb189101c837cf96f61ea020213f096536587f572060d225`
and six fixed runtime packages: musl/musl-utils 1.2.6-r3, libcrypto3/libssl3
3.5.9-r0, zlib 1.3.2-r1 and ca-certificates-bundle 20261020-r0. Index and package
RSA signatures were independently checked against the existing Alpine key
`207e4696d3c05f7cb05966aee557307151f1f00217af4143c1bcaf33b8df733f`;
package control checksums and signed data hashes also matched. Preserved public
APK materials are data only, with exact SHA-256/size pins in the V84 manifest.
The image install remains offline, with APK signature checking enabled.

V84 scan verification requires those package versions even with no findings.
It retains and hashes scanner stderr, refuses errors and unreviewed warnings,
and rechecks that log during bundle assembly and protected signing. The known
Alpine lifecycle-list and vendor-severity warnings are separately allowed exact
messages; missing vulnerability details are never allowed. Runtime acceptance
must independently read the running container package inventory. This correction
makes no assertion that a real phone call exploited the library vulnerability.

## V85 request parsing patch, October 27

V85 updates body-parser from 1.20.6 to 1.20.9 in both controller and voice locks
for GHSA-27r3-jxmh-p828. The npm package URL, SHA-512 integrity, SHA-256 and exact
dependency declarations are bound in `inputs/teleagent/body-parser-v85.json`.
This uses the existing digest-pinned upstream-origin policy; no independent npm
signature verification is claimed. Other package versions remain unchanged.

The hosted-only projection verifies archive members, package metadata, the exact
new application lock and the expected prior package before modifying its
disposable dependency tree. It rejects links, traversal, install hooks and
unreviewed dependency contents. Nested debug/ms package bytes remain intact;
the subsequent full inventory check still validates every package version.
The image smoke check and scanner inventory independently require body-parser
1.20.9. All prior scanner warning, freshness, identity, signing and consuming
checks remain enforced. A failed API retrieval may be retried a bounded number
of times; mismatched build identities are never retried or substituted.

Host staging must preserve the existing recovery capacity thresholds. Source
tests, isolated model replays and hosted build evidence do not grant authority
to discard retained artifacts, interrupt the live phone, or record handset
acceptance. Use the coordinated host release and retention procedures.

## V86 groups and security packages, October 31

V86 binds app main `749aed4ff49776a2bafbd686d6198deeef93b20f`, including
personal tmux groups and sampled enrolled-session activity. Placement is
informational and never changes native enrollment, permissions or delivery.
Codex resume-launch association is not proof of its currently displayed thread.

`inputs/teleagent/security-packages-v86.json` fixes qs 6.16.1 for controller
and voice and follow-redirects 1.16.2 for voice. These replace the exact prior
packages in disposable hosted dependency trees. SHA-256, npm SHA-512, package
identity, dependency declarations, original version and current app lock must
all agree. Archive paths, links, lifecycle hooks, unexpected components and
replay refuse. No package scripts or dependency resolution run. The full
dependency inventory, image smoke checks, SBOM and fresh scanner independently
check the resulting package versions. The app CLI lock also pins 1.16.2 but is
not a runtime dependency payload in the release bundle.

V86 explicitly adopts the shared `release-tool.py` / `release_engine.py`
verification and consuming checks with its reviewed `releases/v86.json` record.
The protected signer still independently retrieves and rechecks both complete
bundles, source-run identities and fresh scan; the isolated consumer must first
cryptographically verify the exact protected-main signer, source revision,
OIDC issuer and predicate. The shared consumer alone is not signature evidence.
Image construction and scanner policy remain separately reviewed versioned
sources. V85's original workflows, scripts and signed evidence remain unchanged.

No signing decision authorizes storage expansion, hold release, production
interruption or handset acceptance. Host staging and activation require their
separate reviewed boundaries and current capacity evidence.

## V87 conversational session lookup, November 12

V87 selects checked app main `88d5238d1618b6e1360d4565e6fc1162dfb5f0e5`.
It refreshes enrolled labels and observed tmux group associations for each
decision, without sampling native activity or reading history. Exploratory
name matching never grants delivery authority. Exact-target dispatch checks
remain in the application. Unknown group membership is not inferred.

All twelve package and lockfile identities match the existing V86 source-pair
manifest. V87 reuses those reviewed dependency projections and runtime APK
inputs unchanged. New independent images, complete bundles, fresh scanner
evidence and protected signing/consuming checks are still required. Previous
signed workflows and scripts remain unchanged.

The initial V87 signing run `43229944510` produced a signature, but its
consumer refused before signature verification because that workflow retained
the V86 bundle pin. It is not an accepted release and was never installed.
The corrected consumer pins V87's observed bundle; a new reviewed authority
revision must sign and consume it again. The old run, source commit and signature
remain preserved. Workflow-to-record contract tests now detect this mismatch
before protected signing. No signature or hash check is removed.

## V88 picker status and live enrollment, December 12

The checked application revision is `44eb03346664c192b46125739291bbfd7e21f0f8`.
The original image comparison passed, but scan 48982906340 found seven
high-severity Alpine package findings. This record excludes those images.
The new Alpine 3.24 main index and nine runtime archives were verified against
the existing RSA key, including package signatures, control checksums and data
hashes. The offline installation retains Alpine signature checking. All three
affected Node runtime trees now use the lockfile-verified ws 8.23.2 archive.

The two rebuilt images, software inventories and complete bundles matched.
Scan 48983316422 verified all nine runtime packages and the WebSocket update
with no findings. The protected signer and independent consumer still require
fresh evidence and an exact attestation. The host must independently verify
staging capacity, existing activation and operator boundaries. Handset testing
remains separate.

## V89 voice status and enrollment, December 13

The checked application revision is `feef7721fb80dd1ae6c709188c768779773986f1`.
The application package manifests and lockfiles match the previous release.
V89 reuses the verified Alpine archive set and Node security projections.
Image run 49138611281 and inventory run 49138846926 each produced matching
replicas. Scan 49138846930 reported zero findings across 142 Node packages
and 18 Alpine packages. Bundle run 49139061795 compared two complete
898,406,400-byte archives and their summaries.

The [release record](releases/v89.json) binds these runs and the exact
reviewed inputs. Protected signing, independent consumption, host admission
and attended acceptance remain separate checks.

## V90 voice picker follow-ups, December 14

The checked application revision is `ddb4337b46cce6856c664d9eacdfae072bfe8293`.
The picker refreshes status on follow-up questions and clears its paging
state after an interrupted or failed lookup. Image run 49267714665 and
inventory run 49268158715 each produced matching replicas. Scan 49268158905
reported zero findings across 142 Node packages and 18 Alpine packages.
Bundle run 49268449163 compared two identical 898,406,400-byte archives
and their summaries.

The [release record](releases/v90.json) pins the inputs and bundle for
protected signing and independent verification. Host admission still
requires the local capacity and idle checks.

## V91 call clarity and diagnostics, December 16

The checked application revision is `c7f783565991ca3a1913b2c774139debd4db5d0d`.
It adjusts turn pacing, session suggestions, spoken previews and window
status. It adds aggregate call measurements. The twelve package and lock
files match the V90 inputs.

Image run 49804438771 and inventory run 49804805131 each produced
identical replicas. Scan 49804805148 reported zero findings across
142 Node packages and 18 Alpine packages. Bundle run 49805066474 matched
both 898,437,120-byte archives and their summaries.

The [release record](releases/v91.json) binds those inputs. Protected
signing and independent verification precede host admission. A release
decision alone does not establish call quality on a handset.

## Portable scanner availability

The controller, voice and PBX images retain exact inventory and Trivy
vulnerability and secret checks. Both the application and authority maintain
a separate content-addressed cache of Trivy database snapshots from the
official registry, refreshed on main every six hours. Restored data must
match both digests. A newer download time cannot extend the database lifetime.
The application evidence is informational. The authority runs both selected
scanner files from the verified candidate in the unprivileged evidence job.

Trivy alone requires a database less than 24 hours old with more than
an hour left before its next update. For a short publication outage,
the maximum age is 72 hours after publication and 48 hours after the
published next update, whichever comes first. The verifier reserves at
least an hour inside both limits. It accepts this extension only with a
second independent scan of all three image IDs by Grype 0.124.0 using
one validated v6 database from Anchore. The Linux AMD64 release archive
is pinned by SHA-256 in the measured scan script. Grype checks database
integrity on startup. Its database must have more than an hour left on
a 24-hour lifetime. All reports must be less than two hours old.

The original Trivy timestamps remain in the signed decision. Each raw
role report also binds the Grype output when present, including its
database version, timestamp, target, matches and ignored matches. The
signer and consumers reject missing or mixed coverage, wrong image IDs,
future or stale evidence, and high or critical findings from either
scanner, even if ignored. After the grace period the release stays
blocked until a current Trivy snapshot is available. Signing authority,
independent qualification and host admission are unchanged.
