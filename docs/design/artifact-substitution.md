# Artifact substitution

The goal is to let a locked project use a qualified result without compiling it
on every host. The cache is a transport, not a version selector or an authority
to execute. [Local artifact verification](../artifacts.md) authenticates the
descriptor before consulting the Store and checks the selected recipe, result
manifest and closure. HTTPS substitution reuses those checks and adds digest-keyed
transport for ordinary package results.

## Implemented read protocol

A static HTTPS server and an air-gapped directory should be able to mirror the
same immutable data. No remote cache entry changes a recipe, action, manifest or
object identity. A mirror needs no publisher credentials.

| Lookup | Selector | Verification |
| --- | --- | --- |
| Signed authorization | Exact locked catalog project snapshot | Match the prepared plan's recipe origin and fingerprint; verify the publisher against the host's local policy. Use a descriptor digest pin as well if explicitly configured. |
| Result manifest | Existing manifest SHA-256 from the verified descriptor | Check its digest, canonical format and output mapping. |
| Store object | Existing object SHA-256 from the manifest or verified closure | Check bytes against the digest before making the object available. Apply the existing object and closure budgets. |

The HTTPS paths are `results/sha256/<digest>` and `objects/sha256/<digest>`.
Descriptors and signatures are explicitly provisioned as files; remote metadata
discovery is out of scope. Only the configured cache origin is contacted.
Cache reads do not grant recipe source access, and source grants cannot grant
cache access. Redirects are refused.

The client stages new objects privately with byte and time limits and
cancellation, without holding a global Store barrier over network I/O. It
publishes the result root only after validating the complete closure. A failed
Store admission can leave verified, unrooted objects for collection, but never
an admitted partial result. Publisher authorization is rechecked on subsequent
invocations, including reuse, and a substitute retains imported provenance
without creating a local build receipt.

Under `prefer`, a missing or untrusted remote substitute allows a local build
if one is permitted. Under `require`, fail with a reason and do not build.
Cancellation stops the operation; never interpret it as a cache miss. Preserve
the integrity errors in the existing explicit local bundle and Store paths.
Under `--offline`, skip all remote access and use only locally authorized data.

## Publishing and remaining rollout

1. The core exporter writes digest-keyed files from the same qualification
   pass that emits the descriptor. The protected `srx-pkgs` publication job
   can sign the descriptor, upload the verified files and attach the signed
   metadata to the release without changing its archive or attestations.
   Enable the job only after repinning `srx-pkgs` to a core with this exporter,
   requalifying the matrix and configuring the cache endpoint and credentials.
2. Exercise mirroring and air-gapped verification with a real qualified
   release, independently provisioned trust policy and a fresh Store. Practice
   key rotation and revocation.
3. For large System results, use the existing budgeted chunk identities and
   result admission; do not repackage them as ordinary package blobs.
