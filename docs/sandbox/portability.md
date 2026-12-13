# Sandbox plan portability

`vmcrate run --plan --json` includes a `portable` section that records the
requested sandbox intent in a backend-neutral form. It carries the agent,
optional kit identity and hash, profile identity and fingerprint, immutable
image digest, policy hash, skill identities and hashes, workspace fingerprint,
and required capabilities. The existing `resolved` and `policy` sections
remain available for compatibility.

These identities and hashes can be compared or carried to another compatible
host. They describe what the plan intends to run and the inputs it pins; they
do not describe secret material. Provider details, when present, are limited
to provider name, kind, and model.

Some parts remain backend-specific: the adapter that creates and controls a
machine, how an image digest is resolved and fetched, and the guest runtime
that executes the agent. The `backend_evidence` field reports the selected
backend and guest for context and is explicitly unverified in a plan.

A plan is not an enforcement proof. It is a read-only description of intended
configuration; it does not establish that a backend honored the request, that
the guest booted the expected image, or that runtime policy was enforced.
Verification requires runtime evidence from the selected backend and guest.

Cloud adapters and moving a run between backends are out of scope. This
contract covers plan export and intent only.
