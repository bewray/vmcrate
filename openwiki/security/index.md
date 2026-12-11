# Files

- [Mount Admission, Sanitization, and Secret Boundaries](mounts-and-secret-boundaries.md) - Canonicalized host-directory admission, alias validation, secret scanning, and sanitized read-only mounts. Explains hard-denied roots, force and warn behavior, audit events, and why host secret and OAuth stores cannot be mounted.
- [Secrets and OAuth Delivery](secrets-and-oauth.md) - Host-only storage and controlled delivery of VM secrets, plus the OAuth PKCE flow that keeps refresh credentials on the host. Covers safe ingestion, redaction, SCP permissions, expiry, revocation, and cleanup failures.
