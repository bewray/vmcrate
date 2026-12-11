# OAuth security review

## Confirmed implementation facts

- OAuth is implemented in `src/oauth.rs` and `src/commands/oauth.rs`; this is not a hypothetical feature. Login uses authorization code plus PKCE S256, a cryptographically random `state`, and a one-shot HTTP callback bound to `127.0.0.1` on an ephemeral port.
- The token request is sent by `curl` over HTTPS (or explicitly permitted local HTTP) with the form body on stdin. The host stores refresh and access tokens below the state directory with mode `0600`. `oauth push` delivers the access token through the secret-file/scp path; refresh tokens remain host-side.
- Provider endpoint validation is applied when reading provider configuration. Before this change, its HTTP exception used string prefixes, so hostnames such as `localhost.attacker.example` and `127.0.0.1.attacker.example` were accepted as loopback HTTP endpoints. A token exchange to such a configured endpoint could send authorization credentials and codes without TLS.

## Findings and fixes

### Medium: loopback HTTP allowlist accepted attacker-controlled hostnames

The previous prefix checks accepted any hostname beginning with the loopback strings. Because the endpoint receives authorization codes, client credentials, and refresh tokens, accepting a non-loopback HTTP host could disclose OAuth credentials in cleartext if such an endpoint value entered configuration.

`validate_endpoint_url` now extracts and validates the authority, rejects empty hosts, user information and malformed ports, and permits HTTP only for the exact hosts `127.0.0.1`, `localhost`, and `[::1]`. Added regression cases cover lookalike attacker domains, userinfo, empty hosts, malformed ports, and IPv6 loopback.

The curl invocation now uses `--globoff` so URL glob syntax cannot expand one configured endpoint into multiple requests. Validation and curl errors no longer print endpoint URLs, which may contain userinfo or sensitive query values. Token expiry parsing rejects negative durations and checked-add overflow. Logout now attempts RFC 7009 revocation for the refresh token (with the token type hint) as well as the access token, and still removes local state if revocation fails.

### Medium: logout discarded a still-valid refresh token without revoking it

Logout previously attempted to revoke only the access token, then removed the local token file. That left any provider-side refresh token valid and inaccessible to the user through this tool. Logout now attempts refresh-token revocation first and access-token revocation as well; either failure is reported while local token deletion proceeds. Provider behavior can still vary, and the CLI’s configured revocation endpoint remains optional.

## Validation

- `rustfmt --edition 2024 src/oauth.rs src/commands/oauth.rs` — passed for the files changed in this review.
- `cargo test oauth::tests:: -- --nocapture` — passed (13 OAuth unit tests, including endpoint, expiry, and refresh-before-access revocation assertions).

## Guidance and limits

The implementation’s PKCE, loopback redirect, and TLS-only remote endpoint model align with [RFC 9700, OAuth 2.0 Security Best Current Practice](https://www.rfc-editor.org/rfc/rfc9700.html) and [RFC 8252, OAuth 2.0 for Native Apps](https://www.rfc-editor.org/rfc/rfc8252.html). Refresh-token revocation follows [RFC 7009, OAuth 2.0 Token Revocation](https://www.rfc-editor.org/rfc/rfc7009.html), which requires support for revoking refresh tokens. The review did not perform a live authorization against an identity provider, test provider-specific behavior, or independently establish host filesystem threat assumptions. HTTP remains permitted for exact loopback hosts to support local development providers.
