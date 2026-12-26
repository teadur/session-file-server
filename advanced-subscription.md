# Advanced subscription uploads

This fork can require a subscription entitlement token for uploads, for
use with the session-desktop advanced-subscription fork. It is disabled by
default; without configuration the server behaves like upstream.

## How it works

- The subscription issuer signs short-lived Ed25519 entitlement tokens:
  `v1.<base64url(canonical-json-claims)>.<base64url(signature)>`.
- Claims include audience (`aud`), scope (`files:advanced-upload`), and
  issued-at/expiry (`iat`/`exp`).
- Clients send the token in the `X-Advanced-Entitlement` header on
  `POST /file` (and the legacy `POST /files`), including inside onion
  requests.
- `POST /file/<id>/extend` also requires a token: longer retention is part
  of the paid tier.
- **Downloads and file info stay free** (`GET /file/<id>`,
  `GET /files/<id>`, `GET /file/<id>/info`), so recipients without a
  subscription can still fetch attachments sent by subscribers.
- `GET /capabilities` advertises `entitlement-v1` plus the audience,
  required scope, and advanced limits when gating is enabled.

Failures return HTTP 403 JSON with a stable `error` reason, for example
`ENTITLEMENT_REQUIRED`, `ENTITLEMENT_EXPIRED`,
`ENTITLEMENT_WRONG_AUDIENCE`, `ENTITLEMENT_SCOPE_MISSING`, or
`ENTITLEMENT_BAD_SIGNATURE`.

## Configuration

Copy `fileserver/config.py.sample` to `fileserver/config.py` and set:

```python
ADVANCED_SUBSCRIPTION_ENABLED = True
ADVANCED_SUBSCRIPTION_AUDIENCE = 'advanced-files-1'
ADVANCED_SUBSCRIPTION_SCOPE = 'files:advanced-upload'
ADVANCED_SUBSCRIPTION_ISSUER_ED_PK = '<64 hex chars: issuer Ed25519 public key>'

# Optional advanced-tier limits (None = normal limits):
ADVANCED_MAX_FILE_SIZE = None      # e.g. 10_000_000
ADVANCED_FILE_EXPIRY = None        # e.g. '12 weeks'
ADVANCED_MAX_FILE_TTL = None       # seconds, e.g. 12 * 7 * 86400
```

- `ADVANCED_SUBSCRIPTION_AUDIENCE` must match the audience in issuer
  tokens and the id the client registry uses for this server.
- Keep the issuer private key off this server; only the public key is
  needed here.
- Practical attachment size is still limited by onion-request transport,
  regardless of `ADVANCED_MAX_FILE_SIZE`. Larger files need a chunked
  transfer protocol in the client, not just a higher server limit.

## Issuing tokens

The session-desktop fork's `advanced-mvp/issuer.mjs` demo issuer produces
compatible tokens. A production deployment should replace it with a
subscription service that issues short-lived per-server tokens and handles
cancellation, refunds, revocation (via short expiry and/or a denylist),
quotas, and abuse.

## Security notes

- Client-side gating is only UX. This server-side check is the enforcement.
- Upload tokens are bearer credentials: the file server has no account
  identity to bind them to. Keep lifetimes short (hours, not months), do
  not log tokens, and rate-limit uploads per token id (`jti`) at the
  issuer/reverse-proxy layer if abuse appears.
- Anyone who knows a file id can download it, as upstream. File ids are
  content-derived/random and attachments are end-to-end encrypted by the
  client; do not treat download URLs as secret beyond that.
