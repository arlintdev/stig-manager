# STIG Manager with a generic (non-Keycloak) OIDC provider

STIG Manager's code never calls Keycloak. It discovers any OIDC provider from
`STIGMAN_OIDC_PROVIDER/.well-known/openid-configuration`, checks JWT access
tokens against the provider's JWKS, and runs a PKCE public client in the
browser. Keycloak shows up only in the demo orchestration, the docs, and some
defaults (`realm_access.roles`, `preferred_username`, `/realms/stigman`).

This folder runs STIG Manager against `op.js`, a test provider built on
panva/oidc-provider and configured the way Auth0-style providers work:

- JWT access tokens for an API resource, `aud: stig-manager`
- privileges in a namespaced claim, `https://stigman.example.com/groups`
- IdP group names (`stigman-admins`, `stigman-creators`), not `admin`
- users with no groups at all, refused by `STIGMAN_JWT_ACCESS_VALUE`

## Settings added on this branch

| Variable | Default | Purpose |
|---|---|---|
| `STIGMAN_CLIENT_BEARER_TOKEN` | `access_token` | `id_token` sends the signed ID token to the API, for providers whose access tokens are not JWTs (HashiCorp Vault: see `../vault/README.md`). The required audience then defaults to `STIGMAN_CLIENT_ID` |
| `STIGMAN_JWT_ACCESS_VALUE` | unset (anyone with a valid token) | Group or role values, comma-separated, required to use STIG Manager at all. Admin and create_collection values also count |
| `STIGMAN_JWT_ADMIN_VALUE` | `admin` | Value in the privileges claim that grants admin |
| `STIGMAN_JWT_CREATE_COLLECTION_VALUE` | `create_collection` | Value that grants create_collection |
| `STIGMAN_JWT_ISS_VALUE` | the discovery document's `issuer` | Accepted `iss` values, comma-separated |
| `STIGMAN_JWT_PRIVILEGES_CLAIM` | `realm_access.roles` | Now accepts a quoted segment, e.g. `'"https://stigman.example.com/groups"'` |

Behavior changes:

- With `STIGMAN_JWT_ACCESS_VALUE` set, a token that lacks the access value is
  refused with 403 before any user lookup, so signing in to the IdP no longer
  creates a STIG Manager account. Upstream creates an account for anyone whose
  token passes validation, and every account can list every other user's
  username and email. Set this when the IdP lets in more people than should
  use STIG Manager. Accounts created before it was set stay in the database:
  set them to "unavailable" in User administration.
- The API now checks the `iss` claim. Without that check, a provider that signs
  every tenant's tokens with the same keys (Entra ID) would accept tokens from
  any tenant whenever `STIGMAN_JWT_AUD_VALUE` is unset.
- The privileges claim may be an array, a space- or comma-separated string, or
  missing. Values must match whole: a role called `sysadmin` no longer grants
  admin through a substring match.
- The web client no longer refuses to sign in a user whose token has no
  privileges claim. That user is treated as an ordinary user, unless
  `STIGMAN_JWT_ACCESS_VALUE` is set.

## Run it

```bash
docker run -d --name stigman-oidc-mysql -p 50001:3306 -e MYSQL_ROOT_PASSWORD=rootpw -e MYSQL_DATABASE=stigman -e MYSQL_USER=stigman -e MYSQL_PASSWORD=stigmanpw mysql:8.4
```

```bash
(cd test/generic-oidc && npm install) && node test/generic-oidc/op.js
```

```bash
cd api/source && node --env-file=../../test/generic-oidc/stigman.env index.js
```

Open http://localhost:54000 and sign in as `admin`, `creator`, `user` or
`outsider` (any password). `outsider` is a valid IdP login outside the access
group and is refused. With both running, `node test/generic-oidc/e2e.mjs` signs in all
four users headlessly and checks privileges, the SQL privilege filter, and
enforcement.

The legacy client served from `src` needs `npm ci` in `client/src/js/modules`.
The new client needs `npm run build` in `clientV2`.
