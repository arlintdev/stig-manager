# STIG Manager with HashiCorp Vault as the OIDC provider (no Keycloak)

Vault's OIDC provider issues two tokens. The **ID token** is a signed JWT that
carries whatever claims Vault's scope templates add. The **access token** is an
opaque Vault batch token (`hvb.…`) that only Vault can read. Stock STIG Manager
reads everything from the access token, so it cannot use Vault directly.

On this branch, `STIGMAN_CLIENT_BEARER_TOKEN=id_token` makes the web clients
send the ID token to the API instead. The API verifies it the same way it
verifies any token: Vault's signing keys, the issuer from Vault's discovery
document, and the audience, which defaults to `STIGMAN_CLIENT_ID` in this mode
so that ID tokens Vault issues to other applications are refused. The browser
also checks the ID token's nonce against its own sign-in.

`STIGMAN_JWT_ACCESS_VALUE` then blocks anyone whose groups do not include the
STIG Manager group. Such a user gets a 403 and no account is created.

## What to configure in Vault

`setup-vault.mjs` does all of this against a dev Vault. For a real Vault, keep
the provider steps and use your own auth method and groups.

1. **Key**: `identity/oidc/key/stigman`, RS256.
2. **Client**: `identity/oidc/client/stig-manager`, `client_type=public` (PKCE),
   with STIG Manager's redirect URIs: `/`, `/index.html`, `/reauth.html`, and the
   same three under `/client-v2/`. Vault generates the client ID.
3. **Scope template** `stigman`, which puts these claims in the ID token:
   ```
   {
     "preferred_username": {{identity.entity.name}},
     "name": {{identity.entity.metadata.name}},
     "email": {{identity.entity.metadata.email}},
     "iv_groups": {{identity.entity.groups.names}},
     "stigman_scope": "stig-manager"
   }
   ```
   Vault templates cannot vary by group, so every user gets the catch-all
   `stig-manager` scope. Admin-only endpoints still need `elevate=true`, which
   STIG Manager allows only for the admin group, and collection access comes
   from collection grants.
4. **Provider**: `identity/oidc/provider/stigman`, with the client in
   `allowed_client_ids` and `stigman` in `scopes_supported`.
5. **CORS**: the browser calls Vault's discovery and token endpoints directly,
   so `sys/config/cors` must allow STIG Manager's origin. Once CORS is on, Vault
   refuses every unlisted origin, including its own UI, so list Vault's own
   address too, and merge with any existing CORS settings.

Optional second gate: give the client a Vault *assignment* that lists only your
STIG Manager groups instead of `allow_all`. Vault then refuses to issue tokens
to anyone else.

## STIG Manager settings

See `stigman-vault.env`. The ones that matter:

| Variable | Value |
|---|---|
| `STIGMAN_OIDC_PROVIDER`, `STIGMAN_CLIENT_OIDC_PROVIDER` | `https://<vault>/v1/identity/oidc/provider/stigman` |
| `STIGMAN_CLIENT_ID` | the client ID Vault generated |
| `STIGMAN_CLIENT_BEARER_TOKEN` | `id_token` |
| `STIGMAN_CLIENT_EXTRA_SCOPES` | `stigman` (the scope template's name) |
| `STIGMAN_JWT_SCOPE_CLAIM` | `stigman_scope` |
| `STIGMAN_JWT_PRIVILEGES_CLAIM` | `iv_groups` |
| `STIGMAN_JWT_ACCESS_VALUE` | the group allowed to use STIG Manager |
| `STIGMAN_JWT_ADMIN_VALUE` | the admin group |
| `STIGMAN_JWT_CREATE_COLLECTION_VALUE` | the group allowed to create collections |
| `STIGMAN_JWT_ASSERTION_CLAIM` | `iat` (Vault ID tokens have no `jti`) |

## Limits with Vault

- **No refresh tokens.** Vault only supports the authorization code grant.
  When the ID token expires (`id_token_ttl` on the client), STIG Manager asks
  the user to sign in again. While the user is still signed in to Vault, that
  happens without re-entering credentials.
- **No sign-out at Vault.** Vault advertises no end-session endpoint, so STIG
  Manager does not offer "Sign out".
- **No machine-to-machine tokens.** Vault's OIDC provider has no
  client-credentials grant, so scripts cannot get tokens from it the usual way.
- **Usernames come from the template.** If your Vault entity names or aliases
  carry CAC details, so will STIG Manager usernames. The group gate limits who
  can see them.

## Run the test setup

```bash
docker run -d --name stigman-vault -p 8200:8200 -e VAULT_DEV_ROOT_TOKEN_ID=root -e VAULT_DEV_LISTEN_ADDRESS=0.0.0.0:8200 hashicorp/vault:latest
```

```bash
node test/vault/setup-vault.mjs
```

```bash
cd api/source && node --env-file=../../test/vault/stigman-vault.env --env-file=../../test/vault/client-id.env index.js
```

Open http://localhost:54000 and sign in to Vault with method **Userpass** as
`alice` (ordinary user), `ada` (admin) or `oscar` (refused), password
`test-only-pw`. `node test/vault/e2e-vault.mjs` runs the same checks headlessly.
This also needs the MySQL container from `../generic-oidc/README.md`.
