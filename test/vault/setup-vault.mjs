// Configure HashiCorp Vault's OIDC provider for STIG Manager, with no Keycloak.
//
// STIG Manager runs with STIGMAN_CLIENT_BEARER_TOKEN=id_token, because Vault's
// access tokens are opaque Vault tokens. Everything STIG Manager reads comes
// from the ID token, filled in by the "stigman" scope template below.
//
// Usage: VAULT_ADDR=http://localhost:8200 VAULT_TOKEN=root node test/vault/setup-vault.mjs
// Writes test/vault/client-id.env with the client ID Vault generates.
//
// For a real Vault, keep the provider, key, client, scope and CORS steps and
// replace the test users and groups with your own groups (e.g. iv_groups).

import fs from 'node:fs'

const VAULT = process.env.VAULT_ADDR || 'http://localhost:8200'
const TOKEN = process.env.VAULT_TOKEN || 'root'
const STIGMAN = process.env.STIGMAN_ORIGIN || 'http://localhost:54000'
const PROVIDER = 'stigman'

async function api(method, path, body, token = TOKEN) {
  const res = await fetch(`${VAULT}/v1/${path}`, {
    method,
    headers: { 'X-Vault-Token': token, 'content-type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined,
  })
  const text = await res.text()
  if (!res.ok) throw new Error(`${method} ${path}: ${res.status} ${text}`)
  return text ? JSON.parse(text) : null
}

// --- Test identities (replace with your own auth method and groups) --------
// ada: admin. alice: ordinary user. oscar: can log in to Vault, but is in no
// STIG Manager group, so STIG Manager must refuse him.
const users = {
  ada: { name: 'Ada Admin', groups: ['stigman-admins', 'stigman-creators'] },
  alice: { name: 'Alice User', groups: ['stigman-users'] },
  oscar: { name: 'Oscar Outsider', groups: [] },
}
await api('POST', 'sys/auth/userpass', { type: 'userpass' }).catch(e => { if (!/already in use/.test(e.message)) throw e })
const accessor = (await api('GET', 'sys/auth'))['userpass/'].accessor
const groupMembers = {}
for (const [username, u] of Object.entries(users)) {
  await api('POST', `auth/userpass/users/${username}`, { password: 'test-only-pw' })
  const entity = await api('POST', `identity/entity/name/${username}`, { metadata: { name: u.name, email: `${username}@example.com` } })
  const entityId = entity?.data?.id ?? (await api('GET', `identity/entity/name/${username}`)).data.id
  await api('POST', 'identity/entity-alias', { name: username, canonical_id: entityId, mount_accessor: accessor }).catch(() => {})
  for (const g of u.groups) (groupMembers[g] ??= []).push(entityId)
}
for (const [name, ids] of Object.entries(groupMembers)) {
  await api('POST', `identity/group/name/${name}`, { member_entity_ids: ids })
}

// --- OIDC provider ----------------------------------------------------------
await api('POST', `identity/oidc/key/${PROVIDER}`, { algorithm: 'RS256', allowed_client_ids: '*', rotation_period: '24h', verification_ttl: '24h' })

const redirectUris = ['/', '/index.html', '/reauth.html', '/client-v2/', '/client-v2/index.html', '/client-v2/reauth.html'].map(p => STIGMAN + p)
// "allow_all" lets any Vault identity request a token, so STIG Manager's own
// group check (STIGMAN_JWT_ACCESS_VALUE) is what keeps oscar out. A Vault
// assignment limited to your STIG Manager groups would add a second gate.
await api('POST', 'identity/oidc/client/stig-manager', {
  client_type: 'public',
  key: PROVIDER,
  assignments: ['allow_all'],
  redirect_uris: redirectUris,
  id_token_ttl: '15m',
  access_token_ttl: '15m',
})
const clientId = (await api('GET', 'identity/oidc/client/stig-manager')).data.client_id

// Claims STIG Manager reads from the ID token. Vault templates cannot vary by
// group, so every user gets the catch-all "stig-manager" scope. That is safe:
// every admin-only endpoint also requires elevate=true, which STIG Manager
// allows only for holders of the admin value, and collection access comes from
// collection grants.
const template = `{
  "preferred_username": {{identity.entity.name}},
  "name": {{identity.entity.metadata.name}},
  "email": {{identity.entity.metadata.email}},
  "iv_groups": {{identity.entity.groups.names}},
  "stigman_scope": "stig-manager"
}`
await api('POST', `identity/oidc/scope/${PROVIDER}`, { template: Buffer.from(template).toString('base64'), description: 'STIG Manager claims' })

await api('POST', `identity/oidc/provider/${PROVIDER}`, {
  issuer: VAULT,
  allowed_client_ids: [clientId],
  scopes_supported: [PROVIDER],
})

// The browser calls Vault's discovery and token endpoints directly. Once CORS is
// on, Vault refuses every origin not listed, its own UI included, so list both.
// If Vault already has a CORS config, merge these in rather than replace it.
await api('POST', 'sys/config/cors', { enabled: true, allowed_origins: [STIGMAN, new URL(VAULT).origin] })

const out = new URL('./client-id.env', import.meta.url)
fs.writeFileSync(out, `# Written by setup-vault.mjs: the client ID Vault generated\nSTIGMAN_CLIENT_ID=${clientId}\n`)
console.log(`provider: ${VAULT}/v1/identity/oidc/provider/${PROVIDER}`)
console.log(`client id: ${clientId} (written to ${out.pathname})`)
