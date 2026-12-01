// End-to-end check of STIG Manager against HashiCorp Vault's OIDC provider,
// in ID-token mode. Run setup-vault.mjs first, and the API with
// stigman-vault.env + client-id.env. Signs in through Vault's API the way the
// Vault UI does, then calls STIG Manager with what Vault issued.
// Usage: node test/vault/e2e-vault.mjs
import crypto from 'node:crypto'
import fs from 'node:fs'

const VAULT = process.env.VAULT_ADDR || 'http://localhost:8200'
const ROOT = process.env.VAULT_TOKEN || 'root'
const API = 'http://localhost:54000/api'
const REDIRECT = 'http://localhost:54000/'
const clientId = fs.readFileSync(new URL('./client-id.env', import.meta.url), 'utf8').match(/STIGMAN_CLIENT_ID=(\S+)/)[1]

async function vault(method, path, body, token = ROOT) {
  const res = await fetch(`${VAULT}/v1/${path}`, { method, headers: { 'X-Vault-Token': token, 'content-type': 'application/json' }, body: body ? JSON.stringify(body) : undefined })
  const text = await res.text()
  if (!res.ok) throw new Error(`${method} ${path}: ${res.status} ${text}`)
  return text ? JSON.parse(text) : null
}

async function signIn(username, client = clientId) {
  const login = await vault('POST', `auth/userpass/login/${username}`, { password: 'test-only-pw' }, '')
  const verifier = crypto.randomBytes(32).toString('base64url')
  const nonce = crypto.randomUUID()
  const q = new URLSearchParams({
    client_id: client, redirect_uri: REDIRECT, response_type: 'code', state: 's', nonce,
    scope: 'openid stigman', code_challenge: crypto.createHash('sha256').update(verifier).digest('base64url'), code_challenge_method: 'S256',
  })
  const { code } = await vault('GET', `identity/oidc/provider/stigman/authorize?${q}`, null, login.auth.client_token)
  const res = await fetch(`${VAULT}/v1/identity/oidc/provider/stigman/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'authorization_code', code, redirect_uri: REDIRECT, client_id: client, code_verifier: verifier }),
  })
  return res.json()
}

const call = async (token, path, init = {}) => {
  const res = await fetch(`${API}${path}`, { ...init, headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json', ...init.headers } })
  return { status: res.status, body: await res.json().catch(() => null) }
}

let failures = 0
const check = (label, ok, detail = '') => {
  if (!ok) failures++
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${label}${detail ? `  (${detail})` : ''}`)
}

const alice = await signIn('alice')
const ada = await signIn('ada')
const oscar = await signIn('oscar')
const claims = t => JSON.parse(Buffer.from(t.split('.')[1], 'base64url'))

check('Vault access token is opaque (not a JWT)', alice.access_token.split('.').length !== 3, alice.access_token.slice(0, 4) + '…')
check('Vault access token refused by the API', (await call(alice.access_token, '/user')).status === 401)

const aliceUser = await call(alice.id_token, '/user')
check('alice: signed in with the ID token', aliceUser.status === 200, `groups ${JSON.stringify(claims(alice.id_token).iv_groups)}`)
check('alice: ordinary user', aliceUser.body?.privileges?.admin === false && aliceUser.body?.privileges?.create_collection === false)
check('alice: name and email from Vault', aliceUser.body?.displayName === 'Alice User' && aliceUser.body?.email === 'alice@example.com')

const adaUser = await call(ada.id_token, '/user')
check('ada: admin and collection creator', adaUser.body?.privileges?.admin === true && adaUser.body?.privileges?.create_collection === true,
  `groups ${JSON.stringify(claims(ada.id_token).iv_groups)}`)

const oscarUser = await call(oscar.id_token, '/user')
check('oscar: Vault login outside the group refused', oscarUser.status === 403, oscarUser.body?.error)
const users = await call(ada.id_token, '/users?elevate=true')
check('oscar: no STIG Manager account created', users.status === 200 && !users.body.some(u => u.username === 'oscar'),
  JSON.stringify(users.body?.map(u => u.username)))

// Every user gets the same scopes from Vault's template, so admin-only
// endpoints must rest on elevate, which only the admin group may use
check('alice: GET /jobs?elevate=true refused', (await call(alice.id_token, '/jobs?elevate=true')).status === 403)
check('alice: GET /jobs refused without elevate', (await call(alice.id_token, '/jobs')).status === 403)
check('ada: GET /jobs?elevate=true allowed', (await call(ada.id_token, '/jobs?elevate=true')).status === 200)
check('alice: elevate refused', (await call(alice.id_token, '/users?elevate=true')).status === 403)

// An ID token Vault issued to a different application must not work here
await vault('POST', 'identity/oidc/client/other-app', { client_type: 'public', key: 'stigman', assignments: ['allow_all'], redirect_uris: [REDIRECT] })
const otherId = (await vault('GET', 'identity/oidc/client/other-app')).data.client_id
const allowed = (await vault('GET', 'identity/oidc/provider/stigman')).data.allowed_client_ids
await vault('POST', 'identity/oidc/provider/stigman', { allowed_client_ids: [...allowed, otherId] })
const other = await signIn('alice', otherId)
const otherCall = await call(other.id_token, '/user')
check("ID token issued to another Vault app refused (audience)", otherCall.status === 401, otherCall.body?.detail)
await vault('POST', 'identity/oidc/provider/stigman', { allowed_client_ids: allowed })
await vault('DELETE', 'identity/oidc/client/other-app')

console.log(failures ? `\n${failures} failed` : '\nall passed')
process.exit(failures ? 1 : 0)
