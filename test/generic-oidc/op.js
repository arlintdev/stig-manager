// A non-Keycloak OpenID Provider for trying STIG Manager against generic OIDC.
// Built on panva/oidc-provider (OpenID Certified), shaped the way Auth0-style
// providers issue tokens:
//   - JWT access tokens for an API resource (RFC 8707), audience "stig-manager"
//   - privileges as a namespaced groups claim, "https://stigman.example.com/groups"
//   - IdP group names ("stigman-admins") instead of STIG Manager's "admin"
//   - no realm_access, no Keycloak paths
// Test only: any password signs in, keys are generated at startup.
//
// Users: admin (stigman-admins, stigman-creators), creator (stigman-creators),
//        user (stigman-users), outsider (no groups)

import Provider from 'oidc-provider'
import crypto from 'node:crypto'

const PORT = Number(process.env.OP_PORT || 3999)
const ISSUER = `http://localhost:${PORT}`
const API_ORIGIN = process.env.STIGMAN_ORIGIN || 'http://localhost:54000'
const RESOURCE = `${API_ORIGIN}/api`
const GROUPS_CLAIM = 'https://stigman.example.com/groups'
const API_SCOPES = [
  'stig-manager:stig', 'stig-manager:stig:read',
  'stig-manager:collection',
  'stig-manager:user', 'stig-manager:user:read',
  'stig-manager:op',
]
const USER_SCOPES = ['stig-manager:stig:read', 'stig-manager:user:read', 'stig-manager:collection']

const users = {
  admin: { name: 'Ada Admin', groups: ['stigman-admins', 'stigman-creators'] },
  creator: { name: 'Cory Creator', groups: ['stigman-creators'] },
  user: { name: 'Uma User', groups: ['stigman-users'] },
  // Can sign in to the IdP, but is in no STIG Manager group
  outsider: { name: 'Oscar Outsider', groups: [] },
}
const account = id => users[id] ?? { name: id, groups: [] }
// The scopes each user may hold, the way an IdP policy would allot them
const allowedScopes = id => account(id).groups.includes('stigman-admins') ? API_SCOPES : USER_SCOPES

const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 })
// A fresh key each start, so the kid must change with it or verifiers keep a stale key
const kid = crypto.createHash('sha256').update(privateKey.export({ format: 'der', type: 'pkcs8' })).digest('base64url').slice(0, 16)
const jwk = { ...privateKey.export({ format: 'jwk' }), kid, use: 'sig', alg: 'RS256' }

const redirectUris = [`${API_ORIGIN}/`, `${API_ORIGIN}/index.html`, `${API_ORIGIN}/reauth.html`,
  `${API_ORIGIN}/client-v2/`, `${API_ORIGIN}/client-v2/index.html`, `${API_ORIGIN}/client-v2/reauth.html`]

const provider = new Provider(ISSUER, {
  clients: [{
    client_id: 'stig-manager',
    token_endpoint_auth_method: 'none',
    application_type: 'web',
    grant_types: ['authorization_code', 'refresh_token'],
    response_types: ['code'],
    redirect_uris: redirectUris,
    post_logout_redirect_uris: redirectUris,
  }],
  jwks: { keys: [jwk] },
  pkce: { required: () => true },
  scopes: ['openid', 'profile', 'email', 'offline_access'],
  claims: { openid: ['sub'], profile: ['name', 'preferred_username'], email: ['email'] },
  clientBasedCORS: () => true,
  features: {
    devInteractions: { enabled: true },
    rpInitiatedLogout: { enabled: true },
    resourceIndicators: {
      enabled: true,
      defaultResource: () => RESOURCE,
      useGrantedResource: () => true,
      // The web client asks every user for all six scopes; like Keycloak, quietly
      // offer only the ones this user's groups allow instead of prompting
      getResourceServerInfo: (ctx) => ({
        scope: (ctx.oidc.session?.accountId ? allowedScopes(ctx.oidc.session.accountId) : API_SCOPES).join(' '),
        audience: 'stig-manager',
        accessTokenFormat: 'jwt',
        accessTokenTTL: 600,
        jwt: { sign: { alg: 'RS256' } },
      }),
    },
  },
  findAccount: async (ctx, id) => ({
    accountId: id,
    claims: async () => ({ sub: id, preferred_username: id, name: account(id).name, email: `${id}@example.com` }),
  }),
  // Identity and groups ride in the access token, as STIG Manager reads them there
  extraTokenClaims: async (ctx, token) => {
    if (!token.accountId) return undefined
    const a = account(token.accountId)
    return { preferred_username: token.accountId, name: a.name, email: `${token.accountId}@example.com`, [GROUPS_CLAIM]: a.groups }
  },
  // Grant automatically, limited to the scopes this user's groups allow
  loadExistingGrant: async (ctx) => {
    const { accountId } = ctx.oidc.session
    const grant = new ctx.oidc.provider.Grant({ clientId: ctx.oidc.client.clientId, accountId })
    grant.addOIDCScope('openid profile email offline_access')
    grant.addResourceScope(RESOURCE, allowedScopes(accountId).join(' '))
    await grant.save()
    return grant
  },
  ttl: { Session: 3600, Interaction: 600, Grant: 3600, AuthorizationCode: 60, RefreshToken: 3600, IdToken: 600 },
  cookies: { keys: [crypto.randomBytes(32).toString('hex')] },
})
provider.proxy = true

provider.listen(PORT, () => {
  console.log(`generic OIDC test provider at ${ISSUER}/.well-known/openid-configuration`)
})
