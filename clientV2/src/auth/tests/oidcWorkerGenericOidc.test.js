// @vitest-environment node
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

// Sign-in through the real shared worker with tokens shaped the way providers
// other than Keycloak shape them.

const APP_URI = 'https://app.test/client-v2/'
const USER_SCOPES = 'stig-manager:stig:read stig-manager:user:read stig-manager:collection'

const oidcConfiguration = {
  authorization_endpoint: 'https://op.test/auth',
  token_endpoint: 'https://op.test/token',
  code_challenge_methods_supported: ['S256'],
}

function makeEnv(claims = {}) {
  return {
    authority: 'https://op.test',
    clientId: 'stig-manager',
    responseMode: 'query',
    scopePrefix: '',
    strictPkce: true,
    idleTimeoutUser: 0,
    idleTimeoutAdmin: 0,
    claims: { scopeList: ['scope'], username: 'preferred_username', privileges: '"roles"', ...claims },
  }
}

function jwt(payload) {
  const encode = value => btoa(JSON.stringify(value)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
  return `${encode({ alg: 'none' })}.${encode({ exp: Math.floor(Date.now() / 1000) + 300, preferred_username: 'u1', ...payload })}.sig`
}

let fetchMock

async function signIn(env, accessPayload) {
  vi.resetModules()
  await import('../../../../client/src/js/workers/oidc-worker.js')
  const port = {
    start() {},
    pending: new Map(),
    postMessage(message) { port.pending.get(message.requestId)?.(message) },
  }
  globalThis.onconnect({ ports: [port] })
  const send = request => new Promise((resolve) => {
    const requestId = crypto.randomUUID()
    port.pending.set(requestId, resolve)
    port.onmessage({ target: port, data: { ...request, requestId } })
  })
  await send({ request: 'initialize', redirectUri: APP_URI, env, oidcConfiguration, clientReauthUri: 'https://app.test/reauth.html', clientV2ReauthUri: 'https://app.test/client-v2/reauth.html' })
  const { response: authorization } = await send({ request: 'getAccessToken', redirectUri: APP_URI })
  fetchMock.mockResolvedValueOnce({ ok: true, json: () => Promise.resolve({ access_token: jwt(accessPayload) }) })
  const { response } = await send({ request: 'exchangeCodeForToken', code: 'c', codeVerifier: authorization.codeVerifier, redirectUri: APP_URI })
  return response
}

beforeEach(() => {
  fetchMock = vi.fn()
  vi.stubGlobal('fetch', fetchMock)
  vi.stubGlobal('onconnect', null)
  vi.stubGlobal('BroadcastChannel', class { postMessage() {} })
  vi.spyOn(console, 'log').mockImplementation(() => {})
  vi.spyOn(console, 'error').mockImplementation(() => {})
  vi.spyOn(console, 'warn').mockImplementation(() => {})
})

afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

describe('oidc worker with non-Keycloak token shapes', () => {
  it('signs in a user whose token has no privileges claim at all', async () => {
    const result = await signIn(makeEnv(), { scope: USER_SCOPES })
    expect(result).toMatchObject({ success: true })
  })

  it('does not treat a string role containing "admin" as admin', async () => {
    // As admin, the user scopes alone would fail validation
    const result = await signIn(makeEnv(), { scope: USER_SCOPES, roles: 'sysadmin' })
    expect(result).toMatchObject({ success: true })
  })

  it('treats the configured admin group value as admin', async () => {
    const env = makeEnv({ privilegeValues: { admin: 'stigman-admins', create_collection: 'create_collection' } })
    const result = await signIn(env, { scope: USER_SCOPES, roles: ['stigman-admins'] })
    expect(result.success).toBe(false)
    expect(result.error).toMatch(/Missing required scope "stig-manager:stig" for admin/)
  })

  it('reads a namespaced privileges claim from privilegesPath', async () => {
    const env = makeEnv({
      privileges: '"https://stigman.example.com/roles"',
      privilegesPath: ['https://stigman.example.com/roles'],
    })
    const result = await signIn(env, { scope: USER_SCOPES, 'https://stigman.example.com/roles': ['admin'] })
    expect(result.error).toMatch(/for admin/)
  })

  describe('with an access value required', () => {
    const env = () => makeEnv({ accessValues: ['stigman-users'], privilegeValues: { admin: 'stigman-admins', create_collection: 'stigman-creators' } })

    it('refuses a user outside the access group with a clear message', async () => {
      const result = await signIn(env(), { scope: USER_SCOPES, roles: ['everyone'] })
      expect(result.success).toBe(false)
      expect(result.error).toMatch(/not authorized to use STIG Manager.*stigman-users/)
    })

    it('refuses a user with no privileges claim', async () => {
      const result = await signIn(env(), { scope: USER_SCOPES })
      expect(result.success).toBe(false)
    })

    it('admits a member of the access group', async () => {
      const result = await signIn(env(), { scope: USER_SCOPES, roles: ['stigman-users'] })
      expect(result.success).toBe(true)
    })
  })
})
