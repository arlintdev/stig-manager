import { expect } from 'chai'
import jwt from '../../../api/source/node_modules/jsonwebtoken/index.js'
import crypto from 'node:crypto'
import auth from '../../../api/source/utils/auth.js'
import config from '../../../api/source/utils/config.js'

const { getClaimByPath, getPrivileges, verifyToken, hasAccess } = auth
const { parseClaimPath } = config

describe('parseClaimPath', function () {
  it('splits a nested path on dots', function () {
    expect(parseClaimPath('realm_access.roles')).to.deep.equal(['realm_access', 'roles'])
  })
  it('keeps a quoted namespaced claim whole', function () {
    expect(parseClaimPath('"https://stigman.example.com/roles"'))
      .to.deep.equal(['https://stigman.example.com/roles'])
  })
  it('mixes quoted and plain segments', function () {
    expect(parseClaimPath('resource_access."stig-manager.app".roles'))
      .to.deep.equal(['resource_access', 'stig-manager.app', 'roles'])
  })
})

describe('getClaimByPath (privileges claim)', function () {
  it('reads a nested array claim (Keycloak realm roles)', function () {
    expect(getClaimByPath({ realm_access: { roles: ['admin', 'user'] } }, 'realm_access.roles'))
      .to.deep.equal(['admin', 'user'])
  })
  it('reads a flat array claim (Entra roles, Okta/Authentik groups)', function () {
    expect(getClaimByPath({ groups: ['stigman-admins'] }, 'groups')).to.deep.equal(['stigman-admins'])
  })
  it('splits a space- or comma-separated string claim', function () {
    expect(getClaimByPath({ roles: 'admin create_collection' }, 'roles')).to.deep.equal(['admin', 'create_collection'])
    expect(getClaimByPath({ roles: 'admin,create_collection' }, 'roles')).to.deep.equal(['admin', 'create_collection'])
  })
  it('reads a namespaced claim', function () {
    const payload = { 'https://stigman.example.com/roles': ['admin'] }
    expect(getClaimByPath(payload, '"https://stigman.example.com/roles"')).to.deep.equal(['admin'])
  })
  it('returns an empty list when the claim is absent', function () {
    expect(getClaimByPath({}, 'groups')).to.deep.equal([])
    expect(getClaimByPath({ realm_access: {} }, 'realm_access.roles')).to.deep.equal([])
  })
  it('drops non-string members', function () {
    expect(getClaimByPath({ groups: ['a', 1, null, 'b'] }, 'groups')).to.deep.equal(['a', 'b'])
  })
})

describe('getPrivileges', function () {
  const saved = { ...config.oauth.claims.privilegeValues }
  const savedPath = config.oauth.claims.privilegesPath
  afterEach(function () {
    config.oauth.claims.privilegeValues = { ...saved }
    config.oauth.claims.privilegesPath = savedPath
  })

  it('defaults to the admin and create_collection role names', function () {
    config.oauth.claims.privilegesPath = ['realm_access', 'roles']
    expect(getPrivileges({ realm_access: { roles: ['admin', 'create_collection'] } }))
      .to.deep.equal({ admin: true, create_collection: true })
  })
  it('does not grant admin from a substring match on a string claim', function () {
    config.oauth.claims.privilegesPath = ['roles']
    expect(getPrivileges({ roles: 'sysadmin notcreate_collection' }))
      .to.deep.equal({ admin: false, create_collection: false })
  })
  it('maps IdP-specific group values to privileges', function () {
    config.oauth.claims.privilegesPath = ['groups']
    config.oauth.claims.privilegeValues = {
      admin: '7f3c1a2e-0000-4000-8000-000000000001',
      create_collection: 'stigman-creators'
    }
    expect(getPrivileges({ groups: ['stigman-creators', '7f3c1a2e-0000-4000-8000-000000000001'] }))
      .to.deep.equal({ admin: true, create_collection: true })
    expect(getPrivileges({ groups: ['admin'] }))
      .to.deep.equal({ admin: false, create_collection: false })
  })
  it('treats a user with no privileges claim as an ordinary user', function () {
    config.oauth.claims.privilegesPath = ['roles']
    expect(getPrivileges({})).to.deep.equal({ admin: false, create_collection: false })
  })
})

describe('verifyToken issuer check', function () {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 })
  const pem = publicKey.export({ type: 'spki', format: 'pem' })
  const sign = (payload) => jwt.sign(payload, privateKey, { algorithm: 'RS256', expiresIn: 60 })
  const saved = config.oauth.issuerValues
  afterEach(function () { config.oauth.issuerValues = saved })

  it('accepts a token from a configured issuer', function () {
    config.oauth.issuerValues = ['https://idp.example.com/tenant-a']
    expect(() => verifyToken(sign({ iss: 'https://idp.example.com/tenant-a' }), pem)).to.not.throw()
  })
  it('rejects a token signed by the same keys but from another issuer', function () {
    config.oauth.issuerValues = ['https://idp.example.com/tenant-a']
    expect(() => verifyToken(sign({ iss: 'https://idp.example.com/tenant-b' }), pem)).to.throw().with.property('detail').that.matches(/issuer invalid/)
  })
  it('accepts any of several configured issuers', function () {
    config.oauth.issuerValues = ['https://sts.example.com/a/', 'https://login.example.com/a/v2.0']
    expect(() => verifyToken(sign({ iss: 'https://sts.example.com/a/' }), pem)).to.not.throw()
  })
})

describe('hasAccess (STIGMAN_JWT_ACCESS_VALUE)', function () {
  const saved = {
    accessValues: config.oauth.claims.accessValues,
    privilegeValues: { ...config.oauth.claims.privilegeValues },
    privilegesPath: config.oauth.claims.privilegesPath
  }
  beforeEach(function () {
    config.oauth.claims.privilegesPath = ['groups']
    config.oauth.claims.privilegeValues = { admin: 'stigman-admins', create_collection: 'stigman-creators' }
  })
  afterEach(function () {
    config.oauth.claims.accessValues = saved.accessValues
    config.oauth.claims.privilegeValues = saved.privilegeValues
    config.oauth.claims.privilegesPath = saved.privilegesPath
  })

  it('lets every token in when no access value is set', function () {
    config.oauth.claims.accessValues = null
    expect(hasAccess({})).to.equal(true)
  })
  it('refuses a token without the access value', function () {
    config.oauth.claims.accessValues = ['stigman-users']
    expect(hasAccess({ groups: ['everyone'] })).to.equal(false)
    expect(hasAccess({})).to.equal(false)
  })
  it('admits a token holding any of several access values', function () {
    config.oauth.claims.accessValues = ['stigman-users', 'isso']
    expect(hasAccess({ groups: ['isso'] })).to.equal(true)
  })
  it('admits admins and collection creators without the access value', function () {
    config.oauth.claims.accessValues = ['stigman-users']
    expect(hasAccess({ groups: ['stigman-admins'] })).to.equal(true)
    expect(hasAccess({ groups: ['stigman-creators'] })).to.equal(true)
  })
  it('matches whole values only', function () {
    config.oauth.claims.accessValues = ['stigman-users']
    expect(hasAccess({ groups: 'not-stigman-users' })).to.equal(false)
  })
})

describe('setupUser with an access value', function () {
  const saved = { accessValues: config.oauth.claims.accessValues, privilegesPath: config.oauth.claims.privilegesPath }
  afterEach(function () {
    config.oauth.claims.accessValues = saved.accessValues
    config.oauth.claims.privilegesPath = saved.privilegesPath
  })

  it('refuses with 403 before looking up or creating the user', async function () {
    config.oauth.claims.accessValues = ['stigman-users']
    config.oauth.claims.privilegesPath = ['groups']
    const req = { access_token: { preferred_username: 'DOE.JOHN.A.1234567890', groups: [] }, query: {} }
    const err = await new Promise(resolve => auth.setupUser(req, {}, resolve))
    expect(err).to.have.property('status', 403)
    expect(req.userObject).to.equal(undefined)
  })
})

describe('ID-token mode (STIGMAN_CLIENT_BEARER_TOKEN=id_token)', function () {
  it('defaults the required audience to the client ID', async function () {
    const { execFileSync } = await import('node:child_process')
    const run = env => execFileSync(process.execPath, ['-e', 'console.log(String(require("./utils/config").oauth.audienceValue))'],
      { cwd: new URL('../../../api/source/', import.meta.url), env: { ...process.env, ...env } }).toString().trim()
    expect(run({ STIGMAN_CLIENT_BEARER_TOKEN: 'id_token', STIGMAN_CLIENT_ID: 'vault-client-123' })).to.equal('vault-client-123')
    expect(run({ STIGMAN_CLIENT_BEARER_TOKEN: 'id_token', STIGMAN_CLIENT_ID: 'c', STIGMAN_JWT_AUD_VALUE: 'explicit' })).to.equal('explicit')
    expect(run({ STIGMAN_CLIENT_ID: 'c' })).to.equal('undefined')
  })
})
