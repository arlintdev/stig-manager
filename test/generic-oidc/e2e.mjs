// Signs each test user in to the generic OIDC test provider (op.js) with the
// same authorization code + PKCE flow the web clients use, then checks what
// the STIG Manager API makes of the token.
// Usage: node test/generic-oidc/e2e.mjs   (op.js and the API must be running)
import crypto from 'node:crypto'

const OP = 'http://localhost:3999'
const API = 'http://localhost:54000/api'
const REDIRECT = 'http://localhost:54000/'

async function signIn(login) {
  const jar = new Map()
  const keep = res => {
    for (const c of res.headers.getSetCookie()) {
      const [pair] = c.split(';')
      const i = pair.indexOf('=')
      jar.set(pair.slice(0, i), pair.slice(i + 1))
    }
  }
  const cookie = () => [...jar].map(([k, v]) => `${k}=${v}`).join('; ')
  const go = async (url, init = {}) => {
    const res = await fetch(url, { redirect: 'manual', ...init, headers: { cookie: cookie(), ...init.headers } })
    keep(res)
    return res
  }

  const verifier = crypto.randomBytes(32).toString('base64url')
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url')
  const auth = new URL(`${OP}/auth`)
  auth.search = new URLSearchParams({
    client_id: 'stig-manager', response_type: 'code', redirect_uri: REDIRECT, state: 's',
    scope: 'openid stig-manager:stig stig-manager:stig:read stig-manager:collection stig-manager:user stig-manager:user:read stig-manager:op',
    code_challenge: challenge, code_challenge_method: 'S256',
  })
  let res = await go(auth)
  const interaction = new URL(res.headers.get('location'), OP)
  res = await go(interaction, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ prompt: 'login', login, password: 'test' }),
  })
  let location = new URL(res.headers.get('location'), OP)
  for (let hops = 0; !location.href.startsWith(REDIRECT); hops++) {
    if (hops > 10 || !res.headers.get('location')) throw new Error(`sign-in for ${login} stuck at ${location} (status ${res.status}): ${(await res.text()).replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').slice(0, 300)}`)
    res = await go(location)
    location = new URL(res.headers.get('location'), OP)
  }
  const code = location.searchParams.get('code')
  res = await fetch(`${OP}/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'authorization_code', client_id: 'stig-manager', code, redirect_uri: REDIRECT, code_verifier: verifier }),
  })
  const tokens = await res.json()
  if (!tokens.access_token) throw new Error(`no access token for ${login}: ${JSON.stringify(tokens)}`)
  return tokens.access_token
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

const expected = {
  admin: { admin: true, create_collection: true },
  creator: { admin: false, create_collection: true },
  user: { admin: false, create_collection: false },
}

const tokens = {}
for (const login of Object.keys(expected)) {
  tokens[login] = await signIn(login)
  const payload = JSON.parse(Buffer.from(tokens[login].split('.')[1], 'base64url').toString())
  const { status, body } = await call(tokens[login], '/user')
  check(`${login}: GET /user`, status === 200, `status ${status}`)
  check(`${login}: privileges`, body?.privileges?.admin === expected[login].admin && body?.privileges?.create_collection === expected[login].create_collection,
    `groups ${JSON.stringify(payload['https://stigman.example.com/groups'])} -> ${JSON.stringify(body?.privileges)}`)
}

// A valid IdP login outside the access group is refused, and gets no account
const outsiderToken = await signIn('outsider')
const outsider = await call(outsiderToken, '/user')
check('outsider: GET /user refused', outsider.status === 403, `status ${outsider.status}: ${outsider.body?.error}`)
check('outsider: GET /stigs refused', (await call(outsiderToken, '/stigs')).status === 403)
const everyone = await call(tokens.admin, '/users?elevate=true')
check('outsider: no account created', everyone.status === 200 && !everyone.body.some(u => u.username === 'outsider'),
  JSON.stringify(everyone.body?.map(u => u.username)))

// The SQL privilege filter must use the mapped group value
const admins = await call(tokens.admin, '/users?elevate=true&privilege=admin')
check('admin: GET /users?privilege=admin lists only admin', admins.status === 200 && admins.body.map(u => u.username).join() === 'admin',
  JSON.stringify(admins.body?.map(u => u.username)))
const creators = await call(tokens.admin, '/users?elevate=true&privilege=create_collection')
check('admin: GET /users?privilege=create_collection', creators.status === 200 && creators.body.map(u => u.username).sort().join() === 'admin,creator',
  JSON.stringify(creators.body?.map(u => u.username)))

// Privileges enforced by the API
const elevate = await call(tokens.user, '/users?elevate=true')
check('user: elevate refused', elevate.status === 403, `status ${elevate.status}`)
const newCollection = name => JSON.stringify({ name, metadata: {}, grants: [], labels: [], settings: { fields: { detail: { enabled: 'always', required: 'always' }, comment: { enabled: 'always', required: 'findings' } }, status: { canAccept: true, minAcceptGrant: 3, resetCriteria: 'result' }, history: { maxReviews: 5 } } })
const userCreate = await call(tokens.user, '/collections', { method: 'POST', body: newCollection(`e2e-user-${Date.now()}`) })
check('user: create collection refused', userCreate.status === 403, `status ${userCreate.status}`)
const creatorCreate = await call(tokens.creator, '/collections', { method: 'POST', body: newCollection(`e2e-creator-${Date.now()}`) })
check('creator: create collection allowed', creatorCreate.status === 201, `status ${creatorCreate.status}`)

// A token whose signature is fine but whose issuer is wrong is refused. Here:
// garbage signature with the right kid, to show the path; the unit tests cover issuer.
const forged = tokens.user.split('.').slice(0, 2).join('.') + '.AAAA'
check('forged signature refused', (await call(forged, '/user')).status === 401)

console.log(failures ? `\n${failures} failed` : '\nall passed')
process.exit(failures ? 1 : 0)
