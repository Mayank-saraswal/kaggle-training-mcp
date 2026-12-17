import { sha, equal, signer } from './security.js';

const callbacks = ['https://chatgpt.com/connector_platform_oauth_redirect'];
const scopes = ['kaggle.read', 'kaggle.write'];
const validCallback = (uri) =>
  typeof uri === 'string' &&
  (callbacks.includes(uri) ||
    /^https:\/\/chatgpt\.com\/connector\/oauth\/[A-Za-z0-9_-]{1,150}$/.test(uri));
const clientId = (uri) => 'chatgpt-' + sha(uri);
const matches = (id, uri) => validCallback(uri) && id === clientId(uri);
export const ready = (env) =>
  env.MCP_OWNER_KEY?.length >= 32 &&
  env.MCP_OWNER_KEY !== env.KAGGLE_API_TOKEN &&
  !!env.BLOB_READ_WRITE_TOKEN;
export function authenticate(env, base, auth) {
  if (!ready(env) || !auth?.startsWith('Bearer ')) return null;
  return signer(env.MCP_OWNER_KEY, base).verify('access', auth.slice(7));
}
export async function oauth({ path, method, base, env, params, body, origin, claim, send }) {
  const resource = base + '/mcp';
  const fail = (error = 'invalid_request', status = 400) => send(status, { error });
  if (
    method === 'GET' &&
    ['/.well-known/oauth-protected-resource/mcp', '/.well-known/oauth-protected-resource'].includes(path)
  )
    return send(200, {
      resource,
      authorization_servers: [base],
      scopes_supported: scopes,
      bearer_methods_supported: ['header'],
    });
  if (method === 'GET' && path === '/.well-known/oauth-authorization-server')
    return send(200, {
      issuer: base,
      authorization_endpoint: base + '/authorize',
      token_endpoint: base + '/token',
      registration_endpoint: base + '/register',
      grant_types_supported: ['authorization_code', 'refresh_token'],
      response_types_supported: ['code'],
      code_challenge_methods_supported: ['S256'],
      token_endpoint_auth_methods_supported: ['none'],
      scopes_supported: scopes,
    });
  if (path === '/register' && method === 'POST') {
    const uris = body.redirect_uris;
    if (!Array.isArray(uris) || uris.length !== 1 || !validCallback(uris[0]))
      return fail('invalid_redirect_uri');
    return send(201, {
      client_id: clientId(uris[0]),
      redirect_uris: uris,
      client_name: 'ChatGPT',
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: 'none',
    });
  }
  if (!['/authorize', '/token'].includes(path)) return fail('not_found', 404);
  if (!ready(env)) return fail('owner_setup_required', 503);
  const key = signer(env.MCP_OWNER_KEY, base);
  if (path === '/authorize' && method === 'GET') {
    const { client_id, redirect_uri, state, code_challenge } = params;
    if (
      !matches(client_id, redirect_uri) ||
      params.response_type !== 'code' ||
      params.code_challenge_method !== 'S256' ||
      !/^[A-Za-z0-9_-]{43}$/.test(code_challenge || '') ||
      !state ||
      state.length > 2048 ||
      (params.resource && params.resource !== resource)
    )
      return fail();
    const requested = (params.scope || scopes.join(' ')).split(' ');
    if (requested.some((s) => !scopes.includes(s)) || !requested.includes('kaggle.read'))
      return fail('invalid_scope');
    const ticket = key.sign(
      'consent',
      { client_id, redirect_uri, state, code_challenge, scope: requested.join(' ') },
      300,
    );
    return send(
      200,
      `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
      <title>Connect Kaggle</title><style>body{font:18px/1.5 system-ui;max-width:30rem;padding:20px;margin:10vh auto;color:#102837}input,button{display:block;box-sizing:border-box;width:100%;font:inherit;padding:.7rem;margin:.7rem 0}button{background:#004b44;color:white;border:0;border-radius:.4rem}</style>
      <h1>Connect ChatGPT to Kaggle</h1><p>Allow ChatGPT to read private notebooks, logs, files and quota${requested.includes('kaggle.write') ? ' and submit code, spend GPU quota and cancel sessions' : ''}?</p>
      <p>Only continue if you started this connection. Use your gateway owner key here. Keep your Kaggle token in Vercel.</p>
      <form action="/authorize" method="post"><input type="hidden" name="ticket" value="${ticket}">
      <label>Gateway owner key<input type="password" name="password" required autocomplete="current-password"></label>
      <button>Allow access</button></form></html>`,
      // A native form POST under no-referrer sends Origin: null. Keep the
      // origin for CSRF validation while stripping the OAuth query string.
      { 'Content-Type': 'text/html; charset=utf-8', 'Referrer-Policy': 'strict-origin' },
    );
  }
  if (method !== 'POST') return fail('invalid_request', 405);
  if (path === '/authorize') {
    const consent = key.verify('consent', body.ticket);
    const deny = (hint) => send(403, { error: 'access_denied', error_description: hint });
    if (origin !== base)
      return deny('Browser origin check failed. Restart Connect in a regular browser window.');
    if (!consent)
      return deny('This login form expired or is invalid. Restart Connect in ChatGPT.');
    if (!equal(body.password, env.MCP_OWNER_KEY))
      return deny('Owner key did not match. Use the current gateway owner key, not your Kaggle token.');
    const { client_id, redirect_uri, state, code_challenge, scope } = consent;
    const url = new URL(redirect_uri);
    url.searchParams.set(
      'code',
      key.sign('code', { client_id, redirect_uri, code_challenge, scope }, 90),
    );
    url.searchParams.set('state', state);
    url.searchParams.set('iss', base);
    return send(303, '', { Location: url.href });
  }
  if (body.resource && body.resource !== resource) return fail('invalid_target');
  const refresh = body.grant_type === 'refresh_token';
  if (!refresh && body.grant_type !== 'authorization_code') return fail('unsupported_grant_type');
  const grant = refresh ? key.verify('refresh', body.refresh_token) : key.verify('code', body.code);
  if (!grant || grant.client_id !== body.client_id) return fail('invalid_grant');
  if (
    !refresh &&
    (body.redirect_uri !== grant.redirect_uri ||
      !/^[\w.~-]{43,128}$/.test(body.code_verifier || '') ||
      !equal(sha(body.code_verifier), grant.code_challenge))
  )
    return fail('invalid_grant');
  try {
    await claim('oauth', grant.nonce);
  } catch {
    return fail('invalid_grant');
  }
  const data = { client_id: grant.client_id, scope: grant.scope };
  return send(200, {
    token_type: 'Bearer',
    expires_in: 3600,
    scope: data.scope,
    access_token: key.sign('access', data, 3600),
    refresh_token: key.sign('refresh', data, 30 * 86400),
  });
}
