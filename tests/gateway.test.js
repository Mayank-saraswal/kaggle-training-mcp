import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import { server } from '../api/index.js';
import { sha, random, SafeError } from '../lib/security.js';
import { invoke, catalog } from '../lib/tools.js';
import { kaggle, redact } from '../lib/kaggle.js';

const redirect_uri = 'https://chatgpt.com/connector_platform_oauth_redirect';
const json = (data) => ({
  method: 'POST',
  body: JSON.stringify(data),
  headers: { 'Content-Type': 'application/json' },
});
const form = (data) => ({ method: 'POST', body: new URLSearchParams(data), redirect: 'manual' });
function once() {
  const used = new Set();
  return async (type, value) => {
    const k = type + '-' + value;
    if (used.has(k)) throw new SafeError('duplicate');
    used.add(k);
  };
}

async function client(t) {
  if (process.env.LIVE_URL)
    return { base: process.env.LIVE_URL, key: readFileSync(process.env.TEST_KEY_FILE, 'utf8').trim() };
  const env = { MCP_OWNER_KEY: random(), BLOB_READ_WRITE_TOKEN: random() };
  const http = createServer(
    server(env, once(), () => {
      throw Error('Offline');
    }),
  );
  await new Promise((resolve) => http.listen(0, '127.0.0.1', resolve));
  t.after(() => http.close());
  env.MCP_BASE_URL = 'http://127.0.0.1:' + http.address().port;
  return { base: env.MCP_BASE_URL, key: env.MCP_OWNER_KEY };
}
test('OAuth discovery, callback restrictions, PKCE, code replay, rotating refresh and MCP', async (t) => {
  const { base, key } = await client(t);
  const call = (path, init) => fetch(base + path, { redirect: 'manual', ...init });
  const unauthorized = await call('/mcp', json({}));
  assert.equal(unauthorized.status, 401);
  assert.ok(unauthorized.headers.get('www-authenticate').includes(base + '/.well-known'));
  assert.equal(
    (await (await call('/.well-known/oauth-protected-resource/mcp')).json()).resource,
    base + '/mcp',
  );
  assert.equal(
    (await call('/register', json({ redirect_uris: ['https://chatgpt.com.evil.test/callback'] })))
      .status,
    400,
  );
  const { client_id } = await (await call('/register', json({ redirect_uris: [redirect_uri] }))).json();
  assert.ok(client_id);
  const code_verifier = random();
  const params = {
    client_id,
    redirect_uri,
    response_type: 'code',
    state: random(),
    code_challenge: sha(code_verifier),
    code_challenge_method: 'S256',
    resource: base + '/mcp',
  };
  const page = await call('/authorize?' + new URLSearchParams(params));
  assert.equal(page.status, 200);
  assert.equal(page.headers.get('referrer-policy'), 'strict-origin');
  const ticket = (await page.text()).match(/name="ticket" value="([^"]+)"/)?.[1];
  assert.ok(ticket);
  const allow = (password) =>
    call('/authorize', { ...form({ ticket, password }), headers: { origin: base } });
  const wrong = await allow('incorrect');
  assert.equal(wrong.status, 403);
  assert.match((await wrong.json()).error_description, /Owner key/);
  for (const origin of ['null', 'https://example.org', undefined]) {
    const denied = await call('/authorize', {
      ...form({ ticket, password: key }),
      headers: origin ? { origin } : {},
    });
    assert.equal(denied.status, 403);
    assert.match((await denied.json()).error_description, /origin/);
  }
  const stale = await call('/authorize', {
    ...form({ ticket: 'invalid', password: key }),
    headers: { origin: base },
  });
  assert.equal(stale.status, 403);
  assert.match((await stale.json()).error_description, /expired/);
  const result = await allow(key);
  assert.equal(result.status, 303);
  const callback = new URL(result.headers.get('location'));
  assert.equal(callback.searchParams.get('state'), params.state);
  const code = callback.searchParams.get('code');
  const exchange = { client_id, code, redirect_uri, code_verifier, grant_type: 'authorization_code' };
  assert.equal((await call('/token', form({ ...exchange, code_verifier: random() }))).status, 400);
  const access = await call('/token', form(exchange));
  assert.equal(access.status, 200);
  const { access_token, refresh_token } = await access.json();
  assert.ok(access_token && refresh_token);
  assert.equal((await call('/token', form(exchange))).status, 400);
  const renew = form({ client_id, refresh_token, grant_type: 'refresh_token' });
  assert.equal((await call('/token', renew)).status, 200);
  assert.equal((await call('/token', renew)).status, 400);
  const rpc = async (method, params = {}) => {
    const init = json({ jsonrpc: '2.0', method, id: 1, params });
    init.headers.Authorization = 'Bearer ' + access_token;
    return (await (await call('/mcp', init)).json()).result;
  };
  assert.equal(
    (await rpc('initialize', { protocolVersion: '2025-06-18' })).protocolVersion,
    '2025-06-18',
  );
  assert.equal((await rpc('tools/list')).tools.length, catalog().length);
  if (!process.env.LIVE_URL) assert.equal((await rpc('tools/call', { name: 'quota' })).isError, true);
});

function mock() {
  const calls = [];
  const c = {
    env: {},
    owner: async () => 'owner',
    claim: once(),
    writable: true,
    calls,
    rpc: async (service, method, payload) => {
      calls.push({ service, method, payload });
      if (method === 'GetKernel') throw new SafeError('Kaggle HTTP 404');
      if (method === 'SaveKernel') return { ref: payload.slug, versionNumber: 1 };
      return { status: 'COMPLETE' };
    },
  };
  return c;
}
const task = {
  title: 'Small Test Job',
  expectedVersion: 0,
  requestId: 'only-once-0001',
  confirm: true,
  kind: 'script',
  source: 'print(1)',
  accelerator: 't4',
};
test('GPU mapping, privacy, input attachment, bounded run and duplicate protection', async () => {
  const c = mock();
  const run = () => invoke('train', { ...task, datasets: ['owner/example'] }, c);
  assert.equal((await run()).version, 1);
  const body = c.calls.at(-1).payload;
  assert.equal(body.slug, 'owner/small-test-job');
  assert.equal(body.machineShape, 'NvidiaTeslaT4');
  assert.equal(body.enableGpu, true);
  assert.equal(body.enableInternet, false);
  assert.equal(body.isPrivate, true);
  assert.equal(body.sessionTimeoutSeconds, 3600);
  assert.deepEqual(body.datasetDataSources, ['owner/example']);
  await assert.rejects(run, /duplicate/);
  assert.equal(c.calls.filter((x) => x.method === 'SaveKernel').length, 1);
});
test('quick save strips output and normalizes cells', async () => {
  const c = mock();
  await invoke(
    'save_notebook',
    {
      ...task,
      kind: 'notebook',
      source: JSON.stringify({
        nbformat: 4,
        cells: [{ cell_type: 'code', source: ['print(1)'], outputs: ['private'] }],
      }),
    },
    c,
  );
  const body = c.calls.at(-1).payload;
  assert.equal(body.kernelExecutionType, 'QUICK_SAVE');
  assert.deepEqual(JSON.parse(body.text).cells[0].outputs, []);
});
test('refuses missing consent, unknown fields, invalid references, stale versions, read-only writes', async () => {
  const c = mock();
  for (const patch of [
    { confirm: false },
    { timeoutMinutes: 999 },
    { datasets: ['../bad'] },
    { isPrivate: false },
    { expectedVersion: 3 },
  ])
    await assert.rejects(invoke('train', { ...task, ...patch }, c));
  await assert.rejects(invoke('train', task, { ...c, writable: false }));
  await assert.rejects(
    invoke('cancel_session', { sessionId: 1, confirm: false, requestId: task.requestId }, c),
  );
  await assert.rejects(
    invoke(
      'train_bolflow_v23',
      { title: task.title, requestId: task.requestId, confirm: true, expectedVersion: 0 },
      c,
    ),
  );
  assert.ok(!c.calls.some((x) => x.method === 'SaveKernel'));
});
test('version-specific reads and summaries omit signed links', async () => {
  const c = mock();
  const a = { ref: 'owner/demo', version: 7 };
  await invoke('run_status', a, c);
  assert.deepEqual(c.calls[0].payload, { userName: 'owner', kernelSlug: 'demo', versionLabel: 'v7' });
  c.rpc = async () => ({
    files: [{ fileName: 'out.json', url: 'https://storage.googleapis.com/a?private=secret' }],
  });
  assert.ok(!JSON.stringify(await invoke('run_report', a, c)).includes('secret'));
  await assert.rejects(invoke('read_output', { ...a, file: '../x.json' }, c));
});
test('storage requests cannot send Kaggle auth or follow redirects', async () => {
  const c = kaggle({ KAGGLE_API_TOKEN: random() }, async (url, init) => {
    assert.equal(init.redirect, 'error');
    assert.equal(init.headers.Authorization, undefined);
    return new Response('hello');
  });
  await assert.rejects(c.preview('https://storage.googleapis.com.example.org/file', 0, 4));
  assert.deepEqual(await c.preview('https://storage.googleapis.com/a', 0, 4), {
    text: 'hell',
    nextByte: 4,
  });
  assert.equal(
    redact({ x: 'Bearer confidential', y: 'https://a.com/a?token=abc' }, {}).includes('confidential'),
    false,
  );
});
test('RPC credential validation and transport use Kaggle endpoints only', async () => {
  const token = random();
  const client = kaggle({ KAGGLE_API_TOKEN: token }, async (url, init) => {
    assert.equal(url, 'https://api.kaggle.com/v1/security.OAuthService/IntrospectToken');
    assert.equal(init.headers.Authorization, 'Bearer ' + token);
    assert.equal(init.redirect, 'error');
    return Response.json({ active: true, username: 'testuser' });
  });
  assert.equal(await client.owner(), 'testuser');
});

test('small dataset creation stays private and prior versions are retained', async () => {
  const c = mock();
  const req = {
    files: [{ name: 'commands.csv', content: 'text,label\nopen,open' }],
    confirm: true,
    requestId: 'example-data-01',
  };
  c.upload = async () => ({ token: 'reference' });
  c.rpc = async (_, method, payload) => {
    if (method === 'GetDataset') throw new SafeError('Kaggle HTTP 404');
    assert.equal(method, 'CreateDataset');
    assert.equal(payload.isPrivate, true);
    return { status: 'ok' };
  };
  await invoke('create_dataset', { ...req, title: 'Example Commands', licenseName: 'other' }, c);
  c.rpc = async (_, method, payload) => {
    if (method === 'GetDataset') return { isPrivate: true, currentVersionNumber: 1 };
    assert.equal(method, 'CreateDatasetVersion');
    assert.equal(payload.body.deleteOldVersions, false);
    return { status: 'ok' };
  };
  const next = {
    ...req,
    datasetSlug: 'example-commands',
    requestId: 'example-data-02',
    expectedVersion: 1,
    notes: 'updated',
  };
  await assert.rejects(invoke('version_dataset', { ...next, expectedVersion: 3 }, c));
  await invoke('version_dataset', next, c);
});
test('upload uses PUT to storage without API credentials and fails closed on other hosts', async () => {
  let target = 'https://storage.googleapis.com/test';
  const client = kaggle({ KAGGLE_API_TOKEN: random() }, async (url, init) => {
    if (init.method === 'POST') return Response.json({ token: 'reference', createUrl: target });
    assert.equal(init.method, 'PUT');
    assert.equal(init.headers, undefined);
    assert.equal(init.redirect, 'error');
    return new Response(null, { status: 200 });
  });
  assert.deepEqual(await client.upload('test.txt', 'hello'), { token: 'reference' });
  target = 'http://example.org';
  await assert.rejects(client.upload('test.txt', 'hello'));
});

test('missing slug 403 requires a full owner listing, never overwrites or retries an update', async () => {
  const c = mock();
  let writes = 0;
  let last = { kernels: [{ ref: 'owner/small-test-job' }] };
  c.rpc = async (_, method, p) => {
    if (method === 'GetKernel') throw new SafeError('Kaggle HTTP 403');
    if (method === 'ListKernels') {
      assert.equal(p.group, 'PROFILE');
      return p.pageToken ? last : { kernels: [{ref:'owner/test'}], nextPageToken:'next' };
    }
    assert.equal(method, 'SaveKernel');
    writes++;
    return { ref: p.slug, versionNumber: 1 };
  };
  await assert.rejects(invoke('train', task, c), /free notebook/);
  last = {};
  await assert.rejects(invoke('train', task, c), /verify/);
  last = { kernels: [] };
  await assert.rejects(invoke('train', {...task, expectedVersion:1}, c), /403/);
  assert.equal(writes, 0);
  assert.equal((await invoke('train', task, c)).version, 1);
  assert.equal(writes, 1);
});
