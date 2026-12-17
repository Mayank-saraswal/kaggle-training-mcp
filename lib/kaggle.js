import { SafeError } from './security.js';

const api = 'https://api.kaggle.com/v1/';
const services = {
  blob: 'blobs.BlobApiService',
  kernel: 'kernels.KernelsApiService',
  dataset: 'datasets.DatasetApiService',
  model: 'models.ModelApiService',
  competition: 'competitions.CompetitionApiService',
  auth: 'security.OAuthService',
};
const problem = (status) =>
  new SafeError(
    'Kaggle HTTP ' +
      status +
      ' — ' +
      ({
        400: 'invalid request or unavailable accelerator',
        401: 'check or refresh KAGGLE_API_TOKEN',
        403: 'check account verification, access, quota or competition terms',
        404: 'resource or version not found',
        429: 'rate limit reached, wait before checking again',
      }[status] || 'check Kaggle status before retrying'),
  );
async function read(response, max, partial = false) {
  const chunks = [];
  let size = 0,
    more = false;
  for await (const bytes of response.body) {
    chunks.push(bytes.subarray(0, max - size));
    size += bytes.length;
    if (size > max) {
      more = true;
      break;
    }
  }
  if (more && !partial)
    throw new SafeError('Response too large. Request a smaller page or use the Kaggle output tab.');
  return { data: Buffer.concat(chunks), more };
}
function storage(url) {
  const u = new URL(url);
  if (
    u.protocol !== 'https:' ||
    u.port ||
    u.username ||
    u.password ||
    !(
      u.hostname === 'storage.googleapis.com' ||
      u.hostname.endsWith('.storage.googleapis.com') ||
      u.hostname === 'storage.cloud.google.com' ||
      u.hostname.endsWith('.kaggleusercontent.com')
    )
  )
    throw new SafeError('Unsupported storage location. Use the Kaggle output tab.');
  return u;
}

export function kaggle(env, request = fetch) {
  const token = env.KAGGLE_API_TOKEN?.trim();
  if (!token || /\s/.test(token))
    throw new SafeError('Set a modern KAGGLE_API_TOKEN in Vercel Production and redeploy.');
  const headers = { Authorization: 'Bearer ' + token, 'User-Agent': 'kaggle-training-mcp/1.0' };
  async function rpc(service, method, body = {}) {
    const response = await request(api + services[service] + '/' + method, {
      method: 'POST',
      redirect: 'error',
      headers: { ...headers, 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(14000),
    });
    if (!response.ok) throw problem(response.status);
    const result = JSON.parse((await read(response, 12 * 1024 * 1024)).data.toString('utf8'));
    if (result.code >= 400) throw problem(result.code);
    if (!result || typeof result !== 'object' || Array.isArray(result))
      throw new SafeError('Unexpected response from Kaggle.');
    return result;
  }
  async function owner() {
    const user = await rpc('auth', 'IntrospectToken', { token });
    if (!user.active || !/^[\w-]{1,80}$/.test(user.username || '')) throw problem(401);
    return user.username;
  }
  async function preview(url, offset, limit) {
    const response = await request(storage(url), {
      headers: { Range: 'bytes=' + offset + '-' + (offset + limit) },
      signal: AbortSignal.timeout(9000),
      redirect: 'error',
    });
    if (!response.ok) throw problem(response.status);
    if (
      offset &&
      (response.status !== 206 ||
        !response.headers.get('content-range')?.startsWith('bytes ' + offset + '-'))
    )
      throw new SafeError('Storage does not support this range.');
    const { data, more } = await read(response, limit, true);
    if (data.includes(0)) throw new SafeError('Binary output. Use the authenticated Kaggle download.');
    return { text: data.toString('utf8'), nextByte: more ? offset + data.length : null };
  }
  async function live({ userName, kernelSlug, versionLabel }, lines) {
    const url =
      api +
      'kernels/logs/stream/' +
      userName +
      '/' +
      kernelSlug +
      (versionLabel ? '?versionLabel=' + versionLabel : '');
    const signal = AbortSignal.timeout(6000);
    let text = '',
      size = 0,
      limited = false;
    try {
      let res = await request(url, {
        headers: { ...headers, Accept: 'text/event-stream, */*' },
        redirect: 'manual',
        signal,
      });
      if ([301, 302, 303, 307, 308].includes(res.status))
        res = await request(storage(res.headers.get('location')), { signal, redirect: 'error' });
      if (!res.ok) throw problem(res.status);
      const decoder = new TextDecoder();
      for await (const chunk of res.body) {
        text = (text + decoder.decode(chunk, { stream: true })).slice(-64000);
        size += chunk.length;
        if (text.includes('END_OF_LOG')) break;
        if (size >= 4 * 1024 * 1024) {
          limited = true;
          break;
        }
      }
    } catch (e) {
      if (!signal.aborted) throw e;
      limited = true;
    }
    return {
      tail: text.trim().split('\n').slice(-lines).join('\n').slice(-16000),
      limited,
      windowSeconds: 6,
    };
  }
  async function upload(name, content) {
    const bytes = Buffer.from(content, 'utf8');
    const res = await rpc('blob', 'StartBlobUpload', {
      type: 'DATASET',
      name,
      contentLength: bytes.length,
      lastModifiedEpochSeconds: Math.floor(Date.now() / 1000),
    });
    if (!res.token || !res.createUrl) throw new SafeError('Could not prepare a Kaggle upload.');
    const sent = await request(storage(res.createUrl), {
      method: 'PUT',
      body: bytes,
      redirect: 'error',
      signal: AbortSignal.timeout(10000),
    });
    if (![200, 201].includes(sent.status)) throw problem(sent.status);
    return { token: res.token };
  }
  return { owner, rpc, preview, live, upload };
}

export function redact(value, env) {
  let text = JSON.stringify(value, (key, v) => {
    if (typeof v !== 'string') return v;
    if (/token|password|secret|authorization/i.test(key) && !/pageToken/i.test(key)) return '[redacted]';
    return v
      .replace(/https?:\/\/[^\s"'<>]+\?[^\s"'<>]*/gi, '[URL with query removed]')
      .replace(/(?:KGAT_|hf_|ghp_|sk-)[a-zA-Z0-9_.-]{12,}/g, '[credential removed]')
      .replace(/(Bearer\s+)[\w.-]+/gi, '$1[redacted]');
  });
  for (const key of ['KAGGLE_API_TOKEN', 'MCP_OWNER_KEY', 'BLOB_READ_WRITE_TOKEN']) {
    if (env[key]) text = text.replaceAll(env[key], '[redacted]');
  }
  return text.length > 56000
    ? JSON.stringify({ truncated: true, advice: 'Reduce pageSize.', prefix: text.slice(0, 52000) })
    : text;
}
