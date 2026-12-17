# Kaggle Training MCP

A single-owner, Streamable HTTP gateway for private Kaggle experiments. Vercel handles short requests. Kaggle executes committed jobs after the browser closes. A client can poll for results as needed. The gateway has no autonomous polling loop.

## Connect

1. Create a modern API token under [Kaggle settings](https://www.kaggle.com/settings) → API. Keep it out of chat, notebooks and source control.
2. In Vercel, use **Production → Sensitive** variables. Set `KAGGLE_API_TOKEN` to the Kaggle token. Set or replace `MCP_OWNER_KEY` with an independent, password-manager-generated random key of at least 32 characters. Save it in the password manager. Connect a private Vercel Blob store so `BLOB_READ_WRITE_TOKEN` is available. Redeploy production.
3. In ChatGPT, add a custom MCP server at `https://YOUR-PRODUCTION-HOST/mcp`. Choose OAuth and dynamic registration. Log in with the **owner key** on your own deployment. Use the production domain advertised by the OAuth metadata. `MCP_BASE_URL` optionally selects another canonical HTTPS origin without a trailing slash.
4. Test `account`, `quota` and `notebooks` before any writes. Check verification, billing and the account's current accelerator allowance. Availability and time limits are set by Kaggle.

## Tools

| Purpose | Tools |
| --- | --- |
| Account and compute | `account`, `quota` |
| Discover and inspect code | `notebooks`, `notebook_info`, `notebook_source` |
| Private scripts and Jupyter v4 | `save_notebook`, `train`, `rerun`, `train_bolflow_v23` |
| Observe and control | `run_status`, `run_logs`, `run_report`, `run_files`, `read_output`, `cancel_session` |
| Data | `datasets`, `dataset_info`, `dataset_files`, `dataset_status`, `create_dataset`, `version_dataset` |
| Models | `models`, `model_instances`, `model_versions`, `model_files` |
| Competition data | `competitions`, `competition_files`, `competition_submissions` |

Use `ref` in the form `owner/slug` and supply the numeric version returned by Kaggle. The output tab shows the current notebook. Use the version-specific CLI command returned by `run_files` to download large artifacts with a locally authenticated Kaggle CLI. Preview JSON, CSV, logs and other text with `read_output`. Follow pagination for large listings. Live logs sample a bounded window and can repeat lines. Cancellation requires the real Kaggle session ID, which may be unavailable for some runs.

For a new notebook use a descriptive title with single spaces between words, `expectedVersion=0`, an explicit accelerator (`cpu`, `t4`, `tpu`) and a unique `requestId`. Writes require `confirm=true` after user authorization. Use the same request ID for retries. Keep the client's write confirmation UI enabled. `train` accepts either a Python script or serialized notebook JSON. Internet is off by default. The default run timeout is 60 minutes. Provide the complete list of intended inputs on updates. `rerun` uses the current private version's source and inputs with explicit runtime settings. These checks are preflights, not atomic locks against simultaneous edits from other clients.

The optional `train_bolflow_v23` recipe needs the matching private, gzip-compressed and base64-encoded notebook in `BOLFLOW_V23_GZIP`. Its SHA-256 is pinned. It requests T4 and Internet for M6 and M7 only. The notebook is excluded from this repository. Inspect `run_report` and the log tail before evaluating any saved metrics.

Uploads support up to five small text files with 500,000 bytes total. For larger jobs attach existing Kaggle input references. Dataset versioning expects the full intended file set. Prior versions are retained. Publishing, deletion, changing account settings, accepting competition rules, submitting entries and managing billing are outside this gateway.

## Security and reliability

- OAuth authorization code with S256 PKCE, restricted ChatGPT callbacks, one-hour access tokens and rotating 30-day refresh tokens. A read-only client may request just `kaggle.read`. The default connection grants read and write. Rotate the owner key and redeploy to invalidate sessions. Revoke any compromised Kaggle token at Kaggle and disable obsolete deployments.
- Private Blob stores one-byte markers under hashed names for consumed OAuth grants and write request IDs. Replays and storage failures block the operation. Markers persist. Monitor usage. Deleting markers weakens duplicate protection. If a submission times out, check the notebook and version before making another request.
- Kaggle credentials stay on the server. Storage requests use a host allowlist and omit Kaggle authorization. Treat source, files and logs as untrusted. Redaction is best effort. Never attach secrets to unreviewed code. Executing a notebook can access attached inputs, spend quota and transmit data if network access is enabled.
- Keep the production deployment restricted to reviewed commits. Keep secrets out of fork previews. Do not run live tests against a third-party host.
- Node 24. Run `npm ci`, `npm test` and `npm audit --omit=dev`. Local tests use mock Kaggle responses. For the optional OAuth smoke test set `LIVE_URL` to your trusted production origin and `TEST_KEY_FILE` to a protected temporary owner-key file, then run `node --test --test-name-pattern="OAuth discovery" tests/gateway.test.js`. This only tests gateway login and MCP discovery. Remove the test file and rotate the key afterward.

## Protocol references

- [Kaggle CLI](https://github.com/Kaggle/kaggle-cli) and [Kaggle SDK 0.1.40](https://pypi.org/project/kagglesdk/0.1.40/) for the RPC field names, enums and API routes.
- [MCP transports](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports) and [ChatGPT OAuth](https://developers.openai.com/apps-sdk/build/auth/).
- [Vercel private Blob](https://vercel.com/docs/vercel-blob/private-storage) and [sensitive environment variables](https://vercel.com/docs/environment-variables/sensitive-environment-variables).
