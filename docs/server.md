# Server

The server stores reports, keeps a history, checks projects again on a schedule
and shows everything in a dashboard. It needs PostgreSQL and Redis or Valkey.

## Try it

```bash
cp .env.example .env
```

Set `POSTGRES_PASSWORD` in `.env`, then:

```bash
docker compose up --build
```

The dashboard is on <http://localhost:3000>. Log in with the admin token: the
value of `DEPCHECK_ADMIN_TOKEN`, or else the one the server prints once:

```bash
docker compose logs server
```

## Settings

| Variable                          | Default            | Meaning                                                                   |
| --------------------------------- | ------------------ | ------------------------------------------------------------------------- |
| `DATABASE_URL`                    | required           | PostgreSQL connection string                                              |
| `REDIS_URL`                       | required           | Redis connection string                                                   |
| `HOST`, `PORT`                    | `0.0.0.0`, `3000`  | Address to listen on                                                      |
| `DEPCHECK_ROLE`                   | `all`              | `api`, `worker`, or `all` for both in one process                         |
| `DEPCHECK_ADMIN_TOKEN`            | generated          | Admin token of the first organisation, at least 24 characters             |
| `DEPCHECK_ORGANIZATION`           | `Default`          | Name of the first organisation                                            |
| `DEPCHECK_INSECURE_COOKIES`       | `false`            | Allow logins without HTTPS. For local use only                            |
| `DEPCHECK_TRUSTED_PROXIES`        | `0`                | Number of proxies in front whose forwarding headers are believed          |
| `DEPCHECK_SCAN_CONCURRENCY`       | `4`                | Scans at the same time per worker                                         |
| `DEPCHECK_REFRESH_HOURS`          | `24`               | How often projects are checked again; `0` turns it off                    |
| `DEPCHECK_KEEP_REPORTS`           | `100`              | Reports kept per project                                                  |
| `DEPCHECK_MAX_BODY_MB`            | `256`              | Largest request after decompression. 10,000 dependencies need about 80 MB |
| `DEPCHECK_ALLOW_PRIVATE_WEBHOOKS` | `false`            | Let webhooks reach private networks                                       |
| `DEPCHECK_CACHE_DIR`              | `/cache` in Docker | Offline advisory database                                                 |
| `LOG_LEVEL`                       | `info`             | `fatal`, `error`, `warn`, `info`, `debug` or `silent`                     |

`GITHUB_TOKEN`, `GITLAB_TOKEN` and `NVD_API_KEY` work as on the
[command line](cli.md#environment-variables).

## Production

- **Use HTTPS.** Put a reverse proxy in front, set `DEPCHECK_TRUSTED_PROXIES=1`
  and leave `DEPCHECK_INSECURE_COOKIES` off.
- **Back up PostgreSQL.** It holds everything of value. Redis holds the job
  queue and caches; give it persistence and the `noeviction` policy.
- **Scale** by running processes with `DEPCHECK_ROLE=api` and `worker`
  separately. Both can run several times.
- **Probe** `/healthz` for liveness and `/readyz` for the connection to
  PostgreSQL and Redis. Workers answer them too.
- **Upgrade** by starting the new version. It migrates the database first;
  `depcheck-server migrate` does only that.
- **More organisations** are created with
  `depcheck-server create-organization <name>`. They see nothing of each other.

In the container image, commands go after the image name, for example
`docker compose run --rm server migrate`.

## Projects

Projects are created when the first report arrives, or in the dashboard. There
are two ways to fill them:

1. **Upload a report** from CI. The scan runs where the code is; the server only
   gets the result. Use `server-url` of the [action](github-action.md#inputs), or:

   ```bash
   DEPCHECK_TOKEN=dck_… depcheck scan --push https://depcheck.example.com --project shop
   ```

2. **Let the server scan** manifests and lockfiles that you send through the
   dashboard or the API. It does not see source code, so it cannot detect unused
   packages. Projects filled this way are checked again every
   `DEPCHECK_REFRESH_HOURS`.

Only reports of the default branch, once set, change the current state of a
project. Others appear in its history.

## Policies

Admins can set a policy for the organisation and another one for single
projects, which replaces it. It contains the parts `rules`, `health` and
`exceptions` of the [configuration](configuration.md) as JSON. A policy on the
server overrides the result that an uploaded report came with; without one, the
report stands as it is.

## Access

Everything needs an API token, which belongs to one organisation and has a role:

| Role     | May                                                              |
| -------- | ---------------------------------------------------------------- |
| `reader` | see everything except tokens and webhooks                        |
| `writer` | also upload reports, start scans, and create and change projects |
| `admin`  | also delete projects and manage policies, webhooks and tokens    |

Tokens are stored as hashes and shown only on creation. The dashboard exchanges
a token for a session cookie that lasts seven days. Revoking the token ends its
sessions.

## REST API

The [reference](reference/api.md) lists every endpoint. A running server
describes itself as OpenAPI at `/api/v1/openapi.json`. The [SDK](sdk.md) has a
typed client.

```bash
curl -H "Authorization: Bearer $DEPCHECK_TOKEN" http://localhost:3000/api/v1/projects
```

- **Errors** have the form `{ "error": { "code": "NOT_FOUND", "message": "…" } }`.
- **Lists** return `items` and `nextCursor`. Pass the latter as `cursor` to get
  the next page; `null` means there is none.
- **Limits** are 600 requests a minute per token. After that the answer is 429
  with a `retry-after` header.
- **Large bodies** can be sent with `content-encoding: gzip`.

## Webhooks

| Event               | Sent when                                                                            |
| ------------------- | ------------------------------------------------------------------------------------ |
| `scan.completed`    | A scan has finished                                                                  |
| `policy.failed`     | It violates the policy. Contains up to 50 `violations`                               |
| `vulnerability.new` | It has advisories that the previous one had not. Contains up to 50 `vulnerabilities` |

```json
{
  "event": "vulnerability.new",
  "createdAt": "2026-12-22T19:00:00.000Z",
  "project": { "id": "…", "name": "shop" },
  "scan": { "id": "…", "status": "completed", "policyStatus": "fail" },
  "vulnerabilities": [
    {
      "id": "GHSA-r5fr-rjxr-66jc",
      "severity": "high",
      "summary": "…",
      "dependency": "npm:lodash@4.17.20",
      "recommendedVersion": "4.18.1"
    }
  ]
}
```

`scan` has the same fields as in the API; the example is shortened.

Each delivery has a header `x-depcheck-signature: t=<seconds>,v1=<hex>`, where
`v1` is the HMAC-SHA256 of `<seconds>.<raw body>` with the secret shown on
creation. Compare it before trusting a request, and refuse old timestamps.
[`verifyWebhook`](sdk.md#webhooks) does both.

Any 2xx answer counts as delivered. Otherwise DepCheck tries again, up to six
times with growing pauses. `x-depcheck-delivery` stays the same across attempts,
so receivers can recognise repeats. Redirects are not followed, and private
addresses are refused by default.
