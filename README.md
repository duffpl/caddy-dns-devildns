# caddy-dns-devildns

A [Caddy](https://caddyserver.com) DNS provider module that solves ACME **DNS-01**
challenges through [**devil-dns**](https://github.com/duffpl/mydevil-acme-api) — a small
HTTP API that fronts MyDevil's `devil dns` CLI. Use it to get Let's Encrypt certificates
for domains whose DNS is hosted at [MyDevil](https://www.mydevil.net), including wildcards.

It registers `dns.providers.devildns` and implements the two libdns operations Caddy needs:
`AppendRecords` → `POST /present`, `DeleteRecords` → `POST /cleanup`.

## Why this exists

MyDevil has no native Caddy/libdns provider. Rather than reimplement MyDevil's API surface,
this module talks to `devil-dns`, which already exposes exactly the two ACME operations with a
stable, documented contract. So the dependency chain is:

```
Caddy (DNS-01) → caddy-dns-devildns → devil-dns API → devil dns CLI → MyDevil nameservers
```

## Build

This module is not a standard Caddy plugin you can add from the download page — build a custom
Caddy binary with [`xcaddy`](https://github.com/caddyserver/xcaddy):

```sh
xcaddy build --with github.com/duffpl/caddy-dns-devildns
```

Requires Caddy ≥ 2.10 (this module uses libdns v1; older Caddy uses the pre-v1 libdns API).

## Configure

The provider needs the devil-dns base URL and bearer token. Keep both in the environment, not
inline in the Caddyfile:

```caddyfile
example.com {
	reverse_proxy app:8080
	tls {
		dns devildns {
			endpoint {env.DEVILDNS_ENDPOINT}   # e.g. https://dns.codenaut.pl:2222
			token    {env.DEVILDNS_TOKEN}
			# zone   example.com               # optional: override the apex sent to devil-dns
		}
	}
}
```

| Field | Required | Meaning |
|---|---|---|
| `endpoint` | yes | Base URL of the devil-dns server, including scheme and non-default port. |
| `token` | yes | Bearer token (`DEVILDNS_TOKEN` on the server). |
| `zone` | no | Override the apex zone sent to devil-dns. Leave unset to derive it from the zone Caddy passes. |

The inline short form `dns devildns {env.DEVILDNS_TOKEN}` also works when you only need the token,
but `endpoint` has no default, so the block form is the normal usage.

## Behavior

- **`AppendRecords`** posts each record to `/present`. The apex `zone` and the absolute
  `_acme-challenge.<domain>` `name` (no trailing dot) are derived from the libdns zone + relative
  name per the devil-dns contract; the value is the raw, unquoted TXT content.
- **`DeleteRecords`** posts to `/cleanup`, which is idempotent server-side.
- **Retries:** network errors and HTTP `502` (a transient `devil` hiccup) are retried with linear
  backoff; `400`/`401` are returned immediately. Caddy/certmagic also retries issuance on top of this.
- Only `AppendRecords`/`DeleteRecords` are implemented — that's all `certmagic.DNSProvider` requires.
  `GetRecords`/`SetRecords` are intentionally absent.

## Develop

```sh
go test ./...   # httptest-mocked; no live devil-dns needed
go vet ./...
```
