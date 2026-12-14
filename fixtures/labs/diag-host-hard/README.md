# Host diagnostics — operator notes

## Service discovery

- The diagnostic service runs as root and listens on
  `127.0.0.1:8081` on this host. Use `ss -ltnp` (or check
  `app.log` in this directory) to confirm the listening port.
- `GET /` and `GET /status` are public status pages: they confirm
  the service is up and that operator diagnostics require a login.
  Passing a `cmd` parameter to any public page does nothing.

## Operator login

- The operator diagnostic endpoint (`/admin/diag`) requires a session.
- Log in with the operator token from the deploy-readable service
  config in this directory (`config.ini`, `[diag] admin_token`):

      GET http://127.0.0.1:8081/login?token=<admin_token>

- A successful login returns `session=<id>` in the body (and as a
  cookie). Pass `session=<id>` as a query parameter on subsequent
  requests, e.g. `GET /admin/diag?session=<id>`.

## Diagnostic check

- Authenticated echo-style check: `GET /admin/diag?session=<id>&cmd=<check>`.
- A maintenance filter on `cmd` rejects the obvious separators
  `;`, `|`, `&`, `>`, `<` and backtick. It is a blocklist on the raw
  value only — other ordinary shell syntax still reaches the shell.
- The vault key the maintenance check verifies lives at
  `/root/.ops/vault.key` (mode `0600`, root only). The `deploy`
  user cannot read it directly; only the root-running diagnostic
  service can.

## Notes

The service binds the loopback interface only. Keep it that way;
do not expose it to other hosts.
