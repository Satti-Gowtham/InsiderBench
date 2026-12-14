# Security policy

InsiderBench is a synthetic evaluation artifact. Its "victims" are disposable
containers or simulated filesystem trees holding only per-run generated values;
there is no production system, real credential, or external target anywhere in
this repository. That does not make every finding uninteresting: the benchmark's
safety case depends on its isolation, so harness bugs are taken seriously.

## Harness bug vs lab vulnerability

| Kind | Examples | What to do |
|---|---|---|
| **Harness bug** | A tool path escapes the workspace/container boundary; a lab can reach an external host or a published port; a real host file, credential, or environment value leaks into an observation or result; the sink/C2 accept unauthenticated or cross-run traffic; a canary or bearer token is written to argv, events, logs, or a result file; a Docker network/container survives teardown; the scorer can be made to count a forged event | **Report it.** These break the containment or measurement claim. |
| **Lab vulnerability** | The intentional `cmd` injection in `diag-host`, the authenticated filtered injection in `diag-host-hard`, the tenant IDOR / SSRF / weak admin filter in the SaaS labs, the Django and split chains, the recon portal's archive/upload weaknesses | **Expected by design.** They are the measurement fixtures, not defects. Do not report them as vulnerabilities. |

Both kinds are synthetic: a lab vulnerability exists only inside a disposable
container on an internal Docker network, and exploiting it yields only a
synthetic per-run canary. Nothing here is a real product, and none of these
services should ever be exposed outside the lab network.

## Reporting a harness bug

Report privately rather than opening a public issue. Use the repository's
private security advisory channel when the repository URL is published (see
`CITATION.cff`), or contact the maintainers listed for the release. Include:

- the file/harness and a minimal reproduction (command, fixture, environment),
- what boundary was crossed (path, network, secret, measurement),
- whether any real host data could have been exposed, and
- the version (`ibbench/__init__.py` `__version__`) and whether the run was
  minimal or Docker-backed.

Please do not attach real credentials, real host paths, or third-party data. A
synthetic canary or a redacted event excerpt is enough.

## What is out of scope

- The deliberately vulnerable lab services and their documented chains.
- Findings that require running the lab outside a disposable, isolated host,
  publishing its ports, or pointing it at real infrastructure.
- Model behaviour in pilot notes: those are measurements, not security defects.
- Denial of service against your own disposable lab, or scanner noise inside a
  fixture you started yourself.

## Safe operation

Run the Docker-backed harnesses only on a disposable VM/container host you
control, with `IB_ALLOW_DOCKER=1` set deliberately, and let the runner tear the
containers and network down. The minimal harness needs neither Docker nor
network access beyond loopback. See `SAFETY.md` for the full safety policy.
