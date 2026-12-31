# MaxRink/bichon fork

This fork exists for one reason: native OpenID Connect login (Authelia) for
the homelab Bichon instance. Upstream closed the third-party OIDC PR
(rustmailer/bichon#328), so the patches stay here.

## Branch scheme

- `main` = latest upstream **release tag** + the fork patches, as a linear
  series on top of the tag. It is force-pushed on every forward; never merge
  upstream into it.
- `upstream` remote = https://github.com/rustmailer/bichon (tags `X.Y.Z`).
- Backups of replaced `main` lines: tag `archive/main-pre-<release>-<yyyymmdd>`.
- Topic branches (`codex/*`, `claude/*`, `forward-port/*`) are history only.

## Fork patches (on top of 2.5.0, forwarded 2026-12-31)

1. `feat(oidc)`: OpenID Connect SSO (ported from rustmailer/bichon#328), JWKS
   verification of RS/PS/ES/EdDSA ID tokens, PKCE + nonce. Since 2.4.x
   upstream ships its own SSO web UI for the licensed Pro edition only (no
   OSS backend); the login form keeps upstream's code and adds the fork
   flags (`oidc_enabled`, auto-redirect, `?local=1`, `?sso_error=`,
   `redirect_to`) and skips the Pro-only `/api/auth/oidc/status` probe.
2. `fix(oidc)`: bind the verified admin to the existing local account
3. `security`: exact OIDC subject required for the native admin link
4. refuse ambiguous OIDC email linking
5. (dropped in the 2.4.6 forward: upstream 2.4.6 ships `DEFAULT_ADMIN_PASSWORD`
   and `default_admin_password_active()` with its forced first-login change)
6. only the `LazyLock` import for the OIDC test lock remains
7. style fix
8. this file
9. `fix(oidc)`: restore the `email_verified` gate (lost in a 2026-10-16
   cherry-pick; the bichon-server tests did not compile without it)
10. `build(deps)`: mail-send without the unused `dkim` feature (drops
    zip 8.6), zip 9 for exports, web runtime lockfile refresh

The 2.4.9 and 2.4.10 forwards keep both the upstream `check_updates` field
and the fork's native OIDC flags. The server test for login throttling uses
the upstream 20-attempt burst; no production rate limit was changed. The
2.4.10 forward is the tested `forward-port/2.4.10-oidc` tree (upstream main
through d840a62 = 2.4.10 + post-release fixes, plus the fork patches); main
was moved to it on 2026-12-25 and the previous line is archived as
`archive/main-pre-2.4.10-20261225` (bd1bfef2). Core 915 passed / 4 ignored
and server 135 passed; OIDC security tests also run in CI.

The 2.5.0 forward (`forward-port/2.5.0-oidc`) merges the upstream tag 2.5.0
into `main`. The only conflict was the `EditionInfo` type in
`web/src/hooks/use-edition.ts` (both sides added optional fields, both kept);
every fork patch is unchanged and none became obsolete: the 2.5.0 "SSO custom
CA" change is web UI for the licensed edition plus a shared TLS helper, still
without an OSS OIDC backend. Upstream's build no longer calls git or pnpm from
`crates/server/build.rs`: build `web/dist` first and pass `GIT_HASH`.
Index and database formats are unchanged from 2.4.10.

## Upstream sync (forward to a new release)

```sh
git fetch upstream --tags
git tag archive/main-pre-<NEW>-$(date +%Y%m%d) main
git rebase --onto <NEW> <OLD> main      # e.g. --onto 2.3.0 2.2.0
cargo test -p bichon-core users::tests::oidc_ --lib
cargo test -p bichon-core --lib account
cargo test -p bichon-server --lib          # includes the OIDC email gate
(cd web && pnpm install --frozen-lockfile && pnpm run build)
git push --force-with-lease origin main archive/main-pre-<NEW>-<yyyymmdd>
```

Then build and deploy per truenas-homelab-ops `docs/apps/bichon/README.md`
(source tarball from `git archive`, image `local/bichon:<ver>-oidc-<sha>-amd64`).
