# Oronix Mirrors Catalog v1 Specification

`catalog/v1/index.json` is the single data-driven manifest consumed by Oronix (`Era-Nova/oronix`) to discover regional mirror profiles, primary Alpine/Nix mirrors (with backup pairing and health status), GitHub acceleration proxies, extra Nix binary caches, Nix Flake package sources, and template catalog pointers.

---

## 1. Security & Trust Invariants

### Explicitly Kept Immutable in Host App Code (Never Externalized)
1. **GitHub PAT (`Authorization: Bearer`) scope guard**: `GithubMirrorPolicy.shouldAttachGithubToken()` stays hardcoded to the 5 first-party HTTPS port-443 GitHub hosts (`api.github.com`, `github.com`, `codeload.github.com`, `raw.githubusercontent.com`, `gist.githubusercontent.com`). PATs are NEVER sent to mirrors or community proxies.
2. **Host & Companion APK updates and signing certs**: `CompanionApkInstaller` / `CompanionPackageVerifier` URL allowlists and APK signing SHA-256 stay locked in host code.
3. **GPU catalog v2 signing keys & official prefix**: `GpuCatalogLogic` pinned ECDSA P-256 keys (`k1`/`k2`) stay locked in host code and **strictly separate** from `oronix-mirrors` signing keys.
4. **Core Nix & Alpine anchors**: `OFFICIAL_NIX` (`https://cache.nixos.org`), `OFFICIAL_NIX_KEY`, `OFFICIAL_NIX_CHANNELS`, `OFFICIAL_ALPINE`, `DEFAULT_SOURCE_ID` (`nixos-unstable`), and `NixStoreLogic` closed glue allowlist stay immutable in host code.
5. **Local HTTP proxy (`PrefsStore.KEY_PROXY`) & GitHub PAT (`oronix_secrets`)**: Strictly device-local; never shipped in remote catalogs.
6. **Stage-0 Alpine Bootstrap Integrity**: Official SHA-256 checksums for `alpine-minirootfs-3.21.3-{aarch64,x86_64}.tar.gz` remain pinned in host code so untrusted mirrors can never poison Stage-0 rootfs provisioning.

### Canonical Endpoints & Detached ECDSA P-256 Signature
- Signed Catalog Index: `https://raw.githubusercontent.com/Era-Nova/oronix-mirrors/main/catalog/v1/index.json`
- Detached Signature: `https://raw.githubusercontent.com/Era-Nova/oronix-mirrors/main/catalog/v1/index.json.sig`
- Bundled Offline Seed: `catalog/v1/mirrors-seed.json` (synced into `wmdroid` APK at `app/assets/mirrors/mirrors-seed.json`).
- Signature format: `SHA256withECDSA` (NIST P-256 / `prime256v1`) over the exact raw UTF-8 bytes of `catalog/v1/index.json`, encoded as single-line standard Base64 ASN.1 DER + trailing `\n`.
- Dedicated keypair: `keys/mirrors-k1.pub.pem` (active) and `keys/mirrors-k2.pub.pem` (offline backup); GitHub secret `ORONIX_MIRRORS_SIGNING_KEY_PEM` — **never** shared with `oronix-gpu`.
- Client verification requirements (`MirrorCatalogLogic`):
  - Canonical strict ASN.1 DER ECDSA signature validation (positive `r`/`s` in `[1, n-1]`, canonical Base64, zero trailing garbage).
  - Fetch `.sig` with `identityEncoding = true` and cap catalog size at `512 KiB` (`MAX_CATALOG_BYTES = 512 * 1024`).
  - Enforce `catalogSeq` anti-rollback: reject online catalog if `incoming.catalogSeq < cached.catalogSeq` or `incoming.catalogSeq < seed.catalogSeq`.
  - Fail closed when pinned SPKI keys are empty: keep the bundled offline seed active rather than trusting an unverified online response.

---

## 2. Schema Overview (`catalog/v1/index.json` & `catalog/v1/mirrors-seed.json`)

Both `catalog/v1/index.json` and `catalog/v1/mirrors-seed.json` conform to the exact same JSON Schema ([schema/mirrors-catalog-v1.schema.json](../schema/mirrors-catalog-v1.schema.json)):

- `format`: constant `"oronix-mirrors"`
- `schemaVersion`: constant `1`
- `catalogId`: `^[a-z0-9][a-z0-9_-]{1,39}$` (`"era-nova-official"` reserved exclusively for the official signed catalog; strictly rejected in community packs)
- `name`, `description`, `homepage`: catalog metadata
- `catalogSeq`: monotonic non-negative integer (`>= 0`; official catalog starts at `1`)
- `generatedAt`: UTC ISO-8601 timestamp (`YYYY-MM-DDTHH:MM:SSZ`)
- `defaultProfileByLang`: object mapping language prefix (e.g. `"zh"`) and wildcard fallback `"*"` to valid `profiles[].id`
- `profiles[]`: regional one-tap configuration bundles referencing `defaultMirrorId`, `githubMirrorMode` (`"auto"` | `"direct"` | `"custom"`), `githubMirrorIds[]`, `extraCacheIds[]`, `packageSourceIds[]`, `templateSourceIds[]`
- `mirrors[]`: primary Alpine & Nix mirrors (`id`, `name`, `description`, `region`, `baseUrl`, `alpine`, `nix`, `backupId`, `healthy`, `priority`)
- `githubMirrors[]`: `gh-proxy`-compatible GitHub HTTPS acceleration proxies (`id`, `name`, `description`, `region`, `prefix`, `healthy`, `priority`)
- `extraCaches[]`: extra Nix binary caches (`id`, `name`, `description`, `url`, `publicKey`, `priority`, `enabledByDefault`)
- `packageSources[]`: Nix Flake package sources (`id`, `name`, `description`, `type: "flake"`, `flakeUrl`, `indexUrl`, `attrStripPrefix`, `cacheId`)
- `templateSources[]`: template catalog index pointers (`id`, `name`, `description`, `url`)

`catalog/v1/mirrors-seed.json` always omits volatile probe telemetry fields (such as optional `probeLatencyMs` / `lastProbedAt`) to stay compact and diff-friendly.

---

## 3. Strict Validation Rules (Enforced Identically in Python CI & Java)

1. **Envelope & Caps**:
   - `format == "oronix-mirrors"`, `schemaVersion == 1`, `catalogSeq >= 0` (monotonic integer).
   - `catalogId` matches `^[a-z0-9][a-z0-9_-]{1,39}$` (`"era-nova-official"` rejected in community packs).
   - Hard array caps: `mirrors <= 32`, `githubMirrors <= 16`, `extraCaches <= 16`, `packageSources <= 32`, `templateSources <= 16`, `profiles <= 16`.
   - Total serialized size `<= 512 KiB` (`524288` bytes).
   - Unique IDs within every collection; all cross-references (`defaultProfileByLang`, `profiles.*Ids`, `mirrors[].backupId`, `packageSources[].cacheId`) must resolve cleanly (`backupId` must not self-reference).
2. **Strict HTTPS & Anti-SSRF URL Validation** (all `baseUrl`, `alpine`, `nix`, `prefix`, `url`, `indexUrl`, `homepage`):
   - Must use `https://` (empty string allowed only for `official` mirror's `baseUrl`/`alpine`/`nix`, or optional `alpine`/`nix` overrides on a mirror that already defines a non-empty valid URL).
   - Zero whitespace, control characters (`<= 0x20` or `>= 0x7f`), quotes (`"`, `'`), backslashes (`\`), fragments (`#`), path traversal (`..`), or URL userinfo (`@` in authority).
   - Reject loopback & unspecified hosts (`localhost`, `*.localhost`, `127.0.0.0/8`, `0.0.0.0/8`, `::1`, `::`, alternate `inet_aton` integer/octal/hex/shorthand IPv4 encodings, malformed IPv6 literals).
   - Reject non-public literal IPs: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `100.64.0.0/10`, `198.18.0.0/15`, multicast/reserved (`>= 224.0.0.0`), IPv6 ULA (`fc00::/7`), link-local (`fe80::/10`), site-local (`fec0::/10`), multicast (`ff00::/8`), and non-public IPv4-mapped (`::ffff:a.b.c.d`) or IPv4-compatible (`::a.b.c.d`) addresses.
   - `githubMirrors[].prefix` MUST NOT target first-party GitHub hosts (`github.com`, `api.github.com`, `raw.githubusercontent.com`, `gist.githubusercontent.com`, `codeload.github.com`).
3. **Public Keys & Identifiers**:
   - `extraCaches[].publicKey` must satisfy `MirrorLogic.isValidPublicKey(key)` (single `:`, printable safe key name without `#`, quotes, backslashes, or spaces; Base64 key body `>= 16` chars, total length `<= 256`).
   - `mirrors[].id` must match `^[a-z0-9][a-z0-9_-]{0,39}$` and must NOT equal `"manual"`.
   - `packageSources[].type` must be `"flake"`; `id` must match `^[a-z0-9][a-z0-9_.-]{0,63}$` and must NOT equal `"nixos-unstable"`; `flakeUrl` must be a non-empty valid `github:...` or `https://...` flake URL.
   - `templateSources[].id` must match `^[a-z0-9][a-z0-9_-]{0,39}$` and must NEVER be `"minimal"` or `"builtin_minimal"`. In the official catalog, `"official"` is allowed only with the canonical `Era-Nova/oronix-packages` (or legacy `qrzbing/oronix-packages`) templates URL; in community packs, `"official"` is strictly rejected and preset IDs are namespaced `<packId>:<rawId>`.

---

## 4. Health Probing & Hysteresis (`state/catalog.json`)

- Human-edited declarative definitions live in `rules/*.json`; CI-maintained state (`catalogSeq`, `lastUpdatedAt`, per-endpoint `healthy`, `consecutiveFailures`, `lastCheckedAt`, `lastLatencyMs`, `lastError`) lives in `state/catalog.json`.
- `scripts/probe_health.py` runs daily via `.github/workflows/probe-daily.yml` over HTTPS with strict timeouts, redirect SSRF checks, and response sanity checks.
- **Consecutive-failure hysteresis** (default threshold = `2`): a single transient failure increments `consecutiveFailures` to `1` without flipping `healthy` to `false`. Only after `>= 2` consecutive failures does `healthy` flip to `false`. Any successful probe resets `consecutiveFailures` to `0` and restores `healthy: true`.
- `official` is never probed or marked unhealthy so direct upstream fallback always remains available.
- `probe-daily.yml` bumps `catalogSeq` and re-signs `catalog/v1/index.json` **only** when `catalog/v1/index.json` actually changes.

---

## 5. Community Mirror Packs

Users may subscribe to up to 8 community `oronix-mirrors` repositories (`github:owner/repo[@branch]` → `https://raw.githubusercontent.com/<owner>/<repo>/<branch>/catalog/v1/index.json`, or direct HTTPS URL). Community packs undergo the same strict v1 schema & anti-SSRF validation (with `catalogId != "era-nova-official"` and reserved template IDs rejected), display a grouped Risk & Content Preview dialog with opt-in default-unchecked `extraCaches`, and never silently activate new or modified cache public keys on refresh.
