# Oronix Mirrors (`Era-Nova/oronix-mirrors`)

English | [简体中文](README_zh.md) | [Oronix](https://github.com/Era-Nova/oronix)

The standalone, CI-probed, **ECDSA P-256 signed** mirror, acceleration proxy, binary cache, and package/template source registry for [Oronix](https://github.com/Era-Nova/oronix).

`oronix-mirrors` decouples volatile network acceleration endpoints and directory metadata from hardcoded Java lists in Oronix (`wmdroid`), mirroring the proven `Era-Nova/oronix-gpu` architecture:

- **Primary Alpine & Nix Mirrors** (`rules/mirrors.json`): Regional mirrors with explicit backup pairing (`backupId`) and CI-probed `healthy` status.
- **GitHub Acceleration Proxies** (`rules/github_mirrors.json`): Daily health-probed `gh-proxy` nodes with consecutive-failure hysteresis so dead proxies are pruned without releasing a new APK.
- **Extra Nix Binary Caches** (`rules/extra_caches.json`): Prebuilt Cachix endpoints and verified public keys (`honkai.cachix.org`).
- **Package & Template Source Directories** (`rules/package_sources.json`, `rules/template_sources.json`): Built-in Nix Flake sources and official template index pointers.
- **Regional Profiles** (`rules/profiles.json`): Locale-aware one-tap bundles (`zh` → `cn-default`, `*` → `global-official`).
- **Zero-Trust Security**: `catalog/v1/index.json` is signed over its exact UTF-8 bytes with a **dedicated ECDSA P-256 keypair** (`catalog/v1/index.json.sig`), strict `catalogSeq` anti-rollback, SSRF/private-IP rejection, and zero PAT leakage to proxies.
- **Offline Bootstrap**: Compact deterministic `catalog/v1/mirrors-seed.json` is bundled into the Oronix APK (`app/assets/mirrors/mirrors-seed.json`) so first launch never suffers a chicken-and-egg network dependency.

---

## Canonical Endpoints

| Artifact | URL |
| :--- | :--- |
| Signed Catalog Index (v1) | `https://raw.githubusercontent.com/Era-Nova/oronix-mirrors/main/catalog/v1/index.json` |
| Detached ECDSA P-256 Signature | `https://raw.githubusercontent.com/Era-Nova/oronix-mirrors/main/catalog/v1/index.json.sig` |
| Offline APK Seed (synced via `make sync-assets`) | `catalog/v1/mirrors-seed.json` |

---

## Repository Layout

| Path | Description |
| :--- | :--- |
| [spec/mirrors-catalog-v1.md](spec/mirrors-catalog-v1.md) | Frozen **Oronix Mirrors Catalog v1** contract, security boundaries, and validation rules |
| [schema/mirrors-catalog-v1.schema.json](schema/mirrors-catalog-v1.schema.json) | JSON Schema (Draft 2020-12) for `catalog/v1/index.json` and `catalog/v1/mirrors-seed.json` |
| [docs/MIRRORS.md](docs/MIRRORS.md) | Auto-generated **Mirrors, Proxies & Sources Reference** ([简体中文](docs/MIRRORS_zh.md)) |
| [rules/](rules/) | Declarative human-edited source of truth (`profiles.json`, `mirrors.json`, `github_mirrors.json`, `extra_caches.json`, `package_sources.json`, `template_sources.json`) |
| [state/catalog.json](state/catalog.json) | Monotonic `catalogSeq`, `lastUpdatedAt`, and daily CI health probe state (`mirrors`, `githubMirrors`) |
| [catalog/v1/](catalog/v1/) | Generated `index.json` (+ detached `index.json.sig` in CI) and compact deterministic `mirrors-seed.json` |
| [scripts/](scripts/) | Zero-dependency Python 3.10+ stdlib tooling (`common.py`, `build_catalog.py`, `probe_health.py`, `sign_catalog.py`, `gen_docs.py`) |
| [tests/](tests/) | Offline unit tests covering schema/SSRF validation, OpenSSL ECDSA signing, probe hysteresis, and doc generation |
| [keys/README.md](keys/README.md) | Dedicated ECDSA P-256 key provisioning & rotation guide (strictly separate from `oronix-gpu`) |

---

## Local Verification & Contribution Workflow

Zero third-party Python packages required (Python 3.10+ and `openssl` only):

```bash
# Run all offline unit tests (validation, OpenSSL ECDSA signing, mocked health probe, docs)
make test

# Validate all rules/*.json, state/catalog.json, URL/SSRF/pubkey/ID constraints
make validate

# Regenerate offline mirrors-seed.json and bilingual docs (for rules/ PRs; leaves index.json untouched)
make seed docs

# Regenerate full catalog/v1/index.json and catalog/v1/mirrors-seed.json
make catalog

# Check for seed, docs, or catalog drift
make check-seed check-docs check-catalog
```

### Proposing a Mirror, Proxy, or Source Change

1. Edit the appropriate declarative JSON file under `rules/`.
2. Run `make seed docs && make validate && make test` locally.
3. Open a Pull Request — `pr-validate.yml` verifies all rules, seed/doc drift, and unit tests.
4. On merge to `main`, `publish-catalog.yml` automatically rebuilds `catalog/v1/index.json`, increments `catalogSeq` if `index.json` changed, signs it with `ORONIX_MIRRORS_SIGNING_KEY_PEM`, and verifies it against `keys/mirrors-k1.pub.pem`.

---

## Community Mirror Packs

Community maintainers can fork or publish any static HTTPS JSON conforming to [schema/mirrors-catalog-v1.schema.json](schema/mirrors-catalog-v1.schema.json) with a unique non-reserved `catalogId` (never `"era-nova-official"`). Oronix users subscribe with an explicit risk-preview dialog where extra Nix binary caches require opt-in approval and GitHub PATs remain strictly locked to first-party GitHub hosts.

---

## License

MIT — see [LICENSE](LICENSE).
