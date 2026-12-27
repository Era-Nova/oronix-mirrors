# Mirrors Catalog Signing Keys (`ECDSA P-256`)

`catalog/v1/index.json` is signed with **ECDSA P-256 (`SHA256withECDSA`)** over its exact raw UTF-8 bytes, producing a detached signature at `catalog/v1/index.json.sig` (single-line standard Base64-encoded ASN.1 DER signature + `\n`).

> **CRITICAL — KEY ISOLATION REQUIREMENT:**
> You MUST generate a **DEDICATED** ECDSA P-256 keypair exclusively for `Era-Nova/oronix-mirrors`.
> **NEVER reuse `Era-Nova/oronix-gpu`'s private signing key (`ORONIX_GPU_SIGNING_KEY_PEM`).**
> Compromising or rotating mirror catalog signing credentials must never affect GPU native binary signing trust, and vice versa.

## Why Sign the Mirrors Catalog?

Oronix fetches `catalog/v1/index.json` over third-party GitHub mirror proxies in China. Because the catalog distributes primary Alpine/Nix mirror URLs, GitHub acceleration proxies, extra Nix binary caches (`extra-trusted-public-keys`), and flake/template directories, an unsigned catalog could be silently tampered with in transit to inject a malicious cache key or hijack package downloads. Verifying `catalog/v1/index.json.sig` against pinned Era-Nova public keys (plus monotonic `catalogSeq` anti-rollback) keeps mirror catalog updates zero-trust.

## Initial Key Provisioning (One-Time Maintainer Setup)

Generate a dedicated primary keypair and an offline cold-backup keypair for future key rotation:

```bash
# 1. Generate dedicated primary ECDSA P-256 keypair (NEVER reuse oronix-gpu's private key!)
openssl ecparam -name prime256v1 -genkey -noout -out mirrors-primary.key
openssl ec -in mirrors-primary.key -pubout -out keys/mirrors-k1.pub.pem

# 2. Generate dedicated offline cold-backup keypair for key rotation
openssl ecparam -name prime256v1 -genkey -noout -out mirrors-backup.key
openssl ec -in mirrors-backup.key -pubout -out keys/mirrors-k2.pub.pem
```

1. Store the PEM contents of `mirrors-primary.key` in this repository's GitHub Actions Secrets (or a `main`-restricted GitHub Environment) as **`ORONIX_MIRRORS_SIGNING_KEY_PEM`**.
2. Delete `mirrors-primary.key` and `mirrors-backup.key` from local working trees (store encrypted offline backups of both private keys). Never commit any private `*.key` file.
3. Commit `keys/mirrors-k1.pub.pem` and `keys/mirrors-k2.pub.pem` to this repository.
4. Export their compact SPKI Base64 values and pin them in Oronix (`MirrorCatalogLogic.PINNED_CATALOG_PUBKEYS_SPKI_B64`):

```bash
python3 scripts/sign_catalog.py spki --public-key keys/mirrors-k1.pub.pem
python3 scripts/sign_catalog.py spki --public-key keys/mirrors-k2.pub.pem
```

> Until `keys/mirrors-k1.pub.pem` and `ORONIX_MIRRORS_SIGNING_KEY_PEM` are provisioned, Oronix fails closed on online catalog signature verification and stays functional using the bundled offline `app/assets/mirrors/mirrors-seed.json`.

## Local Sign / Verify Commands

```bash
# Sign catalog/v1/index.json -> catalog/v1/index.json.sig
python3 scripts/sign_catalog.py sign \
  --input catalog/v1/index.json \
  --output catalog/v1/index.json.sig \
  --private-key /path/to/mirrors-primary.key

# Verify against pinned public key
python3 scripts/sign_catalog.py verify \
  --input catalog/v1/index.json \
  --signature catalog/v1/index.json.sig \
  --public-key keys/mirrors-k1.pub.pem
```
