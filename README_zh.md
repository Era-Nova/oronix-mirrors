# Oronix Mirrors（`Era-Nova/oronix-mirrors`）

[English](README.md) | 简体中文 | [Oronix](https://github.com/Era-Nova/oronix)

[Oronix](https://github.com/Era-Nova/oronix) 专属的独立镜像站、GitHub 加速节点、二进制缓存与软件/模板源注册中心，采用 **CI 每日健康探测 + ECDSA P-256 离线验签** 架构。

本仓库参照 `Era-Nova/oronix-gpu` 的成熟范式，将易变的网络加速节点与目录元数据从 Oronix Android 客户端（`wmdroid`）的硬编码 Java 列表中彻底解耦：

- **Alpine / Nix 主镜像与备选配对**（`rules/mirrors.json`）：声明区域镜像、`backupId` 备选配对及由 CI 探测维护的 `healthy` 状态。
- **GitHub 公共加速反代池**（`rules/github_mirrors.json`）：CI 每日探测并引入连续失败滞回阈值（默认连续 2 次失败才标为不健康），失效节点自动摘除，**无需发新版 APK**。
- **内置额外 Nix 二进制缓存**（`rules/extra_caches.json`）：预构建 Cachix 地址与公钥（如 `honkai.cachix.org`）。
- **软件源与模板源目录**（`rules/package_sources.json`、`rules/template_sources.json`）：官方 Nix Flake 软件源与模板目录指针。
- **区域一键配置方案**（`rules/profiles.json`）：按语言自动选择默认方案（`zh` → `cn-default`，`*` → `global-official`）。
- **零信任安全保障**：`catalog/v1/index.json` 原始 UTF-8 字节使用 **独立专属 ECDSA P-256 密钥**（`catalog/v1/index.json.sig`，绝不复用 `oronix-gpu` 私钥）签名，客户端强制校验 `catalogSeq` 防回滚、SSRF/内网地址拦截，且 GitHub PAT 绝不发送给任何镜像或代理。
- **离线种子冷启动**：精简且确定性的 `catalog/v1/mirrors-seed.json` 通过 `make sync-assets` 打包进 APK（`app/assets/mirrors/mirrors-seed.json`），首次离线启动零鸡生蛋依赖。

---

## 官方发布地址

| 产物 | 地址 |
| :--- | :--- |
| 签名目录索引（v1） | `https://raw.githubusercontent.com/Era-Nova/oronix-mirrors/main/catalog/v1/index.json` |
| 分离式 ECDSA P-256 签名 | `https://raw.githubusercontent.com/Era-Nova/oronix-mirrors/main/catalog/v1/index.json.sig` |
| APK 离线种子（由 `make sync-assets` 同步） | `catalog/v1/mirrors-seed.json` |

---

## 目录结构

| 路径 | 说明 |
| :--- | :--- |
| [spec/mirrors-catalog-v1.md](spec/mirrors-catalog-v1.md) | 冻结的 **Oronix Mirrors Catalog v1** 契约、安全边界与校验规则 |
| [schema/mirrors-catalog-v1.schema.json](schema/mirrors-catalog-v1.schema.json) | `catalog/v1/index.json` 与 `catalog/v1/mirrors-seed.json` 的 JSON Schema（Draft 2020-12） |
| [docs/MIRRORS_zh.md](docs/MIRRORS_zh.md) | 自动生成的 **镜像站、加速节点与软件/模板源清单**（[English](docs/MIRRORS.md)） |
| [rules/](rules/) | 人工维护的声明式规则唯一真相源（`profiles.json`、`mirrors.json`、`github_mirrors.json`、`extra_caches.json`、`package_sources.json`、`template_sources.json`） |
| [state/catalog.json](state/catalog.json) | 单调递增 `catalogSeq`、`lastUpdatedAt` 与每日 CI 健康探测状态（与 `rules/` 隔离） |
| [catalog/v1/](catalog/v1/) | 生成的 `index.json`（CI 签名产出 `index.json.sig`）与精简离线种子 `mirrors-seed.json` |
| [scripts/](scripts/) | 零第三方依赖 Python 3.10+ 标准库工具链（校验、构建、健康探测、ECDSA 签名、文档生成） |
| [tests/](tests/) | 全离线单元测试（契约与 SSRF 校验、OpenSSL ECDSA 验签、探测滞回状态机、文档漂移检查） |
| [keys/README.md](keys/README.md) | 独立 ECDSA P-256 签名密钥初始化与轮换指南 |

---

## 本地校验与贡献

仅需 Python 3.10+ 与 `openssl`（零第三方 Python 依赖）：

```bash
make test           # 运行全部离线单元测试（校验、OpenSSL 验签、健康探测模拟、文档生成）
make validate       # 校验 rules/、state/ 及全部 URL/SSRF/公钥/保留 ID 约束
make seed docs      # 仅更新 mirrors-seed.json 与自动生成的 docs/MIRRORS*.md（不触碰已签名 index.json）
make catalog        # 重新生成 catalog/v1/index.json 与 catalog/v1/mirrors-seed.json
make check-seed     # 检查 mirrors-seed.json 是否存在漂移
make check-docs     # 检查 docs/MIRRORS*.md 是否存在漂移
make check-catalog  # 检查 index.json 与 mirrors-seed.json 是否与 rules/ 和 state/ 一致
```

### 提交镜像或源配置变更

1. 修改 `rules/` 下对应的声明式 JSON 文件。
2. 本地执行 `make seed docs && make validate && make test`。
3. 提交 Pull Request；合并至 `main` 后，`publish-catalog.yml` 会自动递增 `catalogSeq`、重新生成目录并使用 `ORONIX_MIRRORS_SIGNING_KEY_PEM` 签名发布。

### 维护者一次性密钥配置

请按 [keys/README.md](keys/README.md) 生成**独立专属**的 ECDSA P-256 密钥对（绝不复用 `oronix-gpu` 私钥），将私钥存入 GitHub Secret `ORONIX_MIRRORS_SIGNING_KEY_PEM`，并提交 `keys/mirrors-k1.pub.pem`（及离线冷备公钥 `keys/mirrors-k2.pub.pem`）。

---

## 许可证

MIT — 详见 [LICENSE](LICENSE)。
