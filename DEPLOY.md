# DEPLOY.md

## 目标

这份文档用于把 `proxy-asset-manager` 快速部署到一台新服务器上，适合：
- 临时迁移
- 新机冷启动
- 手工运维部署

默认采用：
- Python venv
- `pip install -e .`
- 本地 JSON store

---

## 1. 系统要求

建议环境：
- Linux
- Python 3.9+
- Git

可选：
- `maxminddb`（如果你要用 MMDB ASN）

---

## 2. 拉取项目

> git clone https://github.com/lbjxr/proxy-asset-manager.git
> cd proxy-asset-manager

---

## 3. 创建虚拟环境并安装

### 标准安装

> python3 -m venv .venv
> source .venv/bin/activate
> pip install -U pip
> pip install -e .

### 如果要支持 MMDB ASN

> pip install -e '.[mmdb]'

---

## 4. 最小验证

### 查看帮助

> .venv/bin/python -m proxy_asset_manager.cli --help

### 跑自检

> .venv/bin/python -m proxy_asset_manager.cli self-test --level smoke

### 跑一个 IP 分析

> .venv/bin/python -m proxy_asset_manager.cli analyze target 120.209.18.162 --label smoke

---

## 5. 数据存储

默认 store 路径由 CLI 参数决定；建议显式指定：

> mkdir -p data
> .venv/bin/python -m proxy_asset_manager.cli --store ./data/assets.json asset list

如果你长期运行，建议统一使用：
- `./data/assets.json`

---

## 6. MMDB 文件（可选）

如果你要启用 ASN MMDB：

> .venv/bin/python -m proxy_asset_manager.cli --store ./data/assets.json import asn mmdb /path/to/GeoLite2-ASN.mmdb --name geolite-mmdb

然后：

> .venv/bin/python -m proxy_asset_manager.cli --store ./data/assets.json asn lookup-ip 1.1.1.1 --source geolite-mmdb

---

## 7. MaxMind Web（可选）

如果你使用 MaxMind Web API：

> export MAXMIND_ACCOUNT_ID='your-account-id'
> export MAXMIND_LICENSE_KEY='your-license-key'
> export MAXMIND_TIMEOUT_SECONDS='10'

然后：

> .venv/bin/python -m proxy_asset_manager.cli --store ./data/assets.json import asn maxmind --name maxmind-web

---

## 8. 常用启动方式

### 直接用 CLI

> .venv/bin/python -m proxy_asset_manager.cli --store ./data/assets.json analyze target 211.70.128.15 --label prod-check

### 或安装后直接用 `pam`

> source .venv/bin/activate
> pam --store ./data/assets.json analyze target 211.70.128.15 --label prod-check

---

## 9. 一键部署脚本

项目已附带脚本：

> ./scripts/deploy_local.sh

默认行为：
- 创建 `.venv`
- 安装项目
- 可选安装 `mmdb` 依赖
- 创建 `data/`
- 可选跑 smoke self-test

### 示例

#### 标准部署

> ./scripts/deploy_local.sh

#### 带 MMDB 依赖

> INSTALL_MMDB=1 ./scripts/deploy_local.sh

#### 部署后顺手跑自检

> RUN_SMOKE_TEST=1 ./scripts/deploy_local.sh

#### 自定义 store

> STORE_PATH=./data/assets.json ./scripts/deploy_local.sh

---

## 10. 升级

如果服务器上已经有旧版本：

> cd proxy-asset-manager
> git pull
> source .venv/bin/activate
> pip install -e .

如果有 MMDB 依赖：

> pip install -e '.[mmdb]'

然后建议再跑一次：

> pam self-test --level smoke

---

## 11. 建议

如果你准备长期放在另一台服务器跑，我建议至少保留这些目录：
- `data/`
- `examples/`
- `docs/`

并定期备份：
- `data/assets.json`

如果后面你要，我可以再补：
- `systemd` service 示例
- `Dockerfile`
- `docker-compose.yml`
- 生产环境部署说明
