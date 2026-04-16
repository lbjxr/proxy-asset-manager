# Proxy Asset Manager (V0.22)

一个用于**自有/授权资产治理**的轻量 CLI 项目:管理 domain / ip / proxy_endpoint 资产,支持 ASN enrichment、主动探测、批量任务,以及真实资产数据源导入适配器。

> ⚠️ 合规声明:本项目仅用于你拥有或明确授权的资产,不用于未授权第三方扫描、探测或滥用。

## 功能清单(当前版本)

- 域名 TLS 校验(CN / SAN / 有效期 / 名称匹配)
- 从 IP 提取证书信息(支持可选 SNI)
- 资产入库到本地 JSON(简单可靠)
- 列出资产库存
- GeoLite2 ASN CSV / MMDB / MaxMind Web source 管理
- IP 资产 ASN enrichment(单次 + 批量)
- 单个 IP ASN 查询
- 主动探测(单次 + 批量)
  - DNS 解析探测(A/AAAA)
  - PTR 反向解析
  - HTTP/HTTPS 标题与 Server 头探测
  - HTTPS 代理可用性检查(CONNECT 连通性、目标证书、可选出口 IP)
- 批量导入资产(JSON 主路径,CSV 兼容)
- 真实资产导入适配器(通用 importer/adaptor 层)
  - 支持 `local_json` 与 `http_json` 适配器
  - 支持路径映射(`*_path`)将外部记录映射为 domain/ip/proxy_endpoint
  - 支持基础鉴权(Bearer / 自定义 Header)
  - 支持导入幂等(按 `type+value` upsert 去重)
  - 支持分页 API 适配(`next_page_url` / `page+size`)
  - 每次导入生成 `import_job_id` 并写入审计记录
  - 支持 dry-run/正式导入的清晰摘要(created/updated/unchanged/failed)
- 本地分页回归命令(第十三轮)
  - 内置可运行 HTTP fixture(可控样例数据)
  - 同时覆盖 `next_page_url` 和 `page+size` 两种分页模式
  - 提供正式 CLI 命令 `pam import assets regression`(一键启动 fixture + 回归 + 断言摘要)
  - 保留一键脚本 `scripts/run_pagination_regression.sh` 作为轻量封装入口
- 统一自检命令(第十四轮:CI / 自检命令化)
  - 新增 `pam self-test`,统一收拢关键 smoke / regression 检查
  - 至少覆盖:CLI 基础可用性、分页 importer 回归、store/规则/发现链路最小检查
  - 支持级别切换(`--level smoke/full`)与 suite 选择(`--suites ...`)
  - 支持结构化 JSON 输出到文件(`--output`),适合本地与 CI 消费
- 批量任务摘要统一写入 store(成功/失败/跳过统计 + 失败明细)
- 域名反推 / 关联发现(被动线索聚合 + 规则过滤层)
  - 覆盖 PTR、HTTP 默认页指纹、Server 头、TLS/SNI 行为摘要、ASN/IP 段上下文
  - 新增被动增强源接入层(passive enrichment framework)
  - 已支持本地被动线索文件源（`local_clue_file`）与 CT Log 公开源（`ct_log` / `crt.sh` JSON）
  - 增强结果纳入 discovery candidates,作为新的 source/reason/confidence 信号
  - 候选过滤:排除 localhost、内网保留后缀、默认页品牌词噪声
  - 支持自定义白名单/黑名单/偏好模式规则(本地 JSON + store 持久化)
  - 每个候选保留过滤前后状态、过滤原因、打分修正明细
- 规则版本化与回滚
  - discovery rules 每次 set/rollback 自动写入版本历史
  - 支持查看历史版本与回滚到指定版本
- discovery explain 压缩视图
  - 输出更适合报表/API/UI 的 summary + candidates 紧凑结构
- 被动增强候选与真实资产交叉归并 + 人工确认流转（第十八轮）
  - 支持按 IP 将 discovery/passive 候选与 `domain/ip/proxy_endpoint` 资产交叉匹配
  - 自动状态保留三类：`confirmed` / `high_suspect` / `manual_review`
  - 新增人工状态流转：`confirmed` / `rejected` / `ignored` / `needs_review`
  - 支持对单条归并项人工确认/驳回/忽略并记录原因、时间、来源、操作者、历史
  - 归并结果落库到 `reconciliations[]`，并提供 explain 友好摘要与待处理视图
- 人工 confirmed 结果反哺资产库（第十九轮）
  - 提供显式反哺命令（默认不自动写库）
  - 支持 domain 资产创建/更新（幂等 upsert）
  - 支持补齐 `proxy_endpoint.default_target_host`
  - 支持建立 `ip/domain/proxy_endpoint` 关系并保持幂等
  - 反哺动作、来源、时间、原因与 human review 审计关联并可查询
- 统一分析入口（第二十二轮：裸 IP TLS 证书候选自动回流）
  - `pam analyze target` 输入契约固定：`ip` 必填、`domain` 可选，控制项统一收敛到 `input.controls`
  - 输出契约固定为：`input/domain_probe/ip_tls_probe/signals/discovery/reconciliation/errors/meta`
  - 状态统一为 `success|partial|failed`（子块含 `skipped`），降低前端分支复杂度
  - 提供 `pam analyze schema`（可 `--output` 导出 JSON）用于 Web/API 联调
  - 新增 `ip_tls_probe`：自动吸收裸 IP TLS 握手中的 `subject_cn/san_dns`
  - 裸 IP TLS 证书提取以“提取证书元数据”为目标，不要求 IP 名称校验通过；域名证书校验仍保持严格
  - 对 wildcard 证书名（如 `*.ahstu.edu.cn`）做归一化回流：保留根域名候选并标注 wildcard 来源
  - 继续支持 `pam analyze list` 与 `analyses[]` 审计记录

## 项目结构

```text
proxy-asset-manager/
├── README.md
├── pyproject.toml
├── docs/
│   ├── requirements.md
│   └── design.md
├── examples/
│   ├── sample_assets.json
│   ├── sample_asn_blocks.csv
│   ├── sample_batch_assets.json
│   ├── sample_batch_assets.csv
│   ├── discovery_rules.sample.json
│   ├── external_source_assets.json
│   ├── importer_local_json.sample.json
│   ├── importer_http_json.sample.json
│   ├── importer_http_json_header_auth.sample.json
│   ├── importer_http_json_paged.sample.json
│   ├── passive_clues.sample.json
│   ├── pagination_fixture_data.json
│   ├── importer_http_json_next_page_fixture.sample.json
│   └── importer_http_json_page_size_fixture.sample.json
├── scripts/
│   ├── deploy_local.sh
│   └── run_pagination_regression.sh
└── proxy_asset_manager/
    ├── __init__.py
    ├── cli.py
    ├── importers.py
    ├── passive_enrichment.py
    ├── pagination_fixture_server.py
    ├── regression.py
    ├── self_test.py
    ├── tls_checks.py
    ├── probes.py
    ├── store.py
    ├── asn.py
    └── services.py
```

## 部署

- 快速部署说明见：`DEPLOY.md`
- 一键部署脚本：`scripts/deploy_local.sh`

## 安装与依赖

```bash
cd /root/.openclaw/workspace/tmp/projects/proxy-asset-manager
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

### MMDB 可选依赖

```bash
pip install -e '.[mmdb]'
# 或
pip install maxminddb
```

## MaxMind Web 配置(环境变量)

```bash
export MAXMIND_ACCOUNT_ID='你的账号ID'
export MAXMIND_LICENSE_KEY='你的LicenseKey'
export MAXMIND_TIMEOUT_SECONDS='10'  # 可选,默认 10 秒
```

> 不要把凭据写进代码、README、示例文件、shell 历史或提交记录。

## 命令速览

### 1) 基础资产管理

```bash
pam asset add-domain example.com --owner self --notes "main ingress"
pam asset add-ip 93.184.216.34 --sni example.com --owner self --notes "edge ip"
pam asset add-proxy-endpoint 127.0.0.1:8080 --owner self --notes "corp proxy"
pam asset list
```

### 2) ASN source 导入与管理

```bash
pam import asn csv ./examples/sample_asn_blocks.csv --name local-csv
pam import asn mmdb /path/to/GeoLite2-ASN.mmdb --name geolite-mmdb
pam import asn maxmind --name maxmind-web
pam import asn list
```

### 3) ASN 查询与 enrichment

```bash
pam asn lookup-ip 1.1.1.1
pam asn lookup-ip 1.1.1.1 --provider maxmind
pam asn lookup-ip 1.1.1.1 --source maxmind-web

pam asset enrich-asn
pam asset enrich-asn --provider maxmind
pam asset enrich-asn --source geolite-mmdb --force
```

### 3.5) 真实资产导入适配器（V0.16）

```bash
# 先 dry-run(仅拉取+映射,不写入 store)
pam import assets external ./examples/importer_local_json.sample.json --dry-run

# 正式导入(写入 store,按 type+value upsert 去重,并记录 import_job_id)
pam import assets external ./examples/importer_local_json.sample.json

# 查看导入审计任务历史(import jobs)
pam import assets jobs

# HTTP JSON API 适配器示例(Bearer)
export PAM_IMPORT_BEARER_TOKEN='replace-with-your-token'
pam import assets external ./examples/importer_http_json.sample.json --dry-run

# HTTP JSON API 适配器示例(自定义 Header)
export PAM_IMPORT_API_KEY='replace-with-your-api-key'
pam import assets external ./examples/importer_http_json_header_auth.sample.json --dry-run

# HTTP JSON 分页 API 适配示例(page+size)
pam import assets external ./examples/importer_http_json_paged.sample.json --dry-run

# 启动本地分页回归测试服务(可单独调试)
pam import assets fixture-serve --host 127.0.0.1 --port 18080 \
  --dataset ./examples/pagination_fixture_data.json

# 一键回归(推荐):自动启动 fixture,执行 next/page-size 两种模式 dry-run + commit,并输出断言摘要
pam --store /tmp/pam-r13-regression-store.json import assets regression \
  --host 127.0.0.1 --port 18080 \
  --dataset ./examples/pagination_fixture_data.json

# 可选:只跑 dry-run 或只跑 commit
pam --store /tmp/pam-r13-regression-store.json import assets regression --skip-commit
pam --store /tmp/pam-r13-regression-store.json import assets regression --skip-dry-run
```

### 4) 单次主动探测

```bash
pam probe dns example.com
pam probe ptr 8.8.8.8
pam probe http example.com --https
pam probe https-proxy 127.0.0.1 8080 --target-host example.com
pam probe list
```

### 5) 批量导入 / 批量任务(V0.6:并发 + 重试 + 退避)

```bash
# 批量导入(JSON 主路径)
pam batch import-assets ./examples/sample_batch_assets.json

# 批量导入(CSV 兼容)
pam batch import-assets ./examples/sample_batch_assets.csv

# 批量 ASN enrichment(针对全部 ip 资产)
pam batch asn-enrich --source local-csv \
  --concurrency 6 --max-retries 2 --backoff-seconds 0.5 --attempt-timeout 6

# 批量 probe(按资产类型自动选择)
pam batch probe --kinds dns,ptr,http,https-proxy --label nightly-batch \
  --concurrency 8 --max-retries 1 --backoff-seconds 0.5 --attempt-timeout 8

# 一键批量执行:ASN + probe(可分别配置并发/重试)
pam batch run-all --source local-csv --kinds dns,ptr,http,https-proxy --label daily-run \
  --asn-concurrency 6 --probe-concurrency 8 \
  --asn-max-retries 2 --probe-max-retries 1 \
  --backoff-seconds 0.5 --backoff-multiplier 2 --max-backoff-seconds 8

# 查看批量任务历史摘要
pam batch list
```

### 6) 统一分析入口（V0.22，面向后续 API/UI 契约）

```bash
# ip-only：保持旧行为可用（不提供 domain）
# 且现在会尝试从裸 IP TLS 证书 CN/SAN 自动回流候选域名
pam analyze target 120.209.18.162 --label round22-ip-only

# ip + domain：自动执行 DNS / HTTP / HTTPS / TLS / SNI，并回流到 discovery/reconcile
pam analyze target 74.48.0.18 --domain cfdns.eu.cc --label round20-analyze

# 可选：仅做 analyze+discovery，不执行 reconcile
pam analyze target 74.48.0.18 --domain cfdns.eu.cc --no-reconcile

# 查看 analyze 历史
pam analyze list
pam analyze list --ip 74.48.0.18
pam analyze list --ip 74.48.0.18 --domain cfdns.eu.cc
pam analyze list --ip 120.209.18.162

# 导出 analyze 契约 schema（供 Web/API 联调）
pam analyze schema
pam analyze schema --output /tmp/pam-analyze-schema.json
pam analyze schema --output /tmp/pam-analyze-schema.min.json --compact
```

### 7) 域名反推 / 关联发现（V0.20，含 CT Log + 归并人工流转 + 反哺资产库 + analyze 回流）

```bash
# 对单个 IP 生成候选域名与关联线索(内置默认过滤规则)
pam discover generate-ip 93.184.216.34 --label round8-demo

# 可选:指定 ASN source/provider,增强 ASN / IP段上下文
pam discover generate-ip 1.1.1.1 --provider maxmind
pam discover generate-ip 1.1.1.1 --source local-csv

# 可选:临时加载本地规则 JSON(本次运行生效)
pam discover generate-ip 93.184.216.34 --rules ./examples/discovery_rules.sample.json

# 将规则写入 store(持久生效)并查看当前规则
pam discover rules set ./examples/discovery_rules.sample.json
pam discover rules show

# 规则版本历史与回滚
pam discover rules history
pam discover rules history --limit 5
pam discover rules rollback 1

# 生成 discovery(支持 explain 输出候选截断)
pam discover generate-ip 93.184.216.34 --label round9-demo --explain-limit 5

# 查看发现结果(全部 / 按 IP 过滤 / 仅保留候选)
pam discover list
pam discover list --ip 93.184.216.34
pam discover list --ip 93.184.216.34 --only-kept

# 查看 explain/summary 压缩视图(更适合报表/API/UI)
pam discover explain
pam discover explain --ip 93.184.216.34 --max-candidates 10
pam discover explain --ip 93.184.216.34 --only-kept --max-candidates 10

# 新增：候选归并（与真实资产交叉匹配）
pam discover reconcile-ip 93.184.216.34 --label round18-reconcile
pam discover reconcile-ip 93.184.216.34 --refresh-discovery --seed-domains example.com
pam discover reconcile-list
pam discover reconcile-list --ip 93.184.216.34
pam discover reconcile-list --pending-only

# 新增：人工状态流转（单条候选）
pam discover reconcile-review 93.184.216.34 edge.example.com \
  --human-status confirmed \
  --reason "owner confirmed by CMDB" \
  --source cli:manual \
  --actor ops

# 查看待人工处理项
pam discover reconcile-pending
pam discover reconcile-pending --ip 93.184.216.34

# 新增：将人工 confirmed 候选显式反哺资产库（默认不自动写库）
pam discover reconcile-feedback apply 93.184.216.34 edge.example.com \
  --reason "owner confirmed and writeback approved" \
  --source cli:feedback \
  --actor ops

# 查看反哺记录
pam discover reconcile-feedback list
pam discover reconcile-feedback list --ip 93.184.216.34
pam discover reconcile-feedback list --candidate edge.example.com
```

### 8) 被动增强源（第十六轮：local clue + CT Log）

```bash
# 注册被动增强源:本地线索文件(JSON)
pam import passive local-clue ./examples/passive_clues.sample.json --name local-passive-demo

# 注册 CT Log 被动源（公开 CT 数据，默认 crt.sh JSON）
pam import passive ct-log --name ct-log:crtsh --provider crt.sh

# 查看已注册被动增强源
pam import passive list

# 对单 IP 执行被动增强（只读取被动源，不主动扫描）
pam discover passive-enrich-ip 74.48.0.18 --source local-passive-demo

# CT source 场景建议提供 seed 域名（手工/已有线索）
pam discover passive-enrich-ip 74.48.0.18 --source ct-log:crtsh --seed-domains rn.example.com

# 生成 discovery，自动纳入 passive_enrichment 信号（可附加 seed）
pam discover generate-ip 74.48.0.18 --label round16-demo --seed-domains rn.example.com
```

### 9) 统一自检(V0.14 / 第十四轮,仍可用)

```bash
# 默认 smoke 级别(推荐本地快速检查)
pam self-test

# full 级别(包含 importer dry-run + commit 回归)
pam self-test --level full

# 只跑指定 suite(逗号分隔)
pam self-test --suites cli
pam self-test --suites importer_pagination,store_rules_discovery

# 结构化结果写入文件(CI 推荐)
pam self-test --level full --output /tmp/pam-self-test.json

# 共享指定 store(默认隔离临时 store)
pam --store /tmp/pam-shared-store.json self-test --shared-store
```

可选参数(关键):
- `--level smoke|full`:选择自检级别(默认 `smoke`)
- `--suites cli,importer_pagination,store_rules_discovery`:仅跑部分检查
- `--output <path>`:输出结构化 JSON 到文件(stdout 仍会输出)
- `--compact`:与 `--output` 配合,写入紧凑单行 JSON
- `--fail-fast`:任一 suite 失败后立即停止
- `--shared-store`:复用 `--store` 指定库(默认隔离临时 store)

suite 说明:
- `cli`:基础 CLI 可用性检查(help、asset list JSON 形状)
- `importer_pagination`:分页 importer 回归(复用 regression 模块)
- `store_rules_discovery`:store + 规则 set/history/rollback + 发现链路最小检查

## 输入文件示例

- 批量导入 JSON:`examples/sample_batch_assets.json`
- 批量导入 CSV:`examples/sample_batch_assets.csv`
- 外部数据源样例:`examples/external_source_assets.json`
- 导入适配器配置(local_json):`examples/importer_local_json.sample.json`
- 导入适配器配置(http_json + Bearer):`examples/importer_http_json.sample.json`
- 导入适配器配置(http_json + Header):`examples/importer_http_json_header_auth.sample.json`
- 导入适配器配置(http_json + 分页 page+size):`examples/importer_http_json_paged.sample.json`
- 被动增强样例线索:`examples/passive_clues.sample.json`
- 本地分页回归样例数据:`examples/pagination_fixture_data.json`
- 本地分页回归配置(next_page_url):`examples/importer_http_json_next_page_fixture.sample.json`
- 本地分页回归配置(page+size):`examples/importer_http_json_page_size_fixture.sample.json`

### JSON 示例说明

支持 `type=domain/ip/proxy_endpoint`,对应字段可使用:
- domain: `domain`(或 `value`)
- ip: `ip`(或 `value`)
- proxy_endpoint: `proxy_endpoint` / `endpoint`(或 `value`,格式 `host:port`)

### CSV 示例说明

推荐列:
- `type,domain,ip,proxy_endpoint,port,sni,owner,notes,default_target_host,default_target_port`

CSV 可只填相关列(比如 domain 行不需要 ip 列)。

## Store 数据结构（V0.21）

默认 store 顶层字段:

- `assets[]`:资产清单
- `asn_sources[]`:ASN 数据源
- `probes[]`:探测结果历史
- `batch_runs[]`:批量任务摘要(成功/失败/跳过,含 external import 摘要)
- `discoveries[]`:域名反推/关联发现结果(目标 IP + contexts + candidates + explain)
- `reconciliations[]`:候选与真实资产交叉归并结果（含 auto_status + human_status 双层状态、证据来源、关联资产键、人工审核历史、feedback 元数据）
- `reconciliation_feedbacks[]`:人工确认后反哺资产库的动作流水（原因/来源/时间/操作者/动作明细）
- `asset_relations[]`:资产关系（如 `resolves_to`/`proxied_via`/`reachable_via_proxy`，按 relation_key 幂等）
- `discovery_rules{}`:当前生效过滤规则
- `discovery_rule_versions[]`:规则版本历史(set/rollback 快照)
- `import_jobs[]`:导入审计任务历史(含 import_job_id、dry_run、摘要)
- `passive_sources[]`：被动增强源注册信息（含 `local_clue_file` / `ct_log`，统一 `policy.mode=passive_only`）
- `analyses[]`：统一分析入口记录（`status` + `input/domain_probe/signals/discovery/reconciliation/errors/meta`）

批量任务摘要示例(包含 attempt/retry/最终状态):

```json
{
  "operation": "batch_probe",
  "label": "nightly-batch",
  "success": 8,
  "failed": 1,
  "skipped": 2,
  "attempt_summary": {
    "total_jobs": 9,
    "success": 8,
    "failed": 1,
    "skipped": 2
  },
  "job_statuses": [
    {
      "asset_type": "domain",
      "asset_value": "example.com",
      "probe": "dns",
      "status": "ok",
      "attempts_used": 1,
      "retries_used": 0,
      "final_status": "success"
    },
    {
      "asset_type": "proxy_endpoint",
      "asset_value": "127.0.0.1:65535",
      "probe": "https-proxy",
      "status": "failed",
      "attempts_used": 2,
      "retries_used": 1,
      "final_status": "failed"
    }
  ],
  "details": [
    {
      "asset_type": "proxy_endpoint",
      "asset_value": "127.0.0.1:65535",
      "probe": "https-proxy",
      "status": "failed",
      "reason": "[Errno 111] Connection refused",
      "attempts": [
        {"attempt": 1, "status": "error", "reason": "[Errno 111] Connection refused"},
        {"attempt": 2, "status": "error", "reason": "[Errno 111] Connection refused"}
      ]
    }
  ]
}
```

### discoveries 结果结构(示意)

```json
{
  "operation": "domain_reverse_discovery",
  "target": {"type": "ip", "value": "93.184.216.34"},
  "contexts": {
    "ptr": {"record_count": 1},
    "http": {"record_count": 2},
    "tls_sni": {"record_count": 1},
    "passive_enrichment": {"record_count": 2, "source_count": 1},
    "asn": {"available": true, "asn_number": 15133},
    "ip_segment": {"network": "93.184.216.0/24"}
  },
  "candidates": [
    {
      "candidate": "example.com",
      "candidate_type": "domain",
      "associated_ips": ["93.184.216.34"],
      "status_before_filter": "candidate",
      "status_after_filter": "kept",
      "status": "kept",
      "sources": [
        {"kind": "ptr", "reason": "PTR 反向解析命中 hostname=example.com"},
        {"kind": "tls_san", "reason": "TLS 证书 SAN 命中 example.com"},
        {"kind": "passive_enrichment_local_clue", "reason": "被动线索导入命中"}
      ],
      "filtering": {
        "post_status": "kept",
        "reasons": [],
        "rule_hits": [
          {"rule": "preferred_domain_bonus", "action": "adjust", "delta": 0.15}
        ]
      },
      "confidence": {"base_score": 0.82, "score": 0.97, "level": "high"}
    }
  ]
}
```

## 本地验证（第二十一轮：analyze 契约/API schema 稳定化）

```bash
# 方式 A:统一自检(推荐)
pam self-test
pam self-test --level full

# 方式 B:CI 友好输出(结构化 JSON)
pam self-test --level full --output /tmp/pam-self-test.json

# 方式 C:单独分页回归(保留)
STORE=/tmp/pam-r14-pagination-store.json
pam --store "$STORE" import assets regression \
  --host 127.0.0.1 --port 18080 \
  --dataset ./examples/pagination_fixture_data.json

# 方式 D:一键脚本(CLI 薄封装)
./scripts/run_pagination_regression.sh

# 方式 E：第十六轮最小验证（74.48.0.18 + CT 被动线索）
STORE=/tmp/pam-r16-ct-store.json
pam --store "$STORE" import passive local-clue ./examples/passive_clues.sample.json --name local-passive-demo
pam --store "$STORE" import passive ct-log --name ct-log:crtsh --provider crt.sh
pam --store "$STORE" discover passive-enrich-ip 74.48.0.18 --source local-passive-demo
pam --store "$STORE" discover passive-enrich-ip 74.48.0.18 --source ct-log:crtsh --seed-domains rn.example.com
pam --store "$STORE" discover generate-ip 74.48.0.18 --label round16-demo --seed-domains rn.example.com

# 方式 F：第十九轮最小验证（人工 confirmed 反哺资产库）
STORE=/tmp/pam-r19-feedback-store.json
pam --store "$STORE" batch import-assets /tmp/pam_r17_seed_assets.json
pam --store "$STORE" import passive local-clue ./examples/passive_clues.sample.json --name local-passive-demo
pam --store "$STORE" discover generate-ip 74.48.0.18 --label round19-demo --seed-domains rn.example.com
pam --store "$STORE" discover reconcile-ip 74.48.0.18 --label round19-reconcile
pam --store "$STORE" discover reconcile-review 74.48.0.18 rn.example.com \
  --human-status confirmed --reason "manual validation" --source cli:manual --actor ops
pam --store "$STORE" discover reconcile-feedback apply 74.48.0.18 rn.example.com \
  --reason "writeback to asset library" --source cli:feedback --actor ops
pam --store "$STORE" discover reconcile-feedback list --ip 74.48.0.18
pam --store "$STORE" discover reconcile-list --ip 74.48.0.18

# 方式 G：第二十一轮最小验证（74.48.0.18 + cfdns.eu.cc analyze 契约）
STORE=/tmp/pam-r21-analyze-store.json
pam --store "$STORE" analyze target 74.48.0.18 --domain cfdns.eu.cc --label round21-analyze
pam --store "$STORE" discover explain --ip 74.48.0.18 --max-candidates 10
pam --store "$STORE" discover reconcile-list --ip 74.48.0.18
pam --store "$STORE" analyze list --ip 74.48.0.18 --domain cfdns.eu.cc
pam --store "$STORE" analyze schema --output /tmp/pam-analyze-schema.json
```

> `pam self-test` 会输出 suite 级结构化结果（status/checks/duration），可直接用于本地与 CI 判定；分页 importer 回归内部复用了 `pam import assets regression` 的核心模块。第二十一轮在 `store_rules_discovery` 中继续覆盖 analyze ip-only / domain 可选 / list 可查询，并兼容 success/partial 状态语义，可用 `pam self-test --suites store_rules_discovery` 快速确认。

## 默认资产库路径

```text
data/assets.json
```

可通过 `--store` 指定路径:

```bash
pam --store /tmp/my-assets.json asset list
```

## 设计与需求文档

- 需求:`docs/requirements.md`
- 设计:`docs/design.md`

## 74.48.0.18 案例：帮助与限制（第十六轮重点）

帮助：
- 当你手里已有少量上下文（如 `rn.example.com` 这类候选域名、证书名、人工 seed）时，可通过 `ct_log` 被动源补充“公开证书历史线索”。
- 这类线索会自动进入 discovery 的 candidate/source/reason/confidence，并在 explain 中体现。
- 全流程保持 `passive_only`，不触发未授权主动扫描。

限制：
- CT 公开数据是“证书历史视角”，不是“IP 当前绑定证明”；仍需结合 PTR/TLS/资产事实人工复核。
- `ct_log` 不能直接按 IP 精确反查，效果依赖 seed 域名质量。
- 公共接口（如 crt.sh）受网络可达性/响应稳定性影响，可能返回 0 结果或超时。

## 已知限制

- 批量导入目前不做在线 TLS 预检查(导入阶段追求吞吐与稳定);可后续配合 probe/TLS 命令补充核验
- `http_json` 适配器仅支持 JSON 响应(不支持 XML/HTML)
- 分页目前实现了 `next_page_url` 与 `page+size` 两种通用模式;更复杂游标/令牌分页场景需后续扩展
- 本地 fixture 服务定位为分页回归测试,不用于生产数据采集
- 字段映射目前基于轻量路径表达式(`a.b[0].c` / `items[*]`);暂不支持完整 JSONPath 函数
- CSV 自动推断能力是兼容路径,建议生产优先使用 JSON 明确字段
- 主动探测当前以"基础连通性 / 元数据采集"为目标,不包含漏洞扫描能力
- MaxMind Web 查询当前为逐条调用(本轮补充了批量侧并发与重试退避,但未实现 provider 级全局节流器)
- discover 当前仅聚合本地已有被动线索(与可配置公开 ASN / CT 数据),不会主动扫描未授权第三方目标
- 过滤规则当前为本地 JSON + store 配置,不含远端规则中心与热更新
- 默认页品牌词噪声过滤是启发式(依赖候选域名文本),建议结合人工复核
- 暂无 Web 面板(service 层已拆分,可直接复用到 API)
- CT 公开接口查询结果可能为空/抖动;生产场景建议结合多 seed、多次采样与人工审核
