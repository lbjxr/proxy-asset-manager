# 设计说明（V0.22 / 第二十二轮：裸 IP TLS 证书候选自动回流）

## 1. 设计目标

在现有 discovery/reconcile 基础上，保留统一分析入口并进一步增强 ip-only 能力：
- 输入契约固定：`ip` 必填，`domain` 可选，控制项统一在 `input.controls`
- 输出契约固定：`input/domain_probe/ip_tls_probe/signals/discovery/reconciliation/errors/meta`
- 状态语义统一：根状态 `success|partial|failed`，子模块允许 `skipped`
- 错误结构统一：`errors[]` 元素为 `stage/code/message/details?`
- 新增 `ip_tls_probe`：自动吸收裸 IP TLS 握手中的 `subject_cn/san_dns`
- 裸 IP TLS 提取采用“元数据提取优先”策略：允许在 IP 名称不匹配时仍提取证书 CN/SAN；域名 TLS 校验仍维持严格验证
- 对 wildcard 证书名（如 `*.ahstu.edu.cn`）归一化为根域名候选，并保留 wildcard 来源标记
- 保持兼容：ip-only 与现有 CLI 可用

## 2. 模块设计

### 2.1 `store.py`

新增顶层集合：
- `analyses[]`：统一分析记录

新增接口：
- `add_analysis(analysis)`
- `list_analyses()`

兼容性：
- `_normalize()` 自动补齐 `analyses`，兼容旧 store

### 2.2 `services.py`

#### A) `AnalysisService`（扩展）

统一入口：
- `inspect_target(ip, domain=None, ...)`

新增契约能力：
- `SCHEMA_VERSION = "analyze.v1"`
- `contract_schema()` 返回输入/输出 schema 描述（可供 CLI 导出）

核心流程：
1. 归一化并校验输入（`ip` 必填；`domain` 可选且需合法）
2. 先执行裸 IP TLS 检查，形成 `ip_tls_probe.check`
3. 从裸 IP TLS 的 `subject_cn/san_dns` 生成 external candidates（`ip_tls_cn/ip_tls_san`）
4. 若有 domain，再执行 DNS/HTTP/HTTPS/TLS/SNI 检查，形成 `domain_probe.checks`
5. 从 domain 命中继续生成 external candidates（`domain_dns_a_aaaa/domain_tls_name_covered/domain_sni_cert_hit/domain_http_probe`）
6. 注入 discovery：`generate_for_ip(..., external_candidates=..., analyze_context=...)`
7. 可选执行 reconcile
8. 汇总统一输出并落库：
   - `input`
   - `domain_probe`
   - `ip_tls_probe`
   - `signals`
   - `discovery`
   - `reconciliation`
   - `errors`
   - `meta`

状态归一化：
- 顶层：`success|partial|failed`
- 子块（domain_probe/discovery/reconciliation）：`success|partial|failed|skipped`

#### B) `DomainDiscoveryService`（扩展）

- `generate_for_ip(...)` 增加可选参数：
  - `external_candidates`
  - `analyze_context`
- 新增 DNS 维度上下文聚合：`_build_dns_context(ip, dns_probes)`
- discovery `contexts` 新增：
  - `dns`
  - `analyze_input`
- explain 压缩视图 `contexts` 新增：`dns_records`
- 默认来源权重增加（用于回流信号打分）：
  - `domain_dns_a_aaaa`
  - `domain_tls_name_covered`
  - `domain_sni_cert_hit`
  - `domain_http_probe`

### 2.3 `ProxyAssetService`（扩展）

新增挂载：
- `self.analysis = AnalysisService(...)`

### 2.4 CLI 设计（`cli.py`）

新增/扩展命令族：

```bash
pam analyze target <ip> [--domain ...] [--label ...] [--source ...] [--provider ...] [--rules ...]
                  [--seed-domains ...] [--explain-limit ...]
                  [--no-reconcile] [--no-save]
                  [--timeout-dns ...] [--timeout-http ...] [--timeout-tls ...]
                  [--tls-port ...] [--http-path ...]

pam analyze list [--ip ...] [--domain ...]
pam analyze schema [--output /tmp/pam-analyze-schema.json] [--compact]
```

说明：
- `target`：统一运行入口（稳定 input/output）
- `list`：审计历史查询
- `schema`：导出当前 analyze 契约，便于前端联调

### 2.5 自检扩展（`self_test.py`）

`store_rules_discovery` 新增检查：
- `analyze_target_ip_only_ok`
- `analyze_target_domain_optional_ok`
- `analyze_list_available`

## 3. 数据流

1. `pam analyze target <ip> [--domain]`
2. 总是先尝试裸 IP TLS，提取 CN/SAN 线索
3. domain 存在时再收集 DNS/HTTP/HTTPS/TLS/SNI 信号
4. 所有信号统一转换为 external candidates 注入 discovery
5. 生成 discovery + explain
6. 可选执行 reconcile
7. 保存 analyze 审计记录（`analyses[]`）

## 4. 结构化输出（示意）

```json
{
  "status": "partial",
  "operation": "analyze_target",
  "analysis_id": "analysis-...",
  "input": {
    "ip": "74.48.0.18",
    "domain": "cfdns.eu.cc",
    "controls": {
      "run_reconcile": true,
      "save": true,
      "explain_limit": 12,
      "timeouts": {"dns_seconds": 6.0, "http_seconds": 8.0, "tls_seconds": 8.0}
    }
  },
  "domain_probe": {
    "enabled": true,
    "status": "partial",
    "checks": {"dns": {}, "http": {}, "https": {}, "tls_domain": {}, "tls_ip_sni": {}},
    "signals": {
      "dns_hit_target_ip": true,
      "tls_domain_name_covered": false,
      "tls_sni_cert_hit": true,
      "http_https_reachable": true
    },
    "external_candidates": [],
    "error_count": 1
  },
  "signals": {
    "external_candidates_count": 3,
    "external_candidate_domains": ["cfdns.eu.cc"],
    "external_candidates_by_kind": {"domain_sni_cert_hit": 1}
  },
  "discovery": {"status": "success", "summary": {}, "explain": {}},
  "reconciliation": {"enabled": true, "status": "success", "summary": {}, "result": {}},
  "errors": [{"stage": "domain_probe", "code": "check_failed", "message": "..."}],
  "meta": {"schema_version": "analyze.v1", "generated_at": "...", "duration_ms": 123, "saved": true}
}
```

## 5. 最小验证路径（第二十一轮）

```bash
STORE=/tmp/pam-r20-analyze-store.json

# 1) 统一入口（ip + domain）
pam --store "$STORE" analyze target 74.48.0.18 --domain cfdns.eu.cc --label round20-analyze

# 2) 查看 discovery/reconcile
pam --store "$STORE" discover explain --ip 74.48.0.18 --max-candidates 10
pam --store "$STORE" discover reconcile-list --ip 74.48.0.18

# 3) 查看 analyze 历史
pam --store "$STORE" analyze list --ip 74.48.0.18 --domain cfdns.eu.cc

# 4) 导出契约 schema
pam --store "$STORE" analyze schema --output /tmp/pam-analyze-schema.json

# 5) ip-only 兼容
pam --store "$STORE" analyze target 74.48.0.18 --no-reconcile

# 6) 自检
pam self-test --suites store_rules_discovery
```

期望：
- `cfdns.eu.cc` 能以 domain probe 命中信号进入 discovery candidate/source
- 可进入 reconcile 候选链
- 输出结构稳定包含 `errors/meta`
- `pam analyze schema` 可导出契约
- ip-only 模式可正常执行
- 自检通过
