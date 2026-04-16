# 需求说明（V0.22 / 第二十二轮：裸 IP TLS 证书候选自动回流）

## 1. 背景与目标

V0.19 已具备：
- discovery/passive 候选与资产库交叉归并
- 人工审核流转与 confirmed 反哺资产库

第二十二轮目标：在既有统一 analyze 入口和稳定契约基础上，把“裸 IP TLS 握手得到的证书 `subject_cn / san_dns`”自动回流成 discovery / reconcile 候选，让像 `120.209.18.162 -> ahstu.edu.cn` 这类场景在不提供 domain 的情况下也能自动出现合理候选。

## 2. 范围与边界

### In Scope
- FR-200: 提供统一分析入口，支持 `ip` 必填、`domain` 可选
- FR-201: 当提供 domain 时，执行与该 domain 相关的：
  - DNS 解析
  - HTTP/HTTPS 探测
  - TLS 域名证书检查
  - IP+SNI 证书命中检查
- FR-202: 将 domain 命中结果回流为 IP discovery/reconciliation 候选信号
- FR-203: 仅提供 ip 时保持现有行为可用，不引入破坏性变更
- FR-204: 整理适合后续页面/API的参数与结果结构（input/context/signals/discovery/reconciliation）
- FR-205: 更新 store/service/explain/CLI，提供清晰入口（新增 `analyze` 命令族）
- FR-206: 最小验证 `74.48.0.18 + cfdns.eu.cc`，确认可纳入候选/归并链
- FR-207: 同步更新 `README.md`、`docs/requirements.md`、`docs/design.md`
- FR-208: 最小自检覆盖 analyze 新链路
- FR-209: 明确 analyze 输入 schema（`ip` 必填、`domain` 可选、`label`、`save/reconcile` 等控制项）
- FR-210: 明确 analyze 输出 schema（`input/domain_probe/signals/discovery/reconciliation/errors/meta`）
- FR-211: 统一结果状态与错误字段，支持 success/failed/partial，减少前端处理分支
- FR-212: 增加 schema/help/export 入口（如 `pam analyze schema`）支持页面联调
- FR-220: 自动吸收裸 IP TLS 结果中的 `subject_cn / san_dns`
- FR-221: 将裸 IP TLS 中的可用域名回流为 discovery/explain candidate 信号
- FR-222: 合理处理 wildcard 域名（例如 `*.ahstu.edu.cn`），避免误报；可保留根域名并标记 wildcard 来源
- FR-223: 保持与现有 domain 输入回流、passive enrichment、reconcile 兼容
- FR-224: 对 `120.209.18.162` 在不提供 domain 时完成最小验证，自动出现 `ahstu.edu.cn` 或等价合理候选

### Out of Scope
- Web UI 实现
- 自动定时批量 analyze 调度器
- 未授权目标的主动扫描扩展

## 3. 功能需求

### FR-200 统一分析入口
新增统一入口（服务层 + CLI）：
- 服务：`analysis.inspect_target(ip, domain=None, ...)`
- CLI：`pam analyze target <ip> [--domain ...]`

输入规则：
- `ip` 必填且必须是合法 IP
- `domain` 非必填；若传入则需合法域名

### FR-201 domain 相关探测
当 `domain` 存在时，analyze 需执行并汇总：
1) DNS 解析（A/AAAA）
2) HTTP 探测（domain）
3) HTTPS 探测（domain）
4) TLS 域名证书校验（`check_domain`）
5) TLS IP+SNI 检查（`inspect_ip(ip, sni=domain)`）

### FR-202 命中回流到 discovery/reconcile
将 domain 探测命中映射为外部候选信号并注入 discovery：
- `domain_dns_a_aaaa`
- `domain_tls_name_covered`
- `domain_sni_cert_hit`
- `domain_http_probe`

要求：
- 至少在 discovery candidate 的 `sources/confidence.signals` 可见
- 可参与后续 reconcile 评分与状态判定

### FR-203 ip-only 兼容
当不传 `domain` 时：
- analyze 仍可执行 discovery（及可选 reconcile）
- 不强制 domain probe
- 结果结构保持稳定（domain_probe.enabled=false）

### FR-204 结果结构整理
analyze 输出至少包含：
- `input`（`ip/domain/label/source/provider/rules/seed_domains/controls`）
- `domain_probe`（`enabled/status/checks/signals/external_candidates/error_count`）
- `signals`（回流候选统计：数量/域名集合/按 source_kind 聚合）
- `discovery`（`status/summary/explain`）
- `reconciliation`（`enabled/status/summary/result`）
- `errors`（统一错误数组，字段 `stage/code/message/details?`）
- `meta`（`schema_version/generated_at/duration_ms/saved`）

### FR-205 store/service/CLI
- store 新增 `analyses[]` 保存统一分析记录
- service 新增/扩展 `AnalysisService` 并挂载到 `ProxyAssetService.analysis`
- CLI 新增：
  - `pam analyze target ...`
  - `pam analyze list [--ip ...] [--domain ...]`
  - `pam analyze schema [--output ...] [--compact]`

### FR-206 最小验证
针对 `74.48.0.18 + cfdns.eu.cc`：
- 能执行 analyze
- 若 DNS/TLS/SNI 命中，候选能进入 discovery/reconcile 链路
- 至少可在输出中看到该 domain 被纳入候选/信号集合

### FR-208 最小自检
`self-test --suites store_rules_discovery` 至少新增：
- analyze ip-only 可用
- analyze with domain 可用
- analyze list 可查询

## 4. 非功能需求

- 保持 passive_only 边界（不新增越权扫描逻辑）
- 向后兼容旧 store（自动补齐 `analyses[]`）
- 结果结构稳定，便于 API/UI 复用

## 5. 验收标准（第二十一轮）

> 注：第二十轮目标（统一 analyze 入口 + domain probe 回流）继续保留并向后兼容；以下新增项是第二十一轮在“契约稳定性”上的增强。

- [x] 提供统一 analyze 入口（ip 必填，domain 可选）
- [x] domain 模式下执行 DNS/HTTP/HTTPS/TLS/SNI 探测
- [x] 命中结果可回流到 discovery/reconciliation 候选
- [x] ip-only 行为兼容
- [x] store/service/explain/CLI 已更新
- [x] README / requirements / design 已同步
- [x] 对 74.48.0.18 + cfdns.eu.cc 完成最小验证
- [x] 最小自检通过
- [x] 裸 IP TLS 证书 CN/SAN 可自动回流为候选信号
- [x] wildcard 证书名已做归一化处理
- [x] 对 120.209.18.162 的 ip-only analyze 能自动出现 ahstu.edu.cn 或等价合理候选
- [x] 输入 schema 已固定并可导出
- [x] 输出 schema 已固定（含 errors/meta）
- [x] analyze 状态语义统一（success/partial/failed）
