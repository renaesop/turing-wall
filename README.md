# Turing Wall

自托管的行为型 Web 应用防火墙。Caddy 与 Coraza 负责在线防护，Python 在旁路分析访问元数据。模型只能起草规则，网关不会在请求期间调用模型或控制台。

## 本地启动

需要 Python 3、Make 和 Docker Compose v2。在项目根目录执行以下命令。

```bash
make start
curl http://127.0.0.1:8090/
curl http://127.0.0.1:8180/healthz
```

- [本地网关](http://127.0.0.1:8090/) 默认转发至内置的回环测试源站，返回 `Turing Wall test origin`。用 `.env` 中的 `UPSTREAM` 指向容器可达的真实服务后，执行 `docker compose up -d`。不要将它指向管理端口。
- [控制台](http://127.0.0.1:8180/) 使用用户名 `admin`，密码取自首次启动在本机生成的 `.env` 文件中的 `ADMIN_TOKEN`。总览可切换模式、查看最近 24 小时趋势、操作审计及全局熔断。其余页面分别管理研判、临时规则和站点画像。
- 两个入口只发布到宿主回环地址。Caddy Admin 只监听共享网络命名空间中的 `127.0.0.1:2019`，不发布到宿主机。生产使用前请配置专用域名、TLS、访问控制和备份。不要公开管理接口或将 `.env`、访问日志及取证材料放入版本库。
- `docker compose logs --tail 100` 查看运行状态，`docker compose down` 停止服务，命名卷保留。控制面使用一个进程，避免多个调度器同时写入。

## 配置与安全边界

| 选项 | 含义 |
| --- | --- |
| `SITE_ADDRESS` | 默认 `http://:8090` 供本地测试。需要 JA4 时让本项目直接终止 TLS，例如 `https://example.org:8090`，同时配置证书和相应端口映射。 |
| `ASN_DB`、`COUNTRY_DB` | 可选。将自有 MaxMind 兼容数据库放入 `data/geoip/`，填容器内 `/geoip/文件名.mmdb`。缺失时 ASN 为 0、国家为空。 |
| `LLM_BASE_URL`、`LLM_MODEL`、`LLM_API_KEY` | 使用支持 JSON Schema 的 OpenAI 兼容服务。URL 包含 `/v1`，例如 `http://ollama:11434/v1`。留空时只做统计告警。镜像不包含模型权重。 |
| `WEBHOOK_URL`、`WEBHOOK_KIND`、`CONSOLE_URL` | 可选 Slack 或飞书机器人（`slack` 或 `feishu`），卡片通过链接进入已认证审批页面。部署到内网时填写管理员可达的 HTTPS 控制台地址。 |
| `SHADOW_DAYS` | 默认 7，可设为 14–28 延长观察。每个站点独立判断连续活跃天数、真实跨度和新鲜度。基线不足时只能观察。默认满足条件后进入 Review。 |
| `TOP_N`、`MIN_REQUESTS` | 每轮最多送审 5 个候选，每簇至少 20 次请求。用 `SCRIPT_JA4` 配置已知脚本指纹，以逗号分隔。 |
| `SAMPLING_ENABLED` | 默认关闭。开启后仅对已筛出的站点、JA4、ASN 组合采样 5 分钟。只接收不超过 2 KiB 的完整 JSON，采样也只保留键名、结构和脱敏标记。超限、非 JSON 和不完整内容跳过。 |

### 数据流

1. Caddy 自定义模块将临时规则预编译为 CEL，随后通过 Coraza 和内置 OWASP CRS 反代。规则只使用 TCP 对端地址及本端 TLS 握手信息，不信任来访者提供的指纹头。Go 的 HTTP 接口无法保留原始头顺序，`header_set` 是独立的无序信号，`ja4h` 默认留空。当前支持 HTTP/1.1 和 HTTP/2。没有 JA4 和 ASN 的明文流量可触发统计告警，不能生成仅按 IP 或路径拦截的规则。
2. 异步队列按 UTC 小时写入 JSONL，默认保留约 14 天，观察期更长时相应延长。队列满时丢弃遥测以保障转发。默认不写入 Body、Cookie、Authorization 或查询串。原始路径、IP、截断的 UA、JSON 键名等仍是本地敏感数据，请限制卷访问，另行审查上游和错误日志。
3. 每十分钟 DuckDB 读取本地 JSONL 或 Parquet，对比七天相同时段的 403/404 比例、路径熵、端点突增和指纹矛盾。排除发版标记与稳定的良性组合，生成每站 Top 20 路由。输入字段见 [storage.py](turing_wall/adapters/storage.py)，时间戳可用 Unix 秒或 ISO 8601。独立运行时用 `LOG_DIR` 和 `STATE_DB` 指定目录和 SQLite 文件。
4. 窗口内将域名和 IP 映射为代号，保留通用词并替换专有路径段。模型只接收脱敏聚合摘要与基线。两次并发复核都支持恶意判定时才起草规则，低置信度、模型错误和回放失败都只告警。启用外部服务前请评估指纹、ASN、路由形态和聚合统计的披露风险。
5. 受限 CEL 支持 `==`、`in`、路径 `startsWith` / `contains` 及 `&&`。本地解析 AST，绑定真实站点，使用参数化 SQL 回放。按同站历史全部请求估算潜在误伤比例，按当前候选簇计算覆盖率。它们是缺少人工真值时的代理指标。必须满足 FP < 0.01% 且 TP > 70%，空分母拒绝下发。
6. Review 只允许经认证的人工审批，Autonomous 必须手动启用且只能自动质询。浏览器质询使用短期绑定的工作量证明 Cookie，需要安全上下文及 JavaScript，非 GET 不自动重发。对机器 API 应先观察兼容性。只有人工可以选择 Block。初始 TTL 两小时，可延长两小时或撤销。每 30 秒同步，30 分钟无命中退役。任一有规则的站点近 5 分钟至少 20 次源站请求且 5xx 占比达到 5% 时全局熔断并切回 Shadow。控制面失联时，网关最多 90 秒后停止执行临时规则，基础 CRS 继续工作。

### 管理 API

控制台和自动化回调共用 POST 路由。自动化仅允许受信任的管理客户端使用 `Authorization: Bearer <ADMIN_TOKEN>`，切勿把此凭证发往模型或聊天机器人。审批限事件产生后 20 分钟内，服务端重新检查状态、站点与模式。

| POST 路径 | 效果 |
| --- | --- |
| `/actions/mode/{shadow,review,autonomous}` | 切换模式，切至 Shadow 会清空临时规则 |
| `/actions/{challenge,block,benign}/{事件 ID}` | 人工审批或为指纹组合标记误报 |
| `/actions/{revoke,extend}/{规则 ID}` | 单条撤销或延长 |
| `/actions/emergency/all` | 清空规则、撤回待审批项并保持 Shadow |

## 离线验证

离线命令只分析本地文件，使用独立临时目录，没有网关写入权限或模型调用。请将数据集放在运行日志目录和仓库之外，并先核对数据许可。不要将数据集中的请求重放给网络服务。

```bash
uv sync --locked
uv run python -m turing_wall.offline --normal /path/to/benchmarks \
  --expression 'asn == 64512 && path.contains(".jsp")'
uv run python -m turing_wall.offline --zeek /path/to/http.log
```

[经典 WAF 语料镜像](https://github.com/msudol/Web-Application-Attack-Datasets/tree/424c6e1c1951570473d9d6c0227eaaac6fdd6d02/OriginalDataSets) 中将下列四个文件放在同一目录。程序核验固定版本 SHA-256，仅提取正常请求的 HTTP 方法和路径。训练集用于调参，测试集独立报告。示例表达式仅对可比字段做投影，缺失的 ASN 不参与统计。

| 来源 | 训练文件与正常请求 | 测试文件与正常请求 | 测试路径含 .jsp |
| --- | --- | --- | --- |
| HTTP CSIC 2010 | `normalTrafficTraining.txt` 36,000 | `normalTrafficTest.txt` 36,000 | 26,000 / 36,000 |
| ECML/PKDD 2007 | `xml_train.txt` 24,504 | `xml_test.txt` 10,502 | 295 / 10,502 |

ECML/PKDD 文件位于 `ecml_pkdd/dataset_ecml_pkdd_train_test/`，仅使用 `class: Valid`。路径命中比例不能替代真实站点的七天回放。

[ARTEX vs Mizan Chain](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain) 由 Renzon Cruz 发布（AIR-DS-2026-001 v1.1.0，CC BY-NC 4.0，仅非商业用途）。在获得授权后可选用 `Network Logs & PCAPs/20261206T1848Z/zeek/pcap-20261206T1848Z-web01/http.log`。按单一观测点分析 JSON 格式的 Zeek 日志，避免重复计数。仅输出完整十分钟窗口的候选数量。缺少响应、指纹或监督标签时，不能据此推断准确率。仓库不分发语料、密钥、取证包或模型。

## 开发与测试

需要 Go 1.26、Python 3.12、uv、OpenSSL。Go 入口直接编译 Caddy、Coraza 和本地模块，版本由 go.mod 和 go.sum 锁定。前端采用 FastAPI、Jinja 和本地 HTMX 2.0.8（[许可](turing_wall/static/htmx.LICENSE)）。

```bash
make test
make smoke
make init
uv run uvicorn turing_wall.web:create_app --factory --host 127.0.0.1 --port 8180
```

GitHub Actions 在推送和 PR 时检查 Compose、代码格式、控制面、Go 模块，以及真正的 TLS 网关热更新与回滚。当前交付面向单节点，保留存储、模型和网关适配层。未实现 ClickHouse、Envoy xDS 或多节点一致性，未对生产吞吐和时延作出保证。
