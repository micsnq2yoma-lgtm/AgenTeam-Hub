# AgenTeam Hub

自建的 AgenTeam 上游服务。本仓库闭源（私有），目前包含：

- **账号服务**：仅限受邀成员的手机短信 / 邮箱验证码登录、会话与设备管理；
- **Skills 中心**：团队 Skill 目录、CI 签名的 Skill 包、安装策略（必装 / 推荐 / 可选）、版本下架与安装统计。

- 账号、Skills 与转写使用 Protocol 仓库的 `hub-api/{auth,skills,speech}.openapi.yaml`。[AgenTeam-Protocol](https://github.com/micsnq2yoma-lgtm/AgenTeam-Protocol)
- **云转写**使用团队自有的识别密钥处理成员上传的音频。音频在任务结束时删除，其余模型流量由客户端处理。
- 技术栈：Rust 1.92（`rust-toolchain.toml`）、axum、tokio、PostgreSQL（sqlx）、Docker Compose + Caddy。

## 接口一览

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/v1/auth/sms/send` | `{phone}`，仅中国大陆手机号；验证码由阿里云号码认证服务生成并校验，Hub 不保存 |
| POST | `/v1/auth/sms/verify` | `{phone, code, device}` → 登录，返回 token 与新设备。`device.client_id`（可选）为客户端安装 id：同一 id 再次登录会先吊销该用户带同一 id 的旧设备 |
| POST | `/v1/auth/email/send` | `{email}`，Hub 生成 6 位码，只存加盐哈希，10 分钟，最多 5 次尝试 |
| POST | `/v1/auth/email/verify` | `{email, code, device}` → 登录 |
| POST | `/v1/auth/refresh` | 已绑设备签名轮换。同一幂等键可在固定窗口内找回未消费后继 |
| POST | `/v1/auth/logout` | 注销当前设备 |
| GET | `/v1/me` | 当前用户（含昵称、头像摘要）、登录方式、当前设备 id |
| PATCH | `/v1/me` | `{display_name}`：1–32 字符；`null` 或空白清除 |
| GET / PUT / DELETE | `/v1/me/avatar` | 头像：PUT 原始图片（webp / png / jpeg，≤ 256 KiB，校验魔数，不转码） |
| GET | `/v1/devices` | 设备列表（含已吊销） |
| DELETE | `/v1/devices/{id}` | 吊销设备及其所有会话 |

Skills 中心（成员需登录；`/v1/admin/*` 需管理员角色；`/v1/publish/*` 用 CI 发布令牌）：

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/v1/skills` | 团队目录：每个 Skill 的策略与当前版本（含签名，客户端自行校验） |
| GET | `/v1/skills/{name}/versions` | 全部版本（新到旧，含已下架） |
| GET | `/v1/skills/{name}/versions/{version}/bundle` | 下载签名 zip；已下架返回 `410` |
| PUT | `/v1/devices/current/skills` | 上报本设备已安装的团队 Skill（用于安装统计） |
| GET | `/v1/admin/skills` | 管理视图：策略、版本、各版本安装设备数 |
| PUT | `/v1/admin/skills/{name}/policy` | 设置 `required` / `recommended` / `optional` |
| POST / DELETE | `/v1/admin/skills/{name}/versions/{version}/yank` | 下架 / 恢复某版本；客户端随之回退 |
| POST | `/v1/publish/skills` | AgenTeam-Skills CI 发布签名包 |

错误统一为 `{"error":{"code","message","retry_after_seconds?"}}`，`code` 列表见契约。客户端规则：只有 `401` 表示凭据失效。

组织模型网关（ISS-008；需 Hub 配置 `HUB_LLM_MASTER_KEY`，未配置时关闭，目录接口返回 503）：

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/v1/me/llm-catalog` | 当前用户所属、且已配置上游与模型的全部组织，含模型白名单与今日（UTC+8）个人 / 全科微元用量 |
| POST | `/v1/orgs/{slug}/llm/anthropic/v1/messages` | Anthropic 协议零翻译直通；需 Hub 令牌 + 设备 Ed25519 PoP 签名头 |

组织网关的错误体是 Anthropic 结构 `{"type":"error","error":{"type","code","message"}}`，`code` 取 `device_pop_invalid`、`forbidden`、`model_not_allowed`、`concurrency_limit_exceeded`、`rate_limit_exceeded`、`org_quota_exceeded`、`upstream_unavailable`、`upstream_auth_error`。上游 401/403 统一映射为 502 `upstream_auth_error`，不返回上游错误正文。

## 安全与防滥用要点

- **仅受邀**：首次登录只有在邀请名单里的手机号 / 邮箱才会建号。默认不给陌生标识发码（见下条），`403 not_invited` 只出现在发码后邀请被撤销等情况，且总在验证码正确之后，不泄露名单。
- **短信和邮件都不发给陌生标识**：既未注册也未受邀的号码 / 邮箱，`send` 返回同样的 202 和同样的冷却，但不真的发送（短信省钱、防轰炸；邮件保护发信域名信誉），这类标识 `verify` 永远是 `invalid_code`。可分别用 `sms_require_eligible_before_send = false`、`email_require_eligible_before_send = false` 关闭。
- **阿里云核验结果**：只有 `Code=OK` 且 `VerifyResult=PASS` 才算通过；`VerifyResult=UNKNOWN` 或 `isv.ValidateFail` 是验证码错误。欠费（`isv.OUT_OF_SERVICE`）、限流（`isp.QPS_LIMIT`、`isv.BUSINESS_LIMIT_CONTROL`、`biz.FREQUENCY`）、签名 / 模板缺失等返回 `upstream_unavailable`，不计入用户失败次数，不会因账户问题锁住成员。
- **频率限制**（`[auth]` 可调）：同一号码 / 邮箱 60 秒冷却、每 24 小时 10 次；同一 IP 每小时发送 30 次、校验 60 次；同一标识 15 分钟内失败 5 次即锁定；全站每 24 小时最多 300 条短信。
- **响应不暴露账号是否存在**：限流先于名单判断，未知与已知标识得到相同响应和相同冷却。
- **刷新协议**：每次逻辑刷新生成一个 16–128 位可见 ASCII 的 `Idempotency-Key`。用已绑设备 Ed25519 密钥签署 `POST\n/v1/auth/refresh\n{timestamp}\n{nonce}\n{body_sha256}\n{Idempotency-Key}`，发送 `x-hub-timestamp`、`x-hub-nonce`、`x-hub-body-sha256`、`x-hub-device-sig`。重试沿用同一幂等键，更新 nonce 并重新签名。找回窗口从首次轮换起算，默认 600 秒（HUB_REFRESH_GRACE_SECONDS）。收到 409 `refresh_version_conflict` 时重读共享凭据。部署前需同步升级客户端，旧版无签名刷新将被拒绝。
- **Token**：access 默认 60 分钟（HUB_ACCESS_TTL_SECONDS）、refresh 家族最长默认 30 天，均为 256 位随机串，库里只存 SHA-256；邮箱验证码存 `HMAC(pepper, salt‖email‖code)`，比较用常量时间。
- **日志**：手机号 / 邮箱只以脱敏形式出现（`+86 138****5678`、`a***@example.com`），从不记录验证码、token、请求体或请求头；有测试守护。
- **Skill 包签名**：AgenTeam-Skills 的 CI 用只存在于 CI 密钥里的 Ed25519 私钥签名每个包，Hub 在发布时按 `[skills] trusted_keys` 校验，客户端安装前再用内置公钥校验一次。Hub 不持有私钥、不需要 GitHub 凭据，被攻破也只能扣住或回退 Skill，无法伪造或篡改。同一版本号不能换内容；内容与当前版本相同的发布不产生新版本。
- **组织模型网关零留存**：`/v1/orgs/*/llm/*` 验签后检查按量能力，仅在模型映射或限制输出时重写 JSON，不转发 anthropic-beta 或内部请求头；响应经 16 KiB 行缓冲旁路只取 `message_start` / `message_delta` 的 4 个整数字段，随即丢弃。全库无任何 Prompt / Response / 上游报错原文列，上游 4xx/5xx 只记录状态码。上游 Key 以 AES-256-GCM 封存并绑定 `AAD = agenteam-org-llm-v1:{team}:{vendor}`，明文只在单次转发期间存在于内存。
- **防盗刷**：网关请求必须带 `X-Hub-Timestamp`（±60s）、`X-Hub-Nonce`（120s 内存去重）、`X-Hub-Body-Sha256` 与 OS 钥匙串中设备私钥的 `X-Hub-Device-Sig` 签名；另有单成员 3 路并发、20 RPM 与个人 / 全科日预算（默认 ¥50 / ¥200）熔断。成员被移出组织时，其进行中的流立即被取消。
- **其他**：请求体上限 16 KiB（头像上传 256 KiB、CI 发布 16 MiB、组织网关 16 MiB，Skill 包本身最大 10 MiB）；不发送 CORS 头（客户端走 Rust reqwest，不是浏览器）；限流计数在进程内存中（单实例部署，重启会清零）。

## 开发

媒体测试需要本机 `ffmpeg`、`ffprobe` 在 PATH 中；只动态合成音频，不使用真实录音、网络或密钥。正式 CI 同时验证 Ubuntu 和运行镜像对应的 Debian Bookworm。非 Linux 仅运行测试，生产媒体构造器拒绝缺少硬资源限制的平台。

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test                      # 内存存储 + 假短信/邮件 + 手动时钟，不需要数据库、网络或密钥
HUB_TEST_DATABASE_URL=postgres://user@127.0.0.1/hub_test cargo test --test store_conformance
                                # 可选：对真实 PostgreSQL 跑同一套存储一致性测试（每次用临时 schema）
```

本地运行服务：设置 `HUB_DATABASE_URL`、`HUB_CODE_PEPPER`（≥32 字符），可选 `HUB_CONFIG=config/hub.toml`；不配置配置文件时短信和邮件均为 `disabled`。

### 云转写

| 方法 | 路径 | 功能 |
|---|---|---|
| POST | `/v1/speech/jobs` | 成员上传单个音频文件，携带 UUID 格式的 Idempotency-Key；202 返回任务 ID |
| GET / DELETE | `/v1/speech/jobs/{id}` | 创建者查询结果，或取消任务、删除音频与结果 |
| GET | `/v1/speech/blobs/{token}` | 厂商使用的单次音频分块下载，链接有效期十分钟 |
| GET | `/v1/speech/usage` | 本人的 UTC 日、月用量和上限 |
| GET | `/v1/admin/speech/usage/{member}` | 管理员查询指定成员的用量 |

默认额度为零。启用前在 `[speech]` 设置每日、每月额度，在 `[speech.provider]` 设置厂商 API、结果文件与 Hub 的 HTTPS 源站、凭据环境变量名和全局并发数。Compose 把 `HUB_SPEECH_PROVIDER_KEY` 传给 Hub，文件只写环境变量名。生产厂商为异步文件识别 Paraformer-v2。客户端无需厂商账号或密钥。

音频保存在 Hub 用户独占的 `speech_spool` 卷，FFmpeg 一次解码到单声道 16 kHz PCM WAV。默认四小时以内整段提交，保留厂商返回的说话人标签。默认卷预算 4 GiB。上传期限按最大输入和 64 KiB/s 上行计算，另计探测、整段解码和写盘受理时间。默认 200 MiB 输入得到 3,680 秒，请同步核对入口代理的超时配置。资源上限和验收证据见[媒体执行边界](docs/speech-media.md)与[S2 交付记录](docs/delivery/S2.md)。

Hub 完成任务后保留私有结果 24 小时。备份排除任务正文和下载授权，访问日志只记录路由模板。预占参与新任务的额度判断，厂商成功且 Hub 结算后更新显示用量。客户端首次读取结果后保留计费。未领取的结果过期，或从备份恢复后已经无法领取，系统释放该笔用量。

## 部署（香港 2C4G 服务器）

### 你需要准备的东西

| 项目 | 说明 |
|---|---|
| 服务器 | 香港 2 核 4 GB、80–100 GB SSD、优化线路，Ubuntu 24.04；开放 80 / 443（TCP）和 443（UDP） |
| 域名 | 一个子域名（如 `hub.example.com`）的 A 记录指向服务器 IP；Caddy 自动申请 Let's Encrypt 证书 |
| 阿里云号码认证服务 | 已实名的阿里云账号开通"号码认证服务 → 短信认证"；记下控制台提供的**预置签名名称**和**模板 CODE**（以及模板变量）；建一个 **RAM 子用户**，只授予号码认证服务（Dypnsapi）短信认证相关权限，生成 AccessKey |
| 发信 | 一个 SMTP 发信账号（阿里云邮件推送 / SES / Resend / Postmark 等）和发件域名（如 `mail.example.com`） |
| 发件域名 DNS | **SPF**：按发信商要求加 TXT（如 `v=spf1 include:spf1.dm.aliyun.com -all`）；**DKIM**：添加发信商给的 DKIM TXT/CNAME；**DMARC**：`_dmarc.mail.example.com TXT "v=DMARC1; p=quarantine; rua=mailto:你的邮箱"`。缺任何一项，QQ / 163 邮箱很可能进垃圾箱 |
| 隐私政策 | 写明收集手机号、邮箱和设备名，存放在香港 |

### 步骤

```sh
# 1. 安装 Docker（官方脚本或发行版包），然后取代码
sudo mkdir -p /opt/agenteam-hub && sudo chown $USER /opt/agenteam-hub
git clone git@github.com:micsnq2yoma-lgtm/AgenTeam-Hub.git /opt/agenteam-hub
cd /opt/agenteam-hub

# 2. 配置
cp .env.example .env && chmod 600 .env
#    编辑 .env：HUB_DOMAIN、ACME_EMAIL、POSTGRES_PASSWORD（openssl rand -hex 24）、
#    HUB_CODE_PEPPER（openssl rand -hex 32）、阿里云 AccessKey、SMTP 密码
cp config/hub.example.toml config/hub.toml
#    编辑 config/hub.toml：[sms] sign_name / template_code / template_param，
#    [mail] smtp_host / smtp_port / smtp_tls / smtp_username / from

# 3. 启动（首次会在服务器上编译，约数分钟）
docker compose up -d --build
docker compose logs -f hub          # 看到 "hub listening" 即可
curl https://$HUB_DOMAIN/healthz    # ok

# 4. 邀请成员（不需要网页后台）
docker compose exec hub hub-admin invite add 13812345678 --note 张三
docker compose exec hub hub-admin invite add alice@example.com
docker compose exec hub hub-admin invite list
docker compose exec hub hub-admin invite revoke alice@example.com

# 5. 管理员与 Skills 中心
docker compose exec hub hub-admin user set-role alice@example.com admin   # 对方需先登录过一次
docker compose exec hub hub-admin publisher-token create --note "AgenTeam-Skills CI"
#    把输出的 pt_… 存为 AgenTeam-Skills 仓库的 HUB_PUBLISH_TOKEN secret（只显示一次）
docker compose exec hub hub-admin skill list
docker compose exec hub hub-admin skill policy invoice-reimbursement required
docker compose exec hub hub-admin skill yank invoice-reimbursement 20261202-a1b2c3d --reason "回执识别出错"

# 6. 每日备份（再把 backups/ 同步到 OSS 或任意 S3）
crontab -e   # 17 3 * * * cd /opt/agenteam-hub && ./deploy/backup.sh >> backups/backup.log 2>&1
```

### 多机构网关（0014）

- 新路由只支持 Anthropic Messages。接入点填 HTTPS 根路径，例如 DeepSeek `/anthropic`、百炼 `/apps/anthropic`、火山方舟 `/api/compatible`、ZenMux `https://zenmux.ai/api/anthropic`，Hub 追加 `/v1/messages`。共享凭据用 `MasterKey::seal_route` 绑定凭据 ID、接入点 ID 和完整根路径。换址须重封。
- 每个机构必须同时启用模型绑定和路由授权，含 overseas_premium。专属优先；绑定失效时拒绝请求。仅无新绑定时读取旧密文。旧管理命令仅操作旧表。
- 限单实例。按组织串行准入，出站前持久化预占。预算规则 subject 为组织空串、成员 UUID、分组名或公开模型 ID，按上海准入日/月叠加。只配置固定价、输入含缓存不超过上下文、输出含思考不超过 max_tokens 的端点。输入预占取上下文窗口与「解压后请求字节数 + 模型别名增长字节数 + 1024 个封装余量」的较小值，按最贵输入或缓存单价计算。仅适用于满足这一字节分词上界的端点，不适用于按外部引用展开计费的输入。尾额下调由 x-hub-max-tokens-clamped 返回实际上限。
- 结算价用人民币，采购按原币与月初锁定汇率记账，人民币汇率恒为 1。旧日表 cost_micro_cny 仍为客户账。启动时超过 15 分钟的未结意图进入 pending_reconcile，未对账前持续占用额度。SQLx 0.8.6 回滚需保留 0014 原校验和并构建兼容版本，禁止直接部署缺少迁移的旧镜像。

### 组织模型网关（DeepSeek）

写进 `.env` 的 `HUB_LLM_MASTER_KEY`（`openssl rand -base64 32`，32 字节 base64）后重启 hub。轮换时把旧值放进 `HUB_LLM_MASTER_KEY_PREV`，重新执行一次 `llm set-upstream` 即可，无需停机。

```sh
# 组织密钥只经环境变量传入，避免出现在进程列表里
docker compose exec -e HUB_LLM_UPSTREAM_KEY=sk-… hub hub-admin llm set-upstream eentmzk \
    --vendor deepseek --base-url https://api.deepseek.com/anthropic

# 单价按人民币 / 百万 Token 给出，内部换算为微元整数
docker compose exec hub hub-admin llm add-model eentmzk \
    --model-id deepseek-chat --display-name "DeepSeek Chat" \
    --input-cny-per-1m 2 --cache-read-cny-per-1m 0.2 \
    --cache-write-cny-per-1m 2 --output-cny-per-1m 8 --default

# 默认即 ¥50/人/日 与 ¥200/全科/日；省略 --member-monthly-cny / --team-monthly-cny 即不设月上限
docker compose exec hub hub-admin llm set-policy eentmzk --member-daily-cny 50 --team-daily-cny 200

docker compose exec hub hub-admin llm stats eentmzk          # 今日（UTC+8）按人 / 模型用量
```

> `deploy/Caddyfile` 与 `deploy/sites/` 是单文件 / 目录 bind mount：在宿主机替换文件后，运行中的 Caddy 容器仍指向旧 inode，必须执行 `docker compose up -d --force-recreate caddy`，并用 `docker exec agenteam-hub-caddy-1 grep -c @llmProxy /etc/caddy/Caddyfile` 复核；否则 Caddy 继续读旧配置（LLM 16MB 专块会静默失效，请求落回 64KB 兜底）。

升级：`git pull && docker compose up -d --build`（数据库迁移在启动时自动执行）。

### 首次上线自检

1. 用自己的手机号（已邀请）调用 `/v1/auth/sms/send`，确认收到短信且签名 / 模板正确；再 `verify` 登录。
2. 用一个未邀请号码调用 `send`：应返回 202 且**不**收到短信。
3. 邮箱登录一次，检查邮件是否进收件箱、邮件头里 SPF / DKIM / DMARC 均为 pass。
4. `docker compose logs hub` 中只应看到脱敏的手机号 / 邮箱。

## 目录

```
crates/hub/src/
  service.rs      业务逻辑（登录、限流、会话、设备）
  http.rs         axum 路由与提取器
  store/          Store / SkillStore 的两种实现：memory.rs（测试）与 postgres.rs
  sms/            SmsVerifier trait；aliyun.rs（号码认证服务）与 acs3.rs（签名）
  mail/           MailSender trait；SMTP 实现
  skills.rs       Skills 中心：SkillStore trait、签名校验、业务逻辑
  llm/            组织模型网关：vault.rs（AES-256-GCM 托管）、pop.rs（设备验签）、
                  proxy.rs（SSE 直通与断连结算）、usage.rs（用量嗅探与微元计价）
  admin.rs        hub-admin：邀请、角色、发布令牌、Skill 策略与下架、组织模型网关
crates/hub/migrations/  数据库迁移
config/hub.example.toml 配置模板
deploy/                 Caddyfile、备份脚本
```

### 独立机构管理台（0015）

默认关闭。设置独立的 32 字节随机 Base64 密钥 HUB_CONSOLE_KEY（轮换时保留 HUB_CONSOLE_KEY_PREV），不要复用 LLM 主密钥。通过受控终端临时注入 HUB_CONSOLE_PASSWORD（至少 16 字符，含字母、数字、标点）与 HUB_CONSOLE_TOTP（与验证器配对的随机 Base32 密钥，至少 160 位）。运行 `hub-admin console-create <username>` 仅可初始化首位总控。追加 `--team <uuid>` 创建单机构只读账号。创建后清除临时变量，禁止写入镜像或参数。停用账号将阻止现有 Cookie 使用。

配置 HUB_CONSOLE_BIND 为内部地址（容器内 0.0.0.0:8081，仅 Caddy 可达，不映射宿主公网），单独 HTTPS 域名导入 deploy/Caddyfile 的 console_site，静态目录 console/ 只读挂载至 /srv/console。Linux 可设置 HUB_CONSOLE_ORIGIN 为该 HTTPS 源以启用 WebAuthn。首次使用口令和动态码登录，注册后可用通行密钥代替口令，仍须动态码。每个验证码仅一次，连续失败五次锁账号十分钟。会话 15 分钟。需保留可写临时空间用于低内存 XLSX 导出。

成员停用仅限对应组织网关和图标，保留成员关系及账单。对账核销按预占时锁定的价本结算，释放仅适用于已确认未计费的请求。汇率按月初日期填写，写入后不可修改。SQLx 0.8.6 回滚必须保留相同校验和的 0015 迁移并构建兼容镜像，停用状态也必须保留在回滚代码中。
