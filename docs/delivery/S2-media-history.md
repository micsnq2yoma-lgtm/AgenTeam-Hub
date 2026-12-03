# S2 媒体候选历史记录

下文保留早期候选提交的原始结论。当前验收见 [S2 交付](S2.md)。

## 历史候选评审


**当前未通过验收，暂停媒体实现变更。** 冻结候选为
`5aeebb998cb9ca824c1194f92f90868de8af02bb`。独立 L4 已确认逐块 seek 丢失
WebM 样本；最新 Bookworm CI 同样失败。此前媒体后续交付仅加入报告和源代码探针，
没有修复该连续性问题，也没有放宽测试。详见 [L4 原始报告](S2-review.md) 和
[连续解码资源模型方案](../speech-media-streaming-plan.md)。待用户确认资源模型后再实现。

[独立方案复核](S2-streaming-review.md) 对 `f7c072b` 文档提出借用 future 丢弃、
CPU 块基准原子核算和 provider 持有期限三个澄清项。方案已补要求，并补充跨块读余量、
EOF 前全块仅为 provisional、恢复 decode recipe identity；**只改文档，尚无实现或动态验收**。
provider deadline/retry/reader 持有策略仍是完整 S2 启用前待明确门槛，本轮没有代替用户定值。

[HTTP trace 脱敏修复](S2-http-trace.md) 独立修正了开启请求追踪时可复现的 raw URI / query
和非标准 method 泄漏：只记录注册路由模板与固定方法标签。未核实生产实际日志，未修改日志过滤。现有 HTTP / auth
脱敏回归本机通过；完整验证及 CI 状态见该报告。此项不修改被冻结的媒体实现，
不表示 S2 或完整 speech 日志验收通过。

## 范围与实际实现

- 仓库 / 分支：AgenTeam-Hub / `feat/speech-transcription`。
- 工作树：`E:/ArmBuild/hub-speech-server`；基线 `905905a7f561c36658319b3f97547fe167620e5b`。
- 用户已允许 FFmpeg/ffprobe 子进程，要求资源上限、取消清理和日志脱敏测试。主 Agent 将本轮限定为既定 S2 job/Store owner 可调用的媒体阶段；未定额度语义没有自行决定。
- `speech::media` 实现流式限额摄入、MIME/头/音频流校验、受限 probe、单声道 16 kHz WAV 分块、取消/超时、清理恢复接口。私有原件可 seek，支持尾部 moov M4A；MOV 外部引用关闭，固定 demuxer 排除伪播放列表。声明时长只作提示，实际测量按解码样本，不新增总时长上限。
- Linux exec 前限制总地址空间、累计 CPU、core、文件描述符和子进程文件写入；并发、线程、输出和共享临时盘另有限额。取消、异常及 abort 终止进程组；正常退出也清理残留后代。失败清理保留预算和目录，供同一 owner 重试。旧 chunk 引用不能读到新块。
- 清空子进程继承环境，stderr 直接丢弃，错误只含固定消息。没有第二队列、daemon 或转写存储。详细边界见 [speech-media.md](../speech-media.md)。
- 主审发现 abort 后先释放 semaphore/磁盘预算、稍后才 reap 的窗口，已将进程 permit 和文件/预算 lease 绑定到同一子进程回收；增加可控 gate 回归，验证未 reap 时立即重试仍 busy、原件与预算仍保留。运行时本身退出导致回收无法确认时 fail-closed，重启由 owner 协调孤儿清理。
- PreparedChunk 返回持有同一资源 lease 的 Read/Seek reader；旧 reader 未关闭时拒绝分块替换，终态清理关闭新 open，现存 reader 关闭后才释放磁盘预算。回归证明不会把 unlink 误当成 FD 已释放。
- 独立 L4 在首个候选上复现同块可重复 open 4096 次的 FD 缺口；现限制每块一个活动 reader，重复 open 返回 Busy，关闭后恢复，cleanup 后不能新开。
- 独立 L4 复现 Matroska/Opus 可冒充 WebM；现追加有界 EBML DocType 解析，仅接受唯一的 `webm`，拒绝 Matroska、无限/截断/重复头，合成回归通过。
- 自审补修空输出判定：只有解码器成功退出后的非首块空 PCM 才是 EOF，失败退出不能被误当成正常音频结束。
- Dockerfile 增加工具，CI 增加真实媒体与 Debian Bookworm 检查。现有 Compose、HTTP、生产环境未启用转写。

## 验证（实现候选 `5aeebb9`，尚未全部通过）

- `cargo test --locked -p hub --lib speech::media`：Windows 本机 **21 passed; 0 failed; 0 ignored**，包括六格式动态合成、尾 moov、seek/EOF 与失败空输出区别、Opus/DocType 限制、伪播放列表、MOV 外部 alias、旧 chunk、取消/abort、回收前立即重试、读取句柄持有预算、超时、输出/磁盘预算、清理恢复及脱敏。该测试集通过不代表下列独立分块连续性探针通过。
- 本机实际工具为 FFmpeg 9.1；不作为 Debian Bookworm 5.1 或生产验证。Linux 专属 AS/CPU/core/进程组/符号链接测试已在上述 CI 通过；Bookworm 分块检查仍失败。
- 初次测试发现 Linux 默认路径不适用于 Windows 测试夹具，已显式设置夹具路径，未放宽生产平台限制。
- 首次 clippy 发现 `manual_is_multiple_of`，已修正，没有 suppress。
- [首轮 Linux CI](https://github.com/micsnq2yoma-lgtm/AgenTeam-Hub/actions/runs/47062830203) 发现 siginfo_t 跨 await 使 future 非 Send；已将 waitid 观察移至同步函数，未添加 unsafe Send 或跳过检查。后续 Ubuntu CI 已通过该问题。
- `cargo fmt --check`、单独 fake_child 的 rustfmt 与 `cargo clippy --locked --all-targets -- -D warnings`：通过。
- `cargo test --locked`：全部 suite 通过（lib 33、admin 5、aliyun 2、auth 32、logging 1、skills 8、store 2；之后的媒体变更与新增回归已在上述媒体集通过）。本机未设置 PostgreSQL 测试连接，原有 PG 用例按仓库约定提前返回；不能计作真实 PG 验证。
- [CI 47063956020](https://github.com/micsnq2yoma-lgtm/AgenTeam-Hub/actions/runs/47063956020)：Ubuntu 的 fmt/clippy/全库测试/真实 PG 通过；Bookworm 实际 FFmpeg 5.1.9，媒体 22 过、1 失败（六格式首块样本数断言）。这是 L4 独立核对的前一候选 CI。
- **最新实现 CI：[47064968653](https://github.com/micsnq2yoma-lgtm/AgenTeam-Hub/actions/runs/47064968653)，结论 failure。** head `5aeebb998cb9ca824c1194f92f90868de8af02bb`；Ubuntu fmt/clippy/全库/真实 PostgreSQL 成功，Bookworm FFmpeg **5.1.9-0+deb12u1，24 通过、1 失败**。失败断言明确为 `synthetic webm sample count out of range: 15880`；不是网络偶发失败，不重跑掩盖、不放宽断言。此项由实现负责人回读，未改写 L4 原报告的独立验证范围。
- **独立验收未通过**：Windows 9.1 的 3.25125 秒 WebM 整段 52020 样本，当前分块合计 51828。12.25125 秒 chirp 又显示首块 15880 及中间边界偏移；部分选项即使总数正确仍重/漏。L4 最终三个对抗探针为 2 过、1 失败（连续性）；FD 数和 Matroska DocType 修复已复核。停止继续试探 seek 标志，改交连续解码方案，不能将媒体阶段或整项 S2 记为完成。
- [Draft PR #1](https://github.com/micsnq2yoma-lgtm/AgenTeam-Hub/pull/1) 供远程审查；上述正式实现 CI 已失败。文档提交触发的后续 CI 必须另读结果，不能替代此固定实现结论。原始 L4 报告、两个 Python 诊断及两个 Rust 对抗测试的源代码位于 [probes](probes/README.md)，没有上传生成音频、二进制、rlib 或工作树导出。

## tasks.md 验收映射

| 项 | 当前结果 |
|---|---|
| D1 | fmt check、全 targets clippy 通过 |
| D2 | 本机媒体 21 项通过；Ubuntu 全库/真实 PG 通过；Bookworm 与独立 WebM 连续性未通过 |
| D3 | 仅动态合成、fake 子进程和临时目录；无真实密钥/音频/用户目录 |
| D4 | Draft PR 已推送；正式 CI failure，媒体验收未通过 |
| D5 | README/媒体文档区分阶段实现与未启用功能 |
| AC-S2-1 | 仅媒体取消/超时/清理部分；HTTP、厂商、额度、blob、重启续轮询未实现，整项未通过 |
| AC-S2-2 | 未新增 Store 方法；speech PostgreSQL 一致性未实现 |
| AC-S2-3 | 组件超限/类型/头校验通过；HTTP 错误映射未接通 |
| AC-S2-4 | 媒体脱敏与现有 HTTP trace 脱敏本机通过（见专项报告）；speech blob/厂商/HTTP 未实现，整项未通过 |
| AC-S2-5 | 未验证：无测试环境/区域/凭据与真实调用授权 |
| AC-S2-6 | 镜像工具与说明已准备；临时卷、公网厂商配置和 Caddy 例外未部署/未验证 |

## 未完成与上线状态

连续解码方案拟沿同一 job/FFmpeg/stdout 管道按实际样本顺序切块；无新 daemon 或
durable owner。但固定累计内核 CPU 上限与无总时长限制存在冲突，拟议的逐块 CPU
采样预算比原内核限制弱，且 provider 等待仍占全部进程/内存/文件预算。实际 Hub
容器 CPU 配额没有证据表明已配置，同机测试环境也未部署。该资源模型须用户确认，
硬 CPU 比例及容量验证是未来部署门槛；当前仅提交方案，不实施或宣称已有保障。

S1 used/reserved/失败取消的计数含义未定；未添加第二账本。完整 S2 仍需 Store durable job、取消胜出/代次 CAS、一次性 blob、厂商 ID 恢复、上传/poll 超时、主动及恢复清理、24 小时结果保留。厂商 10 分钟一次性下载兼容性仍未验证，不放宽以换通过。

现有 TraceLayer 原始 URI 已在候选代码中修复并补动态回归，尚未部署；Caddy 64 KiB 和
14 天全库备份尚未按 speech 改造，这些门槛满足前不可启用。没有读取秘密、连接服务器、
调用收费厂商、部署、合并 main 或更新安装客户端。
