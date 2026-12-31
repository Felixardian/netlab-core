# 第 132 批 · Tailscale Rust 身份存储

基线为 `netlab-core` 的 `main`，提交 `4ecfc70a2ffa2341d305d186c72780a4fecbb92c`。全部仓库改动位于 `experiments/tailscale-slice/`。交付包按仓库根目录覆盖，依赖基线中已有的实验代码和本地补丁。未接管正式 endpoint，未修改或移除 Go 侧车。

**桌面 Unix 默认将身份明文写入 0600 文件，目录为 0700。** 同一用户、具备相应权限的进程或能读取备份的人可能看到身份。CRC 只检测意外损坏。若需要保密与认证，请在首次建档前绑定受保护的宿主提供者。Android 持久模式缺少提供者即拒绝打开。Android 参考类已编译，JNI、真机和生产接入仍待宿主完成。

## 如何使用

宿主只提取 `state_directory`、`ephemeral` 两个字段给 `identity::StorageOptions`。也可使用 `state_dir` 别名，重复字段、未知字段或错误类型会被拒绝。以下代码假定宿主已准备好独立的可信基目录。

```rust
use std::path::Path;
use tailscale_slice::identity::{Identity, StorageCrypto, StorageOptions};

fn restart(base: &Path, crypto: Option<Box<dyn StorageCrypto>>)
    -> tailscale_slice::identity::Result<Identity>
{
    StorageOptions::default().resume(base, crypto)
}
```

| 场景 | 约定与结果 |
|---|---|
| 初次持久注册 | 只在宿主明确选择首次注册时调用 `create`。现有有效记录返回 `Exists`。不可把 `resume` 的错误转成自动注册。 |
| 正常重启 | 调用 `resume`，从离线状态开始。会话仍需完成注册确认与当前节点自视图核对，再由 `access` 放行。保持租约直至 Device 停止。 |
| 路径 | 缺省或空串使用 `base/tailscale`。相对路径从可信基目录逐级创建并拒绝符号链接、上级跳转和非私有目录。绝对路径沿用已有接口，宿主应提供可信的既有父目录。禁止与生产目录共用，检测到 `tailscaled.state` 拒绝打开。 |
| 临时身份 | `ephemeral=true` 时 `create` 和 `resume` 每次都生成新会话。跳过路径、锁、提供者、序列化及磁盘写入。`begin` 返回的配置也带临时标志。过期、轮换、撤销均在内存完成。 |
| 停止与释放 | 临时会话的 `stop` 立即丢弃记录，后续使用返回 `Closed`。持久会话的 `stop` 只断线。两者在 Rust 正常析构时均先释放记录，再释放租约。上游私有材料类型在析构时清零，存储层自有明文缓冲采用 `Zeroizing`。宿主还要停止 Device、释放所有 Config 副本并清理跨语言缓冲。进程强杀没有析构保证，不能承诺擦除外部副本、系统转储或全部序列化器内部临时分配。 |

## 格式、迁移和恢复

主文件继续使用 `identity.sealed` 以免同一路径产生两份身份。**文件名不表示加密状态。** 总长上限 4096 字节。有效负载采用原有 JSON 身份记录，分别表示当前身份与截止时间、过期后保留的稳定部分、撤销终态。在线授权、临时发现材料、登录信息不持久化。

| 字节位置，从 0 开始 | v2 内容 |
|---|---|
| 0–11 | 固定 ASCII 标识 `netlab-ts-id` |
| 12、13 | 版本 2、保护模式。0 为桌面明文，1 为提供者封装。加密时前 14 字节完整传作 AAD。 |
| 14–17 | 正文长度及其逐位取反，均为大端 16 位。长度位损坏不能被误判成半写。 |
| 18 起 | 明文 JSON 或宿主封装结果。宿主写入前要通过本次密文的解密比对。 |
| 最后 4 字节 | 前面所有字节的 CRC-32/ISO-HDLC，大端。加密记录还必须通过提供者的认证。 |

- v1 是上个版本实际使用的加密格式。前 13 字节为旧版 AAD，随后是 24 字节随机数与 XChaCha20-Poly1305 密文和标签。桌面原 `Identity::create/resume` 继续使用加密。显式提供旧材料时，`resume` 先验证并解码 v1，再将原记录原子迁为受保护的 v2。后续读取不重复改写。不支持自动导入 Go 状态，也不隐式切换明文和加密。
- 持有 `tailscaled.state.lock` 的独占租约。竞争者得到 `Busy`。文件相对于目录描述符打开，校验属主、权限、文件类型和单硬链接。新建目录后同步父目录。提交在同目录独占创建 `.identity.next`，写完执行文件 `sync_all`，再用 `renameat` 替换主文件，最后同步目录。失败后当前租约不能继续放行。若改名已完成而目录同步失败，结果不确定，应关闭并重新核验。
- 先读主文件。主文件损坏时，即使暂存文件有效也拒绝覆盖。仅在主文件有效时可清理可判定的半写暂存。完整且有效的暂存由 `resume` 再次同步并发布。只有暂存文件时也必须验证，禁止借机创建新身份。完整候选损坏、未知版本或宿主不可用时保留文件并返回错误。
- 恢复步骤为停止流量并释放租约，保留原目录供受控排查，核对原提供者、版本及权限。仅从对应身份的可信备份显式恢复，再调用 `resume` 核对授权和撤销状态。若没有可用备份，走管理员确认的撤销与重新注册流程。此实验没有外部单调计数器，无法单靠快照防止整目录回滚。
- `Missing` 表示无可恢复主记录，`InvalidState` 表示格式、完整性或认证失败，`UnsupportedVersion` 保留未知版本号，`ProtectionMismatch` 拒绝模式更换，`CryptoRequired` 表示缺少提供者。宿主的不可用、失效或不支持旧版映射到分类错误，不透传平台异常文本或身份内容。

## Android 宿主对接清单

参考实现位于 `android/contract/AndroidStorageCrypto.java`。Android 端的 Rust 持久入口只接受宿主提供者，未提供桌面原始材料快捷入口。Rust 无法仅凭 trait 判断实现是否真正使用了 Android Keystore，宿主须限定实现来源。

| 宿主需要提供 | 接口和验收要求 |
|---|---|
| 实例与目录 | 在应用私有且排除备份的位置，为每个实例分配独立目录和稳定、不含个人信息的别名。新建、加载、撤销、轮换需跨进程串行化。临时模式不创建别名、不访问目录。 |
| 首次建档 | 仅在显式首次注册且确认既无旧记录也无待恢复暂存后调用 `provisionNew(alias)`。Keystore 生成不可导出的 AES-256 句柄，限加解密、GCM、无填充、随机 IV。若建档中断，不自动覆盖已有别名。 |
| 重启查找 | `loadExisting(alias)` 只加载既有句柄。区分用户未解锁、服务不可用、永久失效、缺失。缺失或失效时停止并通知宿主，不生成替代材料。 |
| JNI 封装 | 提供 `StorageCrypto: Send + Sync` 的 Rust 桥。在阻塞工作线程附加 JVM，管理全局引用与局部帧，处理并清除 Java 异常，固定错误分类。释放时撤销引用。禁止将材料写入参数、日志、异常或诊断文件。 |
| 写入 | `seal(aad, clear)` 返回 12 字节平台生成的 IV、密文、16 字节标签顺序拼接的字节数组。参考类清理传入的明文副本。Rust 在暂存前会调用 `open` 自检，宿主授权策略需容许这一对操作。 |
| 读取 | `open(aad, sealed)` 必须先认证再返回明文。按原样传入 AAD。JNI 复制到可清零缓冲后，立即在成功与失败路径清理 Java 数组。错误标签映射为拒绝，严禁重试明文。 |
| 旧版与轮换 | `open_v1` 默认拒绝。只有掌握原始旧版材料且获得迁移授权的宿主才能实现该回调。Android 参考类不直接解旧版。轮换时保留旧句柄至新记录同步并重读验证，清理旧别名、删除或重注册均须单独明确授权。普通断线不删除。 |
| 设备验收 | 补齐 JNI 后，在设备上验证首次建档、进程重启、锁屏与解锁、句柄失效、并发、断电窗口、备份恢复和临时模式无文件。分别确认硬件保护等级与业务要求。 |

## 离线验证与边界

- 在 `experiments/tailscale-slice/` 使用 Rust 1.101.0 和锁定缓存。原基线 17 项通过。最终 `cargo test --offline --locked --all-targets --quiet` 通过 31 项，分别是库 22 项、命令行单元 6 项、集成 3 项，无失败、无忽略。`cargo fmt --all --check`、`cargo clippy --offline --locked --all-targets -- -D warnings` 和 `git diff --check` 通过。
- `python3 -B check_storage.py --repeat 50` 连续 50 轮通过，每轮 21 项身份测试，共 1,050 次，临时目录逐轮无残留。覆盖明文和受保护往返、权限、三种旧记录迁移、错误提供者和损坏恢复、逐位置截断与单字节修改、八线程竞争、真实子进程强杀、临时模式与路径隔离。
- 首轮曾见 `unexpected lease outcome Missing` 和迁移后立即重开偶发 `Busy`。macOS 最小复现中，100 组八线程初次开锁出现 171 次意外缺失。改为独占创建锁文件，仅在已存在时重新打开，并在租约析构时显式解锁。对照 100 组得到 100 次成功、700 次忙，完整 50 轮未再复现。
- 以 NDK r30、API 24、匹配的 Rust 目标标准库执行 `cargo build --offline --locked --target aarch64-linux-android --lib`，生成 ARM aarch64 共享库。JDK 17 配合 Android 35 的 `android.jar` 执行 `javac --release 8 -Xlint:all -Werror` 通过。另用临时 JVM 测试程序及一次性 JCA 句柄完成 50 轮 AES-GCM 往返、随机 IV、错误 AAD、损坏标签、长度拒绝和明文数组清理。该程序未调用设备 Keystore，未接 JNI。
- 独立跨版本复核使用基线原版库和临时示例生成活动、已撤销两份合成 v1 快照。由覆盖包中的新库实际读取，确认活动身份序列化材料的本地比对结果相同，撤销态仍阻断，两个文件均升级为加密 v2，无暂存残留。
- 覆盖包仅含实验目录下 13 个文件。对干净基线解包后逐文件比对一致，重跑 31 项测试和格式检查通过，额外 5 轮身份复核通过 105 次且无残留。主仓正式 endpoint、Go 侧车及实验外路径均无改动。

| 层次 | 本批验证结论 |
|---|---|
| 配置解析 | 覆盖存储字段的 JSON 投影、默认路径、别名、重复与非法值。主仓完整选项解析器未更改。 |
| 后端能力 | 验证桌面权限、受保护读写、v1 迁移、恢复、并发与临时生命周期。Android 完成编译和 JVM 接口测试，尚无设备 Keystore 验收。 |
| 握手与转发 | 无真实节点、无控制面连接。合成注册回复与自视图只用于离线状态机。 |
| 兼容性 | 对照上游源码，未做官方二进制差分、Go 数据互读、生产替换或 Windows 存储验证。 |

## 依据与有意差异

- sing-box [option/tailscale.go 第 18–21 行](https://github.com/SagerNet/sing-box/blob/1914b7044e237153661c19205a4f9f9fc525354d/option/tailscale.go#L18-L21) 定义存储路径与临时选项。[protocol/tailscale/endpoint.go 第 97–101 行](https://github.com/SagerNet/sing-box/blob/1914b7044e237153661c19205a4f9f9fc525354d/protocol/tailscale/endpoint.go#L97-L101) 使用宿主基路径并拒绝复用目录，[第 287–322 行](https://github.com/SagerNet/sing-box/blob/1914b7044e237153661c19205a4f9f9fc525354d/protocol/tailscale/endpoint.go#L287-L322) 建私有目录并加锁。实验按本批要求在临时模式跳过所有文件操作，使用独立格式及更严格的私有目录约束。宿主负责环境展开，库不读取环境。
- Android 官方 [Keystore 系统](https://developer.android.com/privacy-and-security/keystore) 说明不可导出句柄和密钥使用限制。[加密建议](https://developer.android.com/privacy-and-security/cryptography) 列出 AES-GCM。参考类采用此组合，设备能力与是否由硬件保护仍需宿主核实。
