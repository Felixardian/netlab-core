# HANDOFF · 第 132 批

## 1. 当前总目标与验收标准

在 `netlab-core` 的 `experiments/tailscale-slice/` 独立实现版本化身份存储、受控迁移、原子提交、宿主加密接口和临时会话清理。以离线测试、50 轮校准、Android 编译检查和实验目录外零改动为验收依据。

## 2. 已完成改动清单

基线 `4ecfc70a2ffa2341d305d186c72780a4fecbb92c`。以下路径均相对 `experiments/tailscale-slice/`。交付 ZIP 从仓库根目录覆盖。已有独立工作树时先保留本地修改并检查同名文件。

| 文件 | 关键内容 |
|---|---|
| `Cargo.toml`、`Cargo.lock` | 将依赖图已有的 `crc` 暴露给实验层，未引入新包版本。 |
| `src/identity.rs` | `StorageOptions::{create,resume}`、`Identity::{begin,stop,drop}`，区分持久租约与纯内存生命周期。 |
| `src/identity/crypto.rs` | `StorageCrypto::{seal,open,open_v1}`、`CryptoError`、桌面兼容提供者 `LocalCipher`。 |
| `src/identity/format.rs` | `encode`、`decode`、`partial`，v1 认证读取、v2 分帧和写前解密比对。 |
| `src/identity/store.rs` | `directory`、`Store::{open,recover,commit,stage,publish}`，逐级路径检查、互斥、文件及目录同步、迁移与恢复。 |
| `src/identity/tests.rs`、`src/identity/storage_tests.rs`、`check_storage.py` | 保留原状态机及强杀测试，增加迁移、损坏、宿主错误、并发、临时模式与重复验证。 |
| `android/contract/AndroidStorageCrypto.java` | 宿主参考类，首次创建、重启加载、封装和认证打开。 |
| `README.md`、`REPORT-132.md`、`HANDOFF.md` | 使用、边界、验证和宿主接线。 |

## 3. 已运行验证与真实结果

- 在 `experiments/tailscale-slice/` 使用 Rust 1.101.0 和锁定缓存。原基线 17 项通过。最终 `cargo test --offline --locked --all-targets --quiet` 通过 31 项，分别是库 22 项、命令行单元 6 项、集成 3 项，无失败、无忽略。`cargo fmt --all --check`、`cargo clippy --offline --locked --all-targets -- -D warnings` 和 `git diff --check` 通过。
- `python3 -B check_storage.py --repeat 50` 连续 50 轮通过，每轮 21 项身份测试，共 1,050 次，临时目录逐轮无残留。覆盖明文和受保护往返、权限、三种旧记录迁移、错误提供者和损坏恢复、逐位置截断与单字节修改、八线程竞争、真实子进程强杀、临时模式与路径隔离。
- 首轮曾见 `unexpected lease outcome Missing` 和迁移后立即重开偶发 `Busy`。macOS 最小复现中，100 组八线程初次开锁出现 171 次意外缺失。改为独占创建锁文件，仅在已存在时重新打开，并在租约析构时显式解锁。对照 100 组得到 100 次成功、700 次忙，完整 50 轮未再复现。
- 以 NDK r30、API 24、匹配的 Rust 目标标准库执行 `cargo build --offline --locked --target aarch64-linux-android --lib`，生成 ARM aarch64 共享库。JDK 17 配合 Android 35 的 `android.jar` 执行 `javac --release 8 -Xlint:all -Werror` 通过。另用临时 JVM 测试程序及一次性 JCA 句柄完成 50 轮 AES-GCM 往返、随机 IV、错误 AAD、损坏标签、长度拒绝和明文数组清理。该程序未调用设备 Keystore，未接 JNI。
- 独立跨版本复核使用基线原版库和临时示例生成活动、已撤销两份合成 v1 快照。由覆盖包中的新库实际读取，确认活动身份序列化材料的本地比对结果相同，撤销态仍阻断，两个文件均升级为加密 v2，无暂存残留。
- 覆盖包仅含实验目录下 13 个文件。对干净基线解包后逐文件比对一致，重跑 31 项测试和格式检查通过，额外 5 轮身份复核通过 105 次且无残留。主仓正式 endpoint、Go 侧车及实验外路径均无改动。

完整说明见同目录 [REPORT-132.md](REPORT-132.md)。若沿用旧版非独占建锁方式，macOS 的并发首开可能误报缺失，需保留独占创建和已存在时重新打开的处理。所有材料均为一次性合成数据。未测试真实控制面、JNI 运行时或 Android 设备 Keystore。

## 4. 未完成事项与下一步第一条指令

1. 离线复验可在仓库根目录执行 `cd experiments/tailscale-slice && python3 -B check_storage.py --repeat 50`。先确保依赖已缓存，并保持干净环境。
2. 宿主接入阶段在实验内实现 JNI 桥和独立实例的别名管理。新建与重启必须分开。读取旧版要有授权且持有旧材料，否则继续拒绝。
3. 在真机完成重启、锁屏、失效、损坏恢复、备份隔离和临时模式验证。生产切换需要另行授权与验证。

## 5. 关键约束与已排雷结论

- 禁止删除或替换 Go 侧车，禁止改正式 endpoint。不要将生产状态目录、真实登录信息或运行时快照放入实验、交接和压缩包。
- 桌面 Unix 无提供者时为 **0600 明文**。旧文件名不表示加密。Android 不提供明文回退。临时会话的 `stop` 是终态，外部副本由宿主清理。
- 主文件损坏时不得用暂存文件覆盖，也不得调用首次注册来掩盖错误。保留原件、核对提供者、从可信备份显式恢复并重新授权。完整暂存验证失败时同样保留。
- 相对路径只接受私有子目录。绝对路径要求已有可信父目录。旧版加密不能靠默认桌面模式或 Android 新句柄直接读取。
- 本批仅交付本地覆盖包与文档，未提交、未推送、未运行真实网络注册。锁和校验无法防止整个目录被替换成旧备份。
