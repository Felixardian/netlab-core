# Tailscale Rust 探针 · 第 132 批

## 第 131 批 Android 宿主桥

入口见 [网络桥](android/UNDERLAY.md) 及 [Java 契约](android/contract/UnderlayBridge.java)。仅在本实验内启用。桌面默认直通，Android 需要显式提供宿主实例。离线验证不需要连接外部网络。

```sh
cargo test --offline --locked --test underlay
cargo run --offline --locked --bin tailscale-slice -- --mock
python3 -B upstream/check_forks.py
python3 -B upstream/check_shutdown.py --verify-only
```


独立 Cargo 工作区。默认只做内存 TCP/UDP 往返。关闭补丁经本地路径覆盖生效，详见 [fork 来源和差异](forks/README.md)。持久身份只供显式调用的 Unix 实验 API 使用。双端真连仍为纯内存临时身份。主仓与 Go 侧车均不依赖本实验。

## 第 128 批离线复核

在本目录使用干净环境和已缓存的锁定依赖。以下步骤只执行内存实验，避免运行会创建身份快照的持久化测试。构建产物和临时源码副本不包含运行期材料。

```sh
cargo fmt --all --check
cargo clippy --offline --locked --all-targets -- -D warnings
cargo test --offline --locked --lib probe::
cargo test --offline --locked --bin tailscale-slice
cargo test --offline --locked --test cli default_and_explicit_mock_use_the_in_memory_pair
cargo build --offline --locked --release --bin tailscale-slice --example runtime
target/release/tailscale-slice --mock
python3 -B upstream/check_shutdown.py --repeat 50
python3 -B upstream/check_forks.py
```

- 默认模式与 `--mock` 通过内存栈校验 TCP 四元组、双向 4096 字节和两种 UDP 报文。5 秒超时，无 Device 或控制面连接。
- `check_shutdown.py` 需要 Python 3.9+、Git 和四个经摘要校验的发布包。它只在临时副本中应用补丁、核对本地源文件和依赖树、注入测试。原版对照预期出现异常。位掩码 1、2、4 对应原版 Kameo 的 error.rs 第 186、308、305 行，8 为其他位置。
- 候选版校验八种请求和关闭结果、转发时的原消息与回复通道、注册表复用和注销、总线与注册表和调度器的六种关闭顺序、32 轮并发请求与停止、32 次双线程运行时释放。累计计数跨越运行时析构，任何意外 panic 都使验证失败。
- `check_forks.py` 在临时工作区选择三个 ts 包的库测试，锁文件保持只读。只移除未使用的开发依赖和未启用的监控特性依赖。该组含主动注入 panic 的反例，与零 panic 场景分开判定。

## 第 132 批 · 身份存储

本地 Unix 实验 API，入口为 `identity::StorageOptions`。详见 [存储报告](REPORT-132.md) 和 [接手说明](HANDOFF.md)。不要与 Go 节点共用目录。

- 只反序列化宿主抽出的存储选项。支持 `state_directory` 及别名 `state_dir`，缺省或空值取宿主可信基目录下的 `tailscale`。相对路径逐级建私有目录。绝对路径的既有父目录必须可信。环境展开由宿主处理。
- **桌面 Unix 默认明文**。无提供者时目录为 0700，文件为 0600。历史文件名 `identity.sealed` 不表示内容必然加密。可传入 `StorageCrypto`。旧桌面 `Identity::create/resume` 保留加密行为。旧版只能使用原加密材料迁移。
- **Android 持久模式必须传入宿主提供者**。参见 [Keystore 参考类](android/contract/AndroidStorageCrypto.java)。未连接 JNI 或正式宿主。没有提供者就报错，不写明文。
- `ephemeral=true` 跳过路径、锁、序列化与提供者，启动时生成临时身份。`stop` 后该句柄不可复用。宿主还须停掉 Device 并释放全部 Config 副本。
- 第 132 批允许在临时目录运行合成身份测试。以下命令在本实验目录执行，保持环境干净，依赖需已缓存。

```sh
cargo fmt --all --check
cargo clippy --offline --locked --all-targets -- -D warnings
cargo test --offline --locked --all-targets --quiet
python3 -B check_storage.py --repeat 50
```

### 持久身份的宿主契约

1. 仅首次显式调用 `StorageOptions::create`，重启使用 `resume`。保持独占租约直到 Device 已停止。同目录独占新建暂存文件，写入并同步，原子改名后同步目录。保护方式不符、损坏、宿主拒绝和路径错误都禁止自动重置。
2. `begin` 取出持久 Config 以便注册。按单一在途会话顺序输入已验证的 `registration` 回复和 `self_map`，只能在 `access` 成功后转发。重启总要重新核验授权，不能复用旧授权结果。宿主须在截止时间再次检查，失效时阻断流量、关闭 Device 并丢弃旧 Config。断线时调用 `stop`，普通离线不发注销。
3. 过期持久化后仅允许显式 `rotate_expired_node`，保留机器和网络锁身份，替换节点并重新授权。确认撤销调用 `revoke`，落盘无可用身份的终态。拒绝、登录提示及网络错误不能单独证明撤销。写入失败的租约禁止复用。
4. 校验通过且符合预期保护方式的暂存记录可恢复提交。部分写入且旧记录完整时退回旧记录并强制重新授权。无法验证主记录时拒绝覆盖。明文校验只能发现意外损坏。应用须保证父目录可信且提供者稳定。此格式没有外部防回滚计数器，不能防御整目录恢复旧备份。控制端持续撤权订阅、平台托管和按需重认证仍需宿主接入。

`src/identity/tests.rs` 使用一次性离线身份和匿名管道，实际强杀子进程，验证运行中、写入中、同步后及提交后的恢复。没有给持久身份注册真实节点。

## 仅在另获授权时真连

每次运行都需要单独授权。新授权应使用允许两台临时设备互访的隔离测试网络。先无凭据构建，再由安全的环境注入器只给已构建的命令行进程提供注册凭据环境变量，参数为 `--live`。不使用命令行密钥、文件、shell 回显、core dump 或通用调试日志。无凭据、额外参数、需交互、超时、注销缺确认或 panic 都会非零退出。禁止在带密钥的环境里启动 Cargo、打包或测试。

- 每端独立内存身份、随机临时主机标识、官方控制面。要求双向核验节点公钥及获址，TCP/UDP 服务端端口 43120，UDP 客户端端口 43119。注册与自视图共用每端 45 秒，互见、TCP、UDP 各 45 秒。
- 每个已返回的 Device 尝试 5 秒关闭。已确认授权的端点独立等待 400 毫秒观察后台任务，再限时 20 秒发起不带授权密钥的过期请求。首端结束后可由另端观察最多 12 秒。仅明确过期且无错误、无登录跳转算成功。未拿到授权回执、进程被强杀、断网等情况需另核管理端，不能从本地关闭推断远端状态。
- 默认打印固定阶段和异常分类。第 121 批真连后增加每阶段首个未分类异常的固定来源标签和行号，来源表外统一输出 `unlisted`，不输出实际路径。可选 `TS_SLICE_METRICS=1` 输出匿名 JSON。时间均为微秒，注册和自视图从同一时刻累计。控制掩码 1/2/4/8/16/32 依次表示 TCP 失败、TCP 成功、TLS 失败、开始 Noise 升级、HTTP/2 建立、收到注册响应。路径掩码 1/2/4/8 表示出站 UDP、出站 DERP、入站 UDP、入站 DERP。观测按时间窗聚合，无法证明某个包的路径。行号绑定 0.8.1，升级需重审。
- 实验不放行生产替换。Android 见 [接口设计](android/UNDERLAY.md)。仅 CLI 进程安装全局 hook。不要将其复制到宿主。release 使用 unwind，若外部强制 abort，CLI 拒绝真连。

## Android arm64 离线 APK

使用匹配的 Rust 主机与目标标准库、NDK LLVM、JDK 17、Android SDK 35。示例宿主为 macOS。先提供 `ANDROID_NDK_HOME`、`JAVA_HOME`、`BT`（build-tools 目录）和 `ANDROID_JAR`（平台 android.jar）。输出路径需为未占用的绝对路径。

```sh
# 先清除注册凭据环境变量（变量名见源码），再运行以下命令
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
toolbin="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/darwin-x86_64/bin"
export CC_aarch64_linux_android="$toolbin/aarch64-linux-android24-clang"
export CXX_aarch64_linux_android="$toolbin/aarch64-linux-android24-clang++"
export AR_aarch64_linux_android="$toolbin/llvm-ar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CC_aarch64_linux_android"
# 分享二进制前替换本机目录。若源码、Cargo 缓存或工具链位于其他根目录，也需映射。
export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="${CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS:-} --remap-path-prefix=$HOME=/home/build --remap-path-prefix=$PWD=/slice"
cargo build --release --locked --target aarch64-linux-android --lib --bin tailscale-slice --example runtime
bash android/build.sh "$PWD/netlab-probe-arm64.apk"
mkdir -p "$CARGO_TARGET_DIR/contract" "$CARGO_TARGET_DIR/jvm"
"$JAVA_HOME/bin/javac" --release 8 -Xlint:all -Werror -cp "$ANDROID_JAR" -d "$CARGO_TARGET_DIR/contract" android/contract/AndroidUnderlay.java
cargo build --locked --lib
"$JAVA_HOME/bin/javac" --release 8 -d "$CARGO_TARGET_DIR/jvm" android/SliceProbe.java android/HostCheck.java
"$JAVA_HOME/bin/java" -Djava.library.path="$CARGO_TARGET_DIR/debug" -cp "$CARGO_TARGET_DIR/jvm" net.netlab.probe.HostCheck
```

APK 仅装入离线 JNI 库和界面，无网络或 VPN 权限。JNI 返回 0 成功，1 运行时创建失败，2 超时，3 交换失败，4 Rust 异常。宿主 JVM 连续调用三次。构建脚本每次使用一次性本地测试签名，不能保证覆盖安装旧 APK。`android/contract/AndroidUnderlay.java` 只用于单独编译接口示例，不进入 APK。真机、系统 VPN 和回调桥均未验。

## 来源

[锁定的 Tailscale Rust 发布源码](https://github.com/tailscale/tailscale-rs/tree/b6775217e8b2180dea9cc1c5dc55b117505de6ca) 与 [Kameo 对应提交](https://github.com/tqwewe/kameo/tree/9a35f4b9e73792d0e9057df6180d41df615d46dd)。上游声明见 `upstream/LICENSE`、`upstream/PATENTS` 和 Kameo 发布包的 MIT 或 Apache-2.0 许可。实验沿用主仓 GPL-3.0-only。两份本地依赖的许可与差异见 `forks/README.md`。
