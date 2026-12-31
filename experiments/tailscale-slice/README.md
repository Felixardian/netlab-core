# Tailscale Rust 探针 · 第 120 批

独立 Cargo 工作区，根工作区 CI 不会运行本目录。默认只做内存 TCP/UDP 往返。真连已经证明能注册、交换数据并逐端过期，原版依赖在关闭时仍会 panic。详见仓根 `docs/batch120-tailscale.md`。这里没有改动主仓 endpoint 或 Go 侧车。

## 无凭据复核

在本目录使用一个没有凭据的终端。已有依赖缓存时可在 Cargo 命令中加 `--offline`。

```sh
unset TS_AUTH_KEY
cargo fmt --all --check
cargo test --locked --all-targets
cargo clippy --locked --all-targets -- -D warnings
cargo build --release --locked --bin tailscale-slice --example runtime
"${CARGO_TARGET_DIR:-target}/release/tailscale-slice" --mock
python3 upstream/check_shutdown.py
```

- 无参数或 `--mock` 通过 `piped_pair` 连接两套内存栈，5 秒限时，不创建 Device。TCP 校验四元组和双向 4096 字节，UDP 校验两种长度的完整报文、地址与端口。
- 最后一条需要 Git、Python 3.9+、Rust 和本机 Cargo 缓存。脚本核验两个锁定发布包的 SHA-256，在临时目录分别构建原版、候选版。仅在临时副本内接入 `actor_cases.rs` 和路径依赖。若没有缓存，可先在无凭据环境运行上面的构建。脚本没有控制面访问、注册或注销动作。
- 观察值 `sites` 是位掩码，1、2、4 分别指 kameo 锁定版 `src/error.rs` 第 186、308、305 行，8 为其他位置。原版的异常是预期对照。补丁版要求零异常，正常请求和迟到的注册须成功，缺失、退出与容量不足须返回相应错误。两个版本都会检查 CLI 能否编译。补丁在 `upstream/shutdown.patch`，默认构建仍使用未改的发布包。

## 仅在另获授权时真连

本批一对名额已用完。以后新授权应使用允许两台临时设备互访的隔离测试网络。先无凭据构建，再由安全的环境注入器只给已构建的命令行进程提供 `TS_AUTH_KEY`，参数为 `--live`。不使用命令行密钥、文件、shell 回显、core dump 或通用调试日志。无凭据、额外参数、需交互、超时、注销缺确认或 panic 都会非零退出。禁止在带密钥的环境里启动 Cargo、打包或测试。

- 每端独立内存身份、随机临时主机标识、官方控制面。要求双向核验节点公钥及获址，TCP/UDP 服务端端口 43120，UDP 客户端端口 43119。注册与自视图共用每端 45 秒，互见、TCP、UDP 各 45 秒。
- 每个已返回的 Device 尝试 5 秒关闭。已确认授权的端点独立等待 400 毫秒观察后台任务，再限时 20 秒发起不带授权密钥的过期请求。首端结束后可由另端观察最多 12 秒。仅明确过期且无错误、无登录跳转算成功。未拿到授权回执、进程被强杀、断网等情况需另核管理端，不能从本地关闭推断远端状态。
- 默认打印固定阶段和异常分类。可选 `TS_SLICE_METRICS=1` 输出匿名 JSON。时间均为微秒，注册和自视图从同一时刻累计。控制掩码 1/2/4/8/16/32 依次表示 TCP 失败、TCP 成功、TLS 失败、开始 Noise 升级、HTTP/2 建立、收到注册响应。路径掩码 1/2/4/8 表示出站 UDP、出站 DERP、入站 UDP、入站 DERP。观测按时间窗聚合，无法证明某个包的路径。行号绑定 0.8.1，升级需重审。
- 生产替换仍被关闭问题和 Android 真机验证阻塞。仅 CLI 进程安装全局 hook。不要将其复制到宿主。release 使用 unwind，若外部强制 abort，CLI 拒绝真连。

## Android arm64 离线 APK

使用匹配的 Rust 主机与目标标准库、NDK LLVM、JDK 17、Android SDK 35。示例宿主为 macOS。先提供 `ANDROID_NDK_HOME`、`JAVA_HOME`、`BT`（build-tools 目录）和 `ANDROID_JAR`（平台 android.jar）。输出路径需为未占用的绝对路径。

```sh
unset TS_AUTH_KEY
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

[锁定的 Tailscale Rust 发布源码](https://github.com/tailscale/tailscale-rs/tree/b6775217e8b2180dea9cc1c5dc55b117505de6ca) 与 [Kameo 对应提交](https://github.com/tqwewe/kameo/tree/9a35f4b9e73792d0e9057df6180d41df615d46dd)。上游声明见 `upstream/LICENSE`、`upstream/PATENTS` 和 Kameo 发布包的 MIT 或 Apache-2.0 许可。实验沿用主仓 GPL-3.0-only，未打包依赖源码树。
