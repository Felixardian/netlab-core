# Tailscale Rust 最小切片

本目录是独立 Cargo 工作区，使用单独的锁文件。进入本目录运行下列命令。根工作区的构建、测试与 CI 不会自动覆盖这里。无需 Go、TUN、系统 tailscaled 或 endpoint 配置。

## 默认离线

```sh
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo run --locked --release -- --mock
```

不带参数也只走离线模式。两套 `ts_netstack_smoltcp::piped_pair` 栈经内存 IP 链路连接，地址来自 RFC 5737 文档网段。两端都跑真实用户态协议栈。TCP 检查连接四元组、4096 字节二进制数据和回包，UDP 按包核对两端地址、端口、长度和内容。整个离线探针限时 5 秒。此模式不创建 Device，不模拟注册成功。

## 授权后真连

先在无凭据的构建环境执行 `cargo build --release --locked`。仅在获授权的测试 tailnet 内，给**已经构建好的进程**注入环境变量 `TS_AUTH_KEY`，执行 `tailscale-slice --live`。二进制位于 Cargo 的 release 输出目录。不要把凭据作为命令行参数、配置或文件传入，不要开启命令回显、环境转储和调试日志。

- 同一密钥须可注册两台设备。建议用短时、预授权、可复用的测试密钥。两端须相互可见，允许客户端向服务端的 TCP 和 UDP 43120 端口发起连接及接收回包。UDP 客户端端口为 43119，TCP 客户端端口由 Device 分配。
- 使用默认官方控制面和临时设备，两个 Config 仅持有内存身份。启动、授权与获址、双向可见、TCP、UDP 分阶段限时，每段最多 45 秒。两台设备各自启动一次。所有已返回的 Device 均尝试关闭，关闭窗口各 5 秒。中断、超时或拒绝后在管理端核实临时设备清理情况。
- 成功要求双方 `AuthState::Authorized`、不同的非空 IPv4、互相查到对方、TCP/UDP 字节往返成功及正常关闭。只输出阶段结果。无密钥、被拒、需要交互、超时或校验失败都会非零退出，不回退到 mock。不测试 IPv6、路径为直连还是 DERP，也不测试 DNS、子网、出口或系统路由。

## 交叉编译与体积

使用相互匹配的官方 rustc 和目标标准库，NDK 的 LLVM 工具链。以下示例针对 macOS 主机和 Android API 24。

```sh
rustup target add aarch64-linux-android
toolbin="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/darwin-x86_64/bin"
export CC_aarch64_linux_android="$toolbin/aarch64-linux-android24-clang"
export CXX_aarch64_linux_android="$toolbin/aarch64-linux-android24-clang++"
export AR_aarch64_linux_android="$toolbin/llvm-ar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CC_aarch64_linux_android"
cargo check --release --locked --target aarch64-linux-android
cargo build --release --locked --target aarch64-linux-android --bin tailscale-slice --example runtime
cargo build --release --locked --bin tailscale-slice --example runtime
```

对同一目标的 `release/tailscale-slice` 和 `release/examples/runtime` 分别用 `wc -c` 计字节。后者为相同 Tokio 入口的空载程序。两者之差包括探针、协议栈及实用依赖，不能外推为已集成应用的实际包体增量。

## 来源

`tailscale` 与 `ts_netstack_smoltcp` 均精确固定为 `=0.8.1`。前者提供真实的 Device 接口，后者提供离线链路。上游 [发布包](https://crates.io/crates/tailscale/0.8.1) 对应 [b6775217](https://github.com/tailscale/tailscale-rs/tree/b6775217e8b2180dea9cc1c5dc55b117505de6ca)。`upstream/LICENSE` 和 `upstream/PATENTS` 为该发布包根目录原件。实验自身沿用仓库 GPL-3.0-only。交付不包含依赖源码和预编译产物。
