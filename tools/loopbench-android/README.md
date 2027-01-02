# loopbench-android

手机内部 AES-128-GCM 回环测速，口径对齐 Clash Core 帖子：
包载荷 4064 字节，1/4/8/32 连接，上下行，每档热身 1 秒 + 采样 10 秒。

- 加密用内核同款 `aes-gcm` 0.10 crate（Snell/ShadowTLS/QUIC 同路径），
  独立小 APK，不进 RsBox 正式包，不影响 .102。
- 每包：4064B 模板复制进工作缓冲 + AES-128-GCM in-place 加/解密
  （detached tag）。上行 = 加密（nonce 递增），下行 = 解密验签
  （模板为预加密包，nonce 固定，仅 bench 用，不影响加密成本）。
- 只算载荷 bit，不含 16B tag。模板热缓存，测的是手机内部
  加密+内存搬运上限，不走 TUN/Wi-Fi/服务器，不代表实际上网速度。
- 与 Clash 帖子的差异：对方内部实现未公开（是否含包复制、是否
  enc+dec 双程未知），本测为单程加/解密 + 一次包复制，量级可比，
  不是逐字同实现。

构建：CI workflow `loopbench-android`（workflow_dispatch），或本地
`bash build-apk.sh`（需 cargo aarch64-linux-android target、JDK 17、
Android SDK + NDK）。debug 签名，与 RsBox 正式签名无关，可并存安装。
