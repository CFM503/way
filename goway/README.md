# GoWay v1.8.39

同一个程序可作为服务端或客户端运行。客户端在一个端口接收 HTTP 和 SOCKS5 请求，通过 WebSocket 或 QUIC 隧道转发。SOCKS5 支持 TCP 和 UDP。

[下载 v1.8.39](https://github.com/CFM503/way/releases/tag/v1.8.39) · [更新日志](../CHANGELOG.md) · [单端升级测试](AI_HANDOFF.md#independent-server-only--client-only-vs-v1838-5-alternating-pairs-1s-warmup--3s-measure)

## 快速开始

在 `goway` 目录中使用 Go 1.25 或更高版本编译。已有可执行文件时，直接使用对应文件名即可。

```sh
go build -trimpath -ldflags="-s -w" -o goway .
```

两端使用相同的密钥替换 `YOUR_KEY`，客户端将 `YOUR_SERVER` 换成服务端地址。Windows 下可将 `./goway` 换成 `.\goway-windows-amd64.exe`。

### 服务端

```sh
./goway -p 0.0.0.0:2052 -k YOUR_KEY
```

### 客户端

```sh
./goway -p 127.0.0.1:1080 -up ws://YOUR_SERVER:2052 -k YOUR_KEY
```

应用的 SOCKS5 或 HTTP 代理地址设为 `127.0.0.1:1080`。示例使用普通 WebSocket。需要使用 AEAD 时，两端同时添加 `-cipher aead`。使用 WSS 时，上游需提供 TLS 入口，可用 `-verify-ssl` 开启证书校验。

## 日志与排查

`-log` 设置输出级别，默认 `INFO`。需要保存近期异常时，在服务端或客户端命令后追加 `-log WARN -log-file goway.log`。

- `-log-file` 只保存当前日志级别允许的最近 10 条 WARN 或 ERROR。该文件以覆盖方式写入，请使用专用文件名。
- 运行中出现新记录时，两次写入至少间隔 2 秒。程序正常退出时会补写剩余记录。
- `-tui` 显示实时流量、连接数和近期日志。`-h` 列出完整参数。

## 大带宽转发

先用默认值测试，分别观察上传和下载。WebSocket MUX 的接收窗口应容纳一个往返时间内的在途数据，并留出更新窗口的余量。例如，1 Gbit/s、100 ms 往返延迟对应约 12.5 MB 的单向在途数据。

| 场景 | 建议 |
| --- | --- |
| 单连接下载或上传受限 | 下载查看客户端接收窗口，上传查看服务端接收窗口。默认按内存选择 4、16 或 32 MiB。若窗口不足且内存允许，可尝试 `-mux-window 16384`（16 MiB）。 |
| 多连接传输 | `-mux-sessions` 或 `-quic-conns` 可将多条流分到不同连接。单个 TCP 流只使用一条隧道。 |
| 调整缓冲区 | `-W` 不改变 MUX 单帧上限。`-socket-buffer 0` 默认由系统调节远端 TCP 缓冲。Windows 上建立回环连接时，若接入连接数不超过 1，程序会申请 512 KiB 收发缓冲。手动指定的正值优先。 |

窗口按流生效，并发越高，潜在内存开销越大。不同协议的本机测试条件和实测速度见[双向传输记录](AI_HANDOFF.md#single-stream-paced-transfer)。

## 命令行参数

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `-p` | 必填 | 监听地址 |
| `-up` | 空 | 留空为服务端。客户端支持 `ws://`、`wss://`、`quic://`、`quic+tls://` |
| `-k` | 空 | 两端共用的密钥，服务端默认要求提供 |
| `-cipher` | 空 | 可选 `aead`，两端配置须一致 |
| `-mux` | true | WebSocket 多路复用，`-no-mux` 切换至一对一转发 |
| `-mux-sessions` | 8 | 客户端 MUX 连接数，范围 1–64 |
| `-mux-window` | 0 | 单流接收窗口，0 为自动，手动范围 64–1048576 KiB |
| `-quic-conns` | 1 | 客户端 QUIC 连接数，范围 1–16 |
| `-W` | 128 | 应用缓冲区大小，单位 KiB |
| `-socket-buffer` | 0 | TCP 收发缓冲区大小，单位 KiB，0 为自动 |
| `-connection-timeout` | 60 | 连接或空闲超时，单位秒 |
| `-max-conn` | 1500 | 接入连接上限 |
| `-dns` | 空 | 远程 DNS 服务器 IP |
| `-fakehost` | 空 | 指定上游主机名和 SNI |
| `-verify-ssl` | false | 校验 WSS 上游证书 |
| `-verify-quic` | false | 按共用密钥校验 QUIC 服务端证书 |
| `-block-local` | true | 拦截本地及局域网目标 |
| `-server-block-local` | true | 服务端拦截本地及局域网目标 |
| `-allow-open` | false | 允许服务端无密钥启动 |
| `-log` | INFO | DEBUG、INFO、WARN 或 ERROR |
| `-log-file` | 空 | 近期警告和错误的保存路径 |
| `-tui` | false | 终端状态界面 |

## 开发与测试

[主程序](goway.go) · [回归测试](relay_test.go) · [压测工具](cmd/bench/main.go) · [开发与验证流程](AI_HANDOFF.md) · [构建工作流](../.github/workflows/release.yml)

> **⛔ 强制规则（2026-09-23，永久有效，所有 AI 与维护者必读）：本项目的一切修改只允许正向优化，永远禁止反向优化。**
> 任何涉及性能的改动，合入前必须给出与当前发布基线 **v1.8.11** 同机同口径的基准对比（吞吐 c1/c8/c32、CPU、RSS，n≥5，setup+steady，rushway 仓 `scripts/w2_bench.ps1`），**每一项指标都不得回退超出噪声**。达不到就调参、加默认关闭的开关、或回滚——绝不带着已知回退合入。
> 接手本项目的 AI 必须先读 `goway/AI_HANDOFF.md` 顶部同名规则并原样保留；每个性能改动必须在 `AI_HANDOFF.md` 记录前后数据，**没有数据不算完成**。

## 使用声明

本项目仅供学习和研究使用。
