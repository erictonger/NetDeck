# NetDeck · 本机网络诊断工作台

一页查看电脑的公网出口、网卡地址、网络速度和常用网站的可达性，对指定目标运行 ping、dig、curl，并提供**出口白名单核对（EgressGuard）、代理/DNS 一致性诊断（ProxyDoctor）和一键诊断报告（NetDeck Report）**。中文界面，MIT 许可，使用 Node.js 标准库与原生网页，无需安装 npm 依赖。

## 平台截图

> 为保护真实网络环境，以下截图中的公网 IP、IPv6、ASN 与归属地均为合成演示数据，使用 `192.0.2.0/24`、`198.51.100.0/24`、`203.0.113.0/24`、`2001:db8::/32` 与私有 AS 号段 `AS64512` 等文档保留地址，不对应任何真实主机。

**NetDeck Report。** 一键汇总出口、DNS、ping、curl、TLS 证书与测速，自动给出带优先级的结论；支持内部完整版与客户外发脱敏版，可在弹窗预览、下载 HTML/JSON，也会保存到本地 `reports/`。

![NetDeck 诊断报告：结论、关键发现与关键指标](docs/images/report.jpg)

**EgressGuard。** 用 ipify、AWS CheckIP、icanhazip 等多个来源交叉确认出口，支持按 IP / CIDR / ASN 核对白名单，并给出建议放行地址。

![EgressGuard 多源出口检测与白名单命中判定](docs/images/egress.jpg)

**ProxyDoctor。** 对比终端代理变量、系统代理、直连/代理出口和多个 DNS 解析器，区分“真分流”与运营商 NAT 池轮换、CDN 就近调度等正常现象。

![ProxyDoctor 代理与 DNS 一致性诊断结果](docs/images/proxy.jpg)

**网络监测。** 左侧显示一次测速的往返耗时、抖动和上下行速率；右侧列出 12 个站点的首次 HTTP 响应。

![NetDeck 连接质量与国内、国际及开发服务的可达性检测结果](docs/images/monitor.png)

**命令诊断。** 下图用 curl 向本机工作台发送 HEAD 请求，可查看响应头与 DNS/TCP/TLS/总耗时。

![NetDeck CURL 面板展示本机请求的响应头、状态码与计时](docs/images/curl.png)

版本记录见 [更新日志](changelog.md)。

## 可以做什么

| 遇到的问题 | 在 NetDeck 中查看 |
| --- | --- |
| 连接 VPN 后，公网出口变了吗？ | 刷新终端信息，对比公网地址、归属地、运营商和本机网卡地址。 |
| 是网速慢，还是连接耗时高？ | 测量上传、下载、HTTP 往返耗时和抖动，用中科大节点复测。 |
| 只有一个网站打不开吗？ | 一次检测 12 个站点，区分连接失败、重定向和 HTTP 错误。 |
| 中台白名单到底该放行哪个 IP？ | EgressGuard 多源确认当前出口，粘贴 IP/CIDR/ASN 规则即可判定命中并给出 `/32`、`/128` 建议。 |
| 为什么浏览器能访问、终端 curl 不行？ | ProxyDoctor 对比系统代理、环境变量、直连/代理出口和多解析器结果，定位分流或 DNS 差异。 |
| 工单排查完如何留证、发给客户？ | NetDeck Report 生成结论 + HTML/JSON 证据包，外发版自动脱敏内网地址与代理凭据。 |
| 目标域名解析到哪里，服务有回应吗？ | 使用 dig 查看 DNS 记录，ping 检查 ICMP 回应，curl 查看 HTTP 响应头及分阶段耗时。 |

## 三个 P0 能力

### EgressGuard · 出口 IP 与白名单核对

- 同时查询 ipify、AWS CheckIP、icanhazip（IPv4）等来源，按多数一致结果确定出口，并展示每个来源的原始返回与一致率。
- 归属地与 ASN 来自 IPinfo；白名单支持单个 IP、CIDR（含 IPv6）和 `ASxxxx`，可混用换行、逗号或分号。
- 输出每条规则的命中/未命中与原因，以及可直接填写的建议放行地址。
- 注意：不同来源返回不同 IP 且处于同一 `/24`（IPv4）或 `/64`（IPv6）时，通常是运营商 NAT 池轮换；跨网段不一致才更可能是代理/VPN 分流。

### ProxyDoctor · 代理与 DNS 一致性

- 读取 `HTTP(S)_PROXY`、`ALL_PROXY`、`NO_PROXY`（输出时自动脱敏凭据），macOS 通过 `scutil --proxy`、Windows 通过注册表读取系统代理与 PAC。
- 分别用继承环境的 curl 与 `--noproxy '*'` 直连查询出口，判断两条链路是否一致。
- 用系统解析器与 Cloudflare/Google/阿里 DoH 对比目标 A 记录。结论会区分：真分流风险、仅单侧配置代理、NAT 池末段变化、CDN 就近调度、解析器被拦截等。

### NetDeck Report · 一键诊断报告

- 输入目标域名/URL 与问题描述，自动采集设备、出口、DNS 对比、ping、dig、curl 计时、TLS 证书链与有效期，可选测速。
- 规则引擎产出 `risk / warn / ok` 三级结论和可执行说明，而不是只堆原始数据。
- **内部完整版**保留主机名、网卡和完整命令输出；**客户外发版**隐藏主机名与网卡、把内网 IP（RFC1918、回环、链路本地、IPv6 ULA）和代理凭据替换为脱敏占位，并将代理明细收敛为“是否配置”。
- 报告写入 `reports/`（已被 `.gitignore` 忽略，仅保留 `.gitkeep`），同时返回 HTML 字符串与结构化 JSON；页面支持弹窗预览、下载。报告页本身无脚本，使用独立的严格 CSP。

## 本机部署

在**需要测量的那台电脑**安装 Git 和 [Node.js](https://nodejs.org/) 20 或更高版本，然后运行：

```sh
git clone https://github.com/erictonger/NetDeck.git
cd NetDeck
npm start
```

打开 http://127.0.0.1:8765 。按 Ctrl+C 停止。端口占用时，在 macOS / Linux 可用 `PORT=8787 npm start`；浏览器地址也改为 8787。服务只监听 IPv4 回环地址。部署在远程服务器或容器内时，结果对应那个运行环境。

系统需要 curl、ping，以及用于 DNS 查询的 dig。macOS 通常自带；Debian / Ubuntu 可以安装 curl、iputils-ping、dnsutils。Windows 需确保 curl.exe 和 ping.exe 在 PATH 中，dig 需另行安装；缺少工具时页面会提示。本项目实测环境为 macOS。

如使用 GitHub 的 **Code → Download ZIP** 下载，解压后进入包含 `package.json` 的目录，直接运行 `npm start`。无需构建、配置 API 密钥或运行 `npm install`。

**验证部署：** 首页应能显示本机系统及网卡。切到 CURL，输入 `http://127.0.0.1:8765/` 并执行；能看到 HTTP 响应头即说明页面和本机命令链路已连通。公网出口、归属地及测速还需要能访问相应外部服务。

**部署到远程主机：** 在主机上按上述方式启动服务，再从自己的电脑运行 `ssh -N -L 8765:127.0.0.1:8765 user@server`（替换 SSH 用户和主机），打开同一回环地址即可查看远程主机的检测结果。需要 Node.js 后端，因此不适用于只托管静态文件的 GitHub Pages。

## 使用与解读

- **终端与出口**：本机网卡来自操作系统，可能同时列出实体和 VPN 接口；不据此推断默认路由。IPv4 / IPv6 分别经 ipify 专用端点识别，IPinfo 提供出口归属地和 ASN；归属地为数据库估算。可打开 [IP.SKK.MOE](https://ip.skk.moe/) 对照多个查询源。IPv6 未获取不代表电脑没有 IPv6 网卡。
- **速度**：点击开始后，以 Cloudflare 的公开测速服务为节点。5 次短 HTTP 请求计算平均往返耗时，相邻有效样本的绝对差取平均作为抖动。单次下载 8 MB、上传 2 MB 随机数据，完整接收后以实际字节和总耗时计算 Mbps；结果包含握手耗时，不能等同宽带标称峰值。[中科大测速](https://test.ustc.edu.cn/) 提供独立复测页面，基于 [LibreSpeed](https://github.com/librespeed/speedtest)。不同节点、协议及代理可能产生不同结果。
- **站点检测**：按国内、国际、开发服务分组对 12 个站点发出 HTTPS HEAD 请求。显示首跳状态及耗时，不跟随重定向，不执行网页脚本。403、405 等说明收到了站点或中间代理的响应，不能据此认定站点离线。悬停状态可查看目标及错误详情。
- **命令工具**：ping 执行 4 次 ICMP 探测；dig 可选 A、AAAA、MX、TXT、NS、CNAME；curl 仅请求 HTTP(S) 响应头，并输出 DNS、TCP、TLS 和总耗时（从请求开始累计，单位秒）。关闭 ICMP 或限制 HEAD 的站点仍可能可以浏览。
- **数据流与隐私**：打开页面会向 ipify 查询出口，并把查到的公网 IP 发给 IPinfo。测速、站点检测、EgressGuard、ProxyDoctor、Report 均在点击后执行。报告默认保存在本机 `reports/`，不会上传到任何服务器；程序不加载第三方前端脚本。HTTP 工具遵循本机 curl 环境代理；与浏览器代理设置不一致时，两个工具的出口可能不同。外发报告仍建议人工复核后再发出，自动脱敏不能覆盖所有自定义文本。

## HTTP API（本机）

所有写接口均为 `POST`，需要请求头 `Content-Type: application/json` 与 `X-NetDeck: 1`，且服务只接受 `127.0.0.1` 的 Host/Origin：

| 路径 | 入参 | 作用 |
| --- | --- | --- |
| `/api/egress` | `{whitelist?: string}` | 多源出口检测，可选核对 IP/CIDR/ASN 规则 |
| `/api/proxy` | `{target?: string}` | 代理环境、系统代理、出口路径与 DNS 对比 |
| `/api/report` | `{target, issue?, mode: 'internal'\|'public', includeSpeed?}` | 生成报告，返回 `html`、`data` 与保存文件名 |
| `/report-file/<name>.html` | GET | 读取已保存报告（仅允许合法文件名，供预览/打开） |

原有 `/api/terminal`、`/api/ip`、`/api/site`、`/api/speed`、`/api/tool` 保持不变。

## 开发

运行 `npm test` 执行不依赖外网的回归检查（CIDR、脱敏、结论规则、代理解析等共 20+ 用例）。模块划分：

- `server.js`：本机 HTTP 服务、路由、Host/Origin/自定义头校验与 CSP。
- `network.js`：curl/ping/dig 封装、目标校验、站点探测与测速。
- `egress.js`：多源出口、IPv4/IPv6 CIDR 计算、ASN 与白名单判定。
- `proxy.js`：代理变量/系统代理采集、DoH 对比、一致性结论规则。
- `report.js`：报告编排、TLS 证书检查、结论引擎、外发脱敏与 HTML 渲染。
- `web/`：原生 HTML/CSS/ES Module 界面；`test/`：Node 内置测试运行器用例。

诊断命令通过 execFile 和参数数组执行，不经过 shell 拼接；服务不提供任意命令执行入口。外部服务（ipify、IPinfo、Cloudflare、各 DoH）的可用性与配额由相应服务商决定，单一来源失败不会中断整份报告。

## 许可

见 [MIT License](LICENSE)。
