# NetDeck · 本机网络诊断工作台

一页查看电脑的公网出口、网卡地址、网络速度和常用网站的可达性，也可以对指定目标运行 ping、dig、curl。中文界面，MIT 许可，使用 Node.js 标准库与原生网页，无需安装 npm 依赖。

## 快速启动

在**需要测量的那台电脑**安装 Node.js 20 或更高版本，下载源码，在项目目录运行：

```sh
npm start
```

打开 http://127.0.0.1:8765 。按 Ctrl+C 停止。端口占用时，在 macOS / Linux 可用 `PORT=8787 npm start`；浏览器地址也改为 8787。服务只监听 IPv4 回环地址。部署在远程服务器或容器内时，结果对应那个运行环境。

系统需要 curl、ping，以及用于 DNS 查询的 dig。macOS 通常自带；Debian / Ubuntu 可以安装 curl、iputils-ping、dnsutils。Windows 需确保 curl.exe 和 ping.exe 在 PATH 中，dig 需另行安装；缺少工具时页面会提示。本项目实测环境为 macOS。

## 使用与解读

- **终端与出口**：本机网卡来自操作系统，可能同时列出实体和 VPN 接口；不据此推断默认路由。IPv4 / IPv6 分别经 ipify 专用端点识别，IPinfo 提供出口归属地和 ASN；归属地为数据库估算。可打开 [IP.SKK.MOE](https://ip.skk.moe/) 对照多个查询源。IPv6 未获取不代表电脑没有 IPv6 网卡。
- **速度**：点击开始后，以 Cloudflare 的公开测速服务为节点。5 次短 HTTP 请求计算平均往返耗时，相邻有效样本的绝对差取平均作为抖动。单次下载 8 MB、上传 2 MB 随机数据，完整接收后以实际字节和总耗时计算 Mbps；结果包含握手耗时，不能等同宽带标称峰值。[中科大测速](https://test.ustc.edu.cn/) 提供独立复测页面，基于 [LibreSpeed](https://github.com/librespeed/speedtest)。不同节点、协议及代理可能产生不同结果。
- **站点检测**：按国内、国际、开发服务分组对 12 个站点发出 HTTPS HEAD 请求。显示首跳状态及耗时，不跟随重定向，不执行网页脚本。403、405 等说明收到了站点或中间代理的响应，不能据此认定站点离线。悬停状态可查看目标及错误详情。
- **命令工具**：ping 执行 4 次 ICMP 探测；dig 可选 A、AAAA、MX、TXT、NS、CNAME；curl 仅请求 HTTP(S) 响应头，并输出 DNS、TCP、TLS 和总耗时（从请求开始累计，单位秒）。关闭 ICMP 或限制 HEAD 的站点仍可能可以浏览。
- **数据流**：打开页面会向 ipify 查询出口，并把查到的公网 IP 发给 IPinfo。测速及站点检测仅在点击后执行。程序不持久化诊断结果、不加载第三方前端脚本。HTTP 工具遵循本机 curl 环境代理；与浏览器代理设置不一致时，两个工具的出口可能不同。

## 开发

运行 `npm test` 执行不依赖外网的回归检查。`server.js` 提供本机 API 并托管静态页面；`network.js` 封装探测与目标校验，编辑其中的 `sites` 即可调整固定站点分组；`web/` 包含界面。诊断命令通过 execFile 和参数数组执行；服务校验 Host、Origin 和自定义请求头，不提供任意 shell 执行入口。外部服务可用性与配额由各服务商决定。

## 许可

见 [MIT License](LICENSE)。
