# 更新日志

## 1.1.0 · 白名单核对、代理诊断与一键报告（2026-12-24）

在首版“看得见网络”的基础上，补齐三个可直接用于工单排查与对外交付的 P0 能力，并新增对应实测截图与 24 项自动化测试。

- **新增 EgressGuard**：ipify / AWS CheckIP / icanhazip 多源交叉确认 IPv4/IPv6 出口与一致率；支持 IP、CIDR（含 IPv6）、ASN 白名单判定，给出建议放行的 `/32`、`/128` 地址。
- **新增 ProxyDoctor**：采集终端与系统代理（macOS `scutil`、Windows 注册表/PAC），对比继承代理与 `--noproxy` 直连出口，并用系统解析器与 Cloudflare/Google/阿里 DoH 对比 DNS；区分真实分流、NAT 池轮换与 CDN 就近调度，减少误报。
- **新增 NetDeck Report**：一键采集设备、出口、DNS、ping、dig、curl 计时、TLS 证书与可选测速，输出 risk/warn/ok 结论；生成自包含 HTML 与 JSON 证据包，支持弹窗预览和下载。
- **客户外发脱敏**：外发版隐藏主机名/网卡，脱敏内网 IP、IPv6 ULA/链路本地地址与代理 URL 凭据，代理明细收敛为是否配置。
- **工程与安全**：新增 `/api/egress`、`/api/proxy`、`/api/report` 与受控的 `/report-file` 读取路由；报告页使用独立严格 CSP 并允许同源弹窗嵌入；`reports/` 默认不入库。
- **文档**：README 增加三个能力说明、HTTP API 表、模块结构与新截图。

## 1.0.0 · 项目开局（2026-12-24）

NetDeck 首版将本机网络出口、连接质量和命令诊断集中在一个页面。使用 Node.js 20 或更高版本即可启动，无需安装 npm 依赖。

- **查出口**：查看网卡地址、公网 IPv4 / IPv6、出口归属地和运营商。
- **测连接**：测量上传、下载、HTTP 往返耗时和抖动，支持跳转中科大测速复测。
- **查站点**：分组检测 12 个国内、国际和开发服务站点，区分 HTTP 错误与连接失败。
- **做诊断**：从本机运行 ping、dig 和 curl，查看回显、DNS 记录、响应头与请求耗时。

项目按 MIT 许可开源。[README](README.md) 提供部署步骤、验证方法和实际运行截图。
