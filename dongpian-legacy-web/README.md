# dongpian-legacy-web

面向 **Android 6.0 / Chrome 44–50 旧 WebView（如小米电视 4）** 的 Cloudflare Workers 兼容网关，用于访问 `https://dongpian.ai`。

通过 Cloudflare 边缘节点接管 **TLS 1.3 / 证书兼容性** 与 **全部服务端重定向**，并提供**零跳转（Zero-Redirect）**与**双模式浏览**（完整代理模式 + 纯 HTML4/ES5 精简阅读模式）。

## 核心特性

1. **零跳转架构（专为无法跳转的旧 WebView 设计）**
   - 上游 `301` / `302` / `303` / `307` / `308` 重定向全部由 Worker **在服务端循环跟随**（最多 8 跳，自动透传跳转链路中的 Cookie），最终直接把 `200 OK` 内容返回给设备。
   - **绝不向客户端返回** `3xx` 状态码、`Location` 响应头、`Refresh` 响应头或 `<meta http-equiv="refresh">`。
   - 登录、退出、模式切换（完整代理 ↔ 精简阅读）全部通过普通链接/表单直接返回 `200 OK` 页面并写入 `Set-Cookie`，无需页面跳转。
   - 自动移除/改写所有 `target="_blank"` / `_new` / `_top` / `_parent` 为 `target="_self"`。

2. **双模式浏览（解决现代 JS 语法报错白屏）**
   - **代理模式（Proxy Mode）**：完整转发 HTML/CSS/JS/图片/接口，去除限制性响应头（`CSP`、`X-Frame-Options`、`HSTS`、`Cross-Origin-*`），并向 `<head>` 注入 **100% 纯 ES5 垫片**（`Object.assign`、`Array/String.prototype.includes`、`startsWith`/`endsWith`、`NodeList.forEach`、`Element.matches/closest`、基础 `Promise` 与 XHR 版 `fetch` 回退），同时注入纯 CSS2 高对比度电视遥控器工具栏。
   - **精简阅读 / 直链模式（Reader Mode，`/__reader__?url=...`）**：Worker 在服务端解析上游 HTML，输出 **100% 纯 HTML4/ES5、零外部依赖、大按钮遥控器友好** 的页面，提取标题、搜索框、导航链接、海报图片，以及 HTML/脚本中出现的 `<video>` / `<source>` / `.m3u8` / `.mp4` 视频直链（通过原生 `<video controls>` 播放）。

3. **视频流与 HLS 代理（`/__stream__?url=...`）**
   - 透传 `Range`、`If-Range`、`Referer`、`Origin`、`User-Agent`。
   - 二进制视频流直接透传（**不在 Worker 内存缓冲**），支持旧版 `<video>` 拖动进度条。
   - 自动改写 `.m3u8` 播放列表内的相对/绝对分片与 `#EXT-X-KEY` / `#EXT-X-MAP` 地址，全部走 `/__stream__`。

4. **安全与运维**
   - **SSRF 防护**：拦截 `localhost`、`127.0.0.1`、RFC1918 私网、链路本地 `169.254.0.0/16`、CGNAT、IPv6 私网及十六进制/整数混淆 IP。
   - **健康检查**：`/__healthz` 返回 JSON 状态，无需登录。
   - **可选密码保护**：设置 `ACCESS_PASSWORD` 后启用 HMAC-SHA256 签名 `HttpOnly` Cookie 登录页（纯 ES5/CSS2，登录成功后直接返回 `200 OK` 内容）。

## 重要说明（诚实技术边界）

Cloudflare Workers 运行在受限的 V8 isolate 中，**不适合**打包体积庞大且依赖 `eval`/`new Function` 的 Babel 或 esbuild 对任意第三方 SPA（如 React/Next.js/ES2022）JS 包做实时 AST 转译。因此本项目采用更稳定可靠的组合方案：

- 用 **TLS 终端 + 服务端跟随重定向 + ES5 运行时垫片** 解决证书、跳转和缺失 API 问题；
- 当源站仍因 `async/await`、`?.`、`??` 等新语法在 Chrome 44–50 报 `SyntaxError` 时，在 **精简阅读模式** 中直接以服务端 HTML 解析和直链播放器兜底。

## 零阻塞 GitHub → Cloudflare Workers 部署

本项目的 `wrangler.jsonc` **不包含** R2、D1 或任何占位 ID，首次推送即可成功部署。

### 1. 上传到 GitHub

```bash
git init
git add .
git commit -m "init dongpian-legacy-web"
git branch -M main
git remote add origin https://github.com/你的用户名/dongpian-legacy-web.git
git push -u origin main
```

### 2. 在 Cloudflare Dashboard 连接部署

1. 登录 **Cloudflare Dashboard** → **Workers & Pages** → **Create** → **Import a repository**。
2. 选择你的 `dongpian-legacy-web` 仓库。
3. 填写构建与部署命令：
   - **Build command**: `npm install`
   - **Deploy command**: `npx wrangler deploy`
4. 点击 **Save and Deploy**。
5. 部署完成后访问：
   - `https://<你的worker域名>/__healthz` 验证返回 `{"ok":true,...,"redirectsDisabled":true}`
   - `https://<你的worker域名>/` 直接打开使用（或 `/__reader__` 直接进入精简阅读模式）

### 3. 可选环境变量（Cloudflare Worker → Settings → Variables and Secrets）

| 变量名 | 默认值 | 说明 |
| --- | --- | --- |
| `TARGET_ORIGIN` | `https://dongpian.ai` | 目标源站地址 |
| `DEFAULT_MODE` | `auto` | `auto`（旧版 Android/Chrome 自动进精简阅读模式）\| `proxy` \| `reader` |
| `ACCESS_PASSWORD` | 空（关闭验证） | 建议以 **Secret** 添加；设置后开启密码保护，防止代理额度被刷 |

### 4. 本地开发与检查

```bash
cp .dev.vars.example .dev.vars
npm install
npm run check
npm run dev
```

## 项目结构

```text
dongpian-legacy-web/
├── src/
│   └── index.js          # Worker 核心（零跳转代理、ES5 垫片、阅读模式、流代理、SSRF/认证）
├── package.json          # ESM + wrangler ^4.177.0
├── wrangler.jsonc        # 零占位 ID，首次推送即可部署
├── .dev.vars.example     # 本地环境变量示例
├── .gitignore
└── README.md
```
