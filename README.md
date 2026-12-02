# Elysium Browser Gateway

Elysium 的受限内部浏览器服务。它使用固定版本的 CloakBrowser Python wrapper 启动 Chromium，但不暴露 CDP、任意 JavaScript 执行或通用 HTTP 代理功能。

## 范围

- `POST /internal/v1/pages/fetch`：抓取任意公网 HTTP(S) 站点的已渲染 HTML；可携带现有 Cookie，并回传同站 Cookie。
- `POST /internal/v1/resources/fetch`：仅供站点数据刷新使用；支持 Chromium 渲染页面 GET，以及共享 Browser Cookie 上下文的 API GET/POST。字段解析继续由 Elysium 服务端统一完成。
- `POST /internal/v1/sites/login`：按 `app/site_login/service.py` 中注册的站点适配器执行一次登录。`audiences`、`pter`、`zmpt`、`qingwa`、`ubits`、`52movie`、`luckpt`、`hitpt`、`piggo` 仅由 Execute 插件处理，不在 Browser 网关注册；`zhuque`、`dstudio`、`agsvpt` 已支持 Browser 网关登录。
- 每个请求使用独立浏览器上下文，不保存账号 Profile。站点登录细节必须放在独立适配器中，不能扩展为任意表单或请求代理。
- 页面抓取只支持导航 `GET`；站点数据资源接口仅支持 `GET`/`POST`，不支持表单自动化、文件下载和其他 HTTP 方法。
- URL、页面所有子资源及重定向均受公网地址校验限制；本机、私网和保留地址会被拒绝。

## 部署

1. 开发环境创建 Docker 内部网络（只需一次）：

   ```bash
   docker network create elysium-internal
   ```

2. 准备配置：

   ```bash
   cp .env.example .env
   ```

   至少设置：

- `BROWSER_GATEWAY_TOKEN`：Elysium 调用时使用的内部鉴权令牌。

Elysium 服务端也必须配置同值的 `BROWSER_GATEWAY_TOKEN`；该值只用于服务间认证，不应放入账号拓展参数。

3. 构建并启动：

   ```bash
   docker compose up -d --build
   ```

容器不会映射宿主机端口。把 Elysium 服务也加入 `elysium-internal` 网络后，使用 `http://elysium-browser-gateway:8090` 调用。

飞牛生产环境使用私有 Jenkins 仓库的 `elysium-browser-prod/` 流水线部署；该部署会加入现有的 `elysium-server_elysium_ipv6_net` 网络，无需创建 `elysium-internal`。

## Elysium 调用约定

请求头：

```text
X-Elysium-Gateway-Token: <BROWSER_GATEWAY_TOKEN>
Content-Type: application/json
```

请求示例：

```json
{
  "requestId": "a58e2e3b-07a4-4f62-b9da-7a43180ee533",
  "siteKey": "pttime",
  "accountId": 42,
  "url": "https://pt.example.org/index.php",
  "cookie": "session=existing-value",
  "headers": {
    "Referer": "https://pt.example.org/"
  },
  "timeoutSeconds": 45,
  "settle_seconds": 0,
  "waitUntil": "domcontentloaded"
}
```

`settle_seconds` 默认为 `0`；仅在页面导航完成后仍需等待 CF 等中间页跳转时设置，最长 30 秒。

响应包含渲染 HTML、最终 URL、导航状态、同站 Cookie 列表和 `challengeDetected` 标识。此标识只用于 Elysium 的失败分类；网关不会尝试处理验证页面。

朱雀登录先打开本站登录页读取 `x-csrf-token`，随后在同源浏览器上下文中调用 JSON 登录接口、按需生成 2FA，并返回 Cookie、CSRF Token 和后续请求所需 Header。SunnyPT 登录请求只接受服务端传入的账号凭据，依次完成登录接口、站点会话创建和会话读取，并仅返回新的 Bearer Token。BTSCHOOL、蟹黄堡、咖啡和 VC-Lib 在同一浏览器上下文中截取登录页图片验证码，通过内置 ONNX 模型本地识别后提交表单，成功时返回 Cookie 和后续请求所需 Header；VC-Lib 同时填写 2FA 并由页面完成 challenge 响应认证。验证码识别失败或站点明确返回验证码错误时最多重试一次，凭据错误不会重试。

## 更新策略

- 网关镜像使用 `elysium-browser-gateway:<版本>` 发布；不要在生产使用未验证的 `latest`。
- CloakBrowser wrapper 在 `requirements.txt` 中精确锁定。升级依赖后先测试，再构建新网关镜像。
- Dockerfile 在构建时执行 `python -m cloakbrowser install`，将浏览器内核随镜像发布，避免首次业务请求下载。
- `browser-cache` volume 保存运行时缓存；它不包含本版本尚未实现的账号 Profile。

## 本地测试

使用 Python 3.12 虚拟环境安装开发依赖后执行：

```bash
pip install -r requirements-dev.txt
pytest -q
```

测试不会启动浏览器或访问外部站点。

### HDArea

`hdarea` 支持 `hdarea.club` 的账号密码自动登录，使用原生 `takelogin.php` 表单和“登录”提交按钮。提供的登录页不含图片验证码或 2FA。资料与种子页面由 Server 的 HDArea 解析器处理；签到使用 Server/Execute 的专用 POST 策略。

### HDDolby

`hddolby` 自动登录使用新域名 `https://www.uhddolby.com/`，保留图片验证码与可选 `2fa` 协议。旧域名 `hddolby.com`、`www.hddolby.com` 及新裸域 `uhddolby.com` 的账号配置会直接在新 www 域登录，返回该域的 Cookie 和 Referer。

### AGSVPT

`agsvpt` 使用原生 `handleLogin` 表单和 `#loginBtn`，支持可选 `twoFactorSecret`。支持 `www.agsvpt.com`、`pt.agsvpt.cn`、`new.agsvpt.cn`；资料、检索和签到页面走网关通用页面抓取接口，由 Server 的 AGSVPT 解析器处理。签到直接访问 `attendance.php`，并由 Server 校验成功或已签到标记。

### 北洋园

`tjupt` 先通过原生 `submitLogin()` 按钮提交账号密码；启用两步验证时，在同一浏览器上下文中识别 `verifyform`，使用账号配置的 `twoFactorSecret` 生成六位 TOTP，填写 `verify_code` 后提交，保留站点返回的隐藏字段。未启用两步验证时直接完成登录；缺少密钥、密钥无效或验证码错误时返回明确失败，不重复提交验证码。

### 樱花

`yinghuapt` 使用 `https://pt.yinghuapt.top/` 的原生 `#login-form` 登录，在本地识别图片验证码，按需填写 `twoFactorSecret` 对应的 `two_step_code`，点击 `#submit-btn` 交由站点生成 challenge 响应。保留验证码哈希和隐藏字段，不点击通行密钥按钮。仅接受该域名的 HTTPS 地址，与其他樱花站点配置分别注册。资料、检索、短讯、魔力商店、辅种和图片验证码签到由 Server/Execute 的 NexusPHP 适配处理。

### HDVideo

`hdvideo` 使用 `https://hdvideo.top/` 的原生 `#login-form` 登录，兼容站点已登记的旧域名 `hdvideo.one`。网关在本地识别图片验证码，按需填写 `twoFactorSecret` 对应的 `two_step_code`，点击 `#submit-btn` 让站点脚本完成表单提交及可选 challenge 响应，保留 `imagehash` 和其他隐藏字段。登录后核对首页会话并返回同站 Cookie；用户名密码错误不会重试，图片验证码错误最多重试一次。资料、检索、短讯、商店、辅种与签到由 Server/Execute 的 HDVideo 适配处理。

### 可乐

`colapt` 使用 ReelCore 的同源 JSON API：`POST /api/v1/sessions` 登录，按需使用 `twoFactorSecret` 生成 TOTP 后提交 `/api/v1/sessions/verify`，再读取 `/api/v1/me` 确认会话并返回 Cookie、`X-CSRF-Token` 和后续请求 Header。支持 `www.colapt.com`、`colapt.com`。账号密码和验证码均只提交一次；人机验证、两步验证设置、账号恢复或改密要求会明确提示在站点完成操作。每日登录奖励、每周签到及站点消息由服务端和 Execute 专用 API 适配处理；不支持辅种。

### 猪猪

`piggo` 仅支持 Execute 打开 `https://piggo.me/` 原站页面完成登录、资料刷新、种子检索和签到。Browser 网关会在 DNS 解析和创建浏览器会话前拒绝该站点的登录、页面抓取和资源请求；同时检查站点标识和域名，避免旧任务或错误标识恢复私有接口直连。页面重定向或子资源转向该站点也会被阻止。网关不再调用该站点的登录、签名、解锁接口或导出 Bearer Token。
