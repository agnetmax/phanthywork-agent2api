// 本地 mock：模拟 Phanthy 官网手机号登录页 SSR 表单、Next.js Server Action、
// 腾讯滑块校验、短信验证码登录、OAuth 授权码与 PKCE 换票。
import http from "node:http";
import crypto from "node:crypto";

const port = Number(process.argv[2] || 18904);
const LOGIN_ACTION_ID = "login-action-mock-0001";
const SEND_ACTION_ID = "send-action-mock-0001";
const SESSION_COOKIE = "mock-session-sms";
const EXPECTED_CODE = "123456";

const stats = {
  loginPage: 0,
  staticChunks: 0,
  sendAction: 0,
  sendSuccess: 0,
  loginAction: 0,
  loginSuccess: 0,
  oauthAuthorize: 0,
  oauthContinue: 0,
  token: 0,
  profile: 0,
  failures: [],
};
let lastChallenge = "";
let lastState = "";
const issuedPhones = new Set();

function fail(message) {
  stats.failures.push(message);
}

function readBody(req) {
  return new Promise((resolve) => {
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", () => resolve(Buffer.concat(chunks)));
  });
}

function json(res, status, body, headers = {}) {
  const text = JSON.stringify(body);
  res.writeHead(status, {
    "content-type": "application/json",
    "content-length": Buffer.byteLength(text),
    ...headers,
  });
  res.end(text);
}

function flight(res, lines, headers = {}) {
  const text = `0:{"a":"$@1","f":"","b":"mock-build"}\n${lines.join("\n")}\n`;
  res.writeHead(200, {
    "content-type": "text/x-component; charset=utf-8",
    "content-length": Buffer.byteLength(text),
    ...headers,
  });
  res.end(text);
}

function parseMultipart(req, body) {
  const contentType = String(req.headers["content-type"] || "");
  const match = /boundary=(?:"([^"]+)"|([^;]+))/i.exec(contentType);
  if (!match) {
    fail(`缺少 multipart boundary：${contentType}`);
    return new Map();
  }
  const boundary = `--${match[1] || match[2]}`;
  const fields = new Map();
  const raw = body.toString("utf8");
  for (const part of raw.split(boundary).slice(1)) {
    if (part.startsWith("--")) break;
    const trimmed = part.replace(/^\r\n/, "");
    const split = trimmed.indexOf("\r\n\r\n");
    if (split < 0) continue;
    const headers = trimmed.slice(0, split);
    const value = trimmed.slice(split + 4).replace(/\r\n$/, "");
    const nameMatch = /name="([^"]+)"/.exec(headers);
    if (nameMatch) fields.set(nameMatch[1], value);
  }
  return fields;
}

function checkCommonForm(fields, label) {
  if (fields.get("0") !== '["$undefined","$K1"]') fail(`${label} 根字段编码不正确：${fields.get("0")}`);
  for (const name of ["_1_$ACTION_REF_3", "_1_$ACTION_3:0", "_1_$ACTION_3:1", "_1_$ACTION_KEY", "_1_next"]) {
    if (!fields.has(name)) fail(`${label} 缺少表单字段 ${name}`);
  }
  if (!String(fields.get("_1_$ACTION_3:0") || "").includes(LOGIN_ACTION_ID)) {
    fail(`${label} 隐藏登录动作 ID 不正确：${fields.get("_1_$ACTION_3:0")}`);
  }
  if (fields.get("_1_next") !== "/account") fail(`${label} next 字段不正确：${fields.get("_1_next")}`);
}

function loginHtml() {
  return `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"/><title>PhanthyCode - AI Agent workspace</title>
<script src="/_next/static/chunks/app/login/page-mock.js"></script>
<script src="/_next/static/chunks/2105-mock.js"></script>
</head><body><main class="auth"><section class="auth-mode">
<form class="form" action="" encType="multipart/form-data" method="POST">
<input type="hidden" name="$ACTION_REF_3"/>
<input type="hidden" name="$ACTION_3:0" value="{&quot;id&quot;:&quot;${LOGIN_ACTION_ID}&quot;,&quot;bound&quot;:&quot;$@1&quot;}"/>
<input type="hidden" name="$ACTION_3:1" value="[&quot;$undefined&quot;]"/>
<input type="hidden" name="$ACTION_KEY" value="mock-action-key"/>
<input type="hidden" name="next" value="/account"/>
<div class="field"><label>手机号</label><input inputMode="tel" maxLength="32" name="phone" type="tel" value=""/></div>
<button class="button secondary" formNoValidate="" type="submit">发送验证码</button>
<div class="field"><label>验证码</label><input inputMode="numeric" maxLength="6" name="code"/></div>
<button class="button" type="submit">登录</button>
</form>
</section><section class="auth-mode">
<form class="form" action="" method="POST">
<input type="hidden" name="$ACTION_REF_5"/>
<input type="hidden" name="$ACTION_5:0" value="{&quot;id&quot;:&quot;${LOGIN_ACTION_ID}&quot;,&quot;bound&quot;:&quot;$@1&quot;}"/>
<input type="hidden" name="$ACTION_KEY" value="mock-register-key"/>
<div class="field"><input name="phone"/><input name="code"/><input name="inviteCode"/></div>
</form>
</section></main></body></html>`;
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://127.0.0.1:${port}`);
  const cookie = String(req.headers.cookie || "");

  if (url.pathname === "/login" && req.method === "GET") {
    stats.loginPage += 1;
    if (!cookie.includes("phanthy_vid=mock-vid")) {
      const html = loginHtml();
      res.writeHead(200, {
        "content-type": "text/html; charset=utf-8",
        "content-length": Buffer.byteLength(html),
        "set-cookie": "phanthy_vid=mock-vid; Path=/; HttpOnly",
      });
      res.end(html);
      return;
    }
    const html = loginHtml();
    res.writeHead(200, {
      "content-type": "text/html; charset=utf-8",
      "content-length": Buffer.byteLength(html),
    });
    res.end(html);
    return;
  }

  if (url.pathname === "/_next/static/chunks/app/login/page-mock.js") {
    stats.staticChunks += 1;
    const text = `(self.webpackChunk_N_E=self.webpackChunk_N_E||[]).push([[2454],{34447:()=>{}}]);`;
    res.writeHead(200, { "content-type": "application/javascript; charset=utf-8" });
    res.end(text);
    return;
  }

  if (url.pathname === "/_next/static/chunks/2105-mock.js") {
    stats.staticChunks += 1;
    const text = `(self.webpackChunk_N_E=self.webpackChunk_N_E||[]).push([[2105],{30926:(e,t,o)=>{let s=(0,o.createServerReference)("${SEND_ACTION_ID}",o.callServer,void 0,o.findSourceMapURL,"sendPhoneLoginCodeAction");}}]);`;
    res.writeHead(200, { "content-type": "application/javascript; charset=utf-8" });
    res.end(text);
    return;
  }

  if (url.pathname === "/login" && req.method === "POST") {
    const body = await readBody(req);
    const fields = parseMultipart(req, body);
    const action = String(req.headers["next-action"] || "");
    if (!cookie.includes("phanthy_vid=mock-vid")) fail(`${action} 请求缺少登录页 Cookie phanthy_vid`);

    if (action === SEND_ACTION_ID) {
      stats.sendAction += 1;
      checkCommonForm(fields, "发送验证码");
      const phone = fields.get("_1_phone") || "";
      if (!/^1\d{10}$/.test(phone)) fail(`发送验证码手机号格式不正确：${phone}`);
      if (fields.get("_1_code") !== "") fail(`发送验证码时 code 应为空：${fields.get("_1_code")}`);
      const ticket = fields.get("_1_captchaTicket") || "";
      const randstr = fields.get("_1_captchaRandstr") || "";
      if (ticket !== "mock-ticket-ok" || randstr !== "mock-randstr-ok") {
        flight(res, ['1:{"error":"安全验证失败，请重试。"}']);
        return;
      }
      issuedPhones.add(phone);
      stats.sendSuccess += 1;
      flight(res, ['1:{"ok":true}'], { "set-cookie": `phanthy_sms_flow=${phone}; Path=/; HttpOnly` });
      return;
    }

    if (action === LOGIN_ACTION_ID) {
      stats.loginAction += 1;
      checkCommonForm(fields, "手机号登录");
      if (fields.has("_1_captchaTicket") || fields.has("_1_captchaRandstr")) {
        fail("手机号登录动作不应携带 captcha 字段");
      }
      const phone = fields.get("_1_phone") || "";
      const code = fields.get("_1_code") || "";
      if (!cookie.includes(`phanthy_sms_flow=${phone}`)) {
        fail(`手机号登录缺少发码会话 Cookie：${cookie}`);
      }
      if (!issuedPhones.has(phone) || code !== EXPECTED_CODE) {
        flight(res, ['1:{"error":"验证码无效或已过期。"}']);
        return;
      }
      stats.loginSuccess += 1;
      flight(res, ['1:{"ok":true,"redirect":"/account"}'], {
        "set-cookie": `phanthy_session=${SESSION_COOKIE}; Path=/; HttpOnly`,
      });
      return;
    }

    fail(`未知 Next-Action：${action}`);
    json(res, 400, { error: "unknown action" });
    return;
  }

  if (url.pathname === "/oauth/authorize" && req.method === "GET") {
    stats.oauthAuthorize += 1;
    if (!cookie.includes(`phanthy_session=${SESSION_COOKIE}`)) fail(`/oauth/authorize 缺少登录会话 Cookie：${cookie}`);
    if (url.searchParams.get("code") !== "true") fail("/oauth/authorize 缺少 code=true");
    if (url.searchParams.get("client_id") !== "phanthy-code-cli") fail("/oauth/authorize client_id 不正确");
    if (url.searchParams.get("code_challenge_method") !== "S256") fail("/oauth/authorize 缺少 PKCE");
    lastChallenge = url.searchParams.get("code_challenge") || "";
    lastState = url.searchParams.get("state") || "";
    if (!lastChallenge || !lastState) fail("/oauth/authorize 缺少 code_challenge 或 state");
    res.writeHead(302, { location: "/oauth/authorize/continue?step=1" });
    res.end();
    return;
  }

  if (url.pathname === "/oauth/authorize/continue" && req.method === "GET") {
    stats.oauthContinue += 1;
    if (!cookie.includes(`phanthy_session=${SESSION_COOKIE}`)) fail("/oauth/authorize/continue 缺少登录会话 Cookie");
    const location = `https://code.phanthy.com/oauth/code/success?code=oauth-code-sms&state=${encodeURIComponent(lastState)}`;
    res.writeHead(302, { location });
    res.end();
    return;
  }

  if (url.pathname === "/oauth/token" && req.method === "POST") {
    stats.token += 1;
    const form = new URLSearchParams((await readBody(req)).toString("utf8"));
    if (form.get("grant_type") !== "authorization_code") fail("token grant_type 不正确");
    if (form.get("code") !== "oauth-code-sms") fail(`token code 不正确：${form.get("code")}`);
    if (form.get("client_id") !== "phanthy-code-cli") fail("token client_id 不正确");
    if (form.get("redirect_uri") !== "https://code.phanthy.com/oauth/code/success") fail("token redirect_uri 不正确");
    const verifier = form.get("code_verifier") || "";
    const computed = crypto.createHash("sha256").update(verifier).digest("base64url");
    if (!verifier || !lastChallenge || computed !== lastChallenge) {
      fail("PKCE code_verifier 与 code_challenge 不匹配");
      json(res, 400, { error: "invalid_grant", error_description: "PKCE mismatch" });
      return;
    }
    json(res, 200, {
      access_token: "access-sms",
      refresh_token: "refresh-sms",
      token_type: "Bearer",
      expires_in: 1800,
    });
    return;
  }

  if (url.pathname === "/api/oauth/profile" && req.method === "GET") {
    stats.profile += 1;
    if (req.headers.authorization !== "Bearer access-sms") fail(`profile Authorization 不正确：${req.headers.authorization}`);
    json(res, 200, {
      account: { uuid: "acct-sms-1", email: "sms@example.com", name: "官网手机号用户" },
      organization: { name: "手机号测试组织" },
    });
    return;
  }

  if (url.pathname === "/__stats") {
    json(res, 200, stats);
    return;
  }

  json(res, 404, { error: `not found: ${req.method} ${url.pathname}` });
});

server.listen(port, "127.0.0.1", () => {
  console.log(`sms mock ready on ${port}`);
});