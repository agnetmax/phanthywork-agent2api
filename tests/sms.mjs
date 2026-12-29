// 手机号登录（应用内交互表单 + 腾讯 TCaptcha 滑块）端到端：
// 真实 wasm + 本地 mock 官网登录页 / Server Action / OAuth。
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { spawn, execFileSync } from "node:child_process";

const WASM = process.argv[2] || "target/wasm32-unknown-unknown/release/agent2api_wasm_phanthy.wasm";
const PORT = Number(process.env.A2A_SMS_PORT || 18904);
const MOCK_ORIGIN = "https://code.phanthy.com";

const mock = spawn(process.execPath, ["tests/sms-mock.mjs", String(PORT)], { stdio: ["ignore", "pipe", "inherit"] });
await new Promise((resolve) => mock.stdout.on("data", (chunk) => String(chunk).includes("sms mock ready") && resolve()));

function curl({ method, url, headers, body }) {
  const target = url.startsWith(MOCK_ORIGIN)
    ? `http://127.0.0.1:${PORT}${url.slice(MOCK_ORIGIN.length)}`
    : url;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "a2a-sms-http-"));
  const headerFile = path.join(dir, "h.txt");
  const bodyFile = path.join(dir, "b.bin");
  const inputFile = path.join(dir, "in.bin");
  if (body) fs.writeFileSync(inputFile, Buffer.from(body, "base64"));
  const args = ["-sS", "-D", headerFile, "-o", bodyFile, "-X", method, "--max-time", "25", "-H", "Expect:", target];
  for (const [name, value] of Object.entries(headers || {})) args.push("-H", `${name}: ${value}`);
  if (body) args.push("--data-binary", `@${inputFile}`);
  execFileSync("curl.exe", args, { stdio: ["ignore", "ignore", "pipe"] });
  const rawHeaders = fs.readFileSync(headerFile, "utf8").split(/\r?\n/).filter(Boolean);
  const status = Number((rawHeaders[0].match(/\s(\d{3})\s/) || [])[1] || 0);
  const headersOut = {};
  const headersRaw = [];
  for (const line of rawHeaders.slice(1)) {
    const index = line.indexOf(":");
    if (index > 0) {
      const name = line.slice(0, index).trim().toLowerCase();
      const value = line.slice(index + 1).trim();
      headersOut[name] = value;
      headersRaw.push([name, value]);
    }
  }
  const data = fs.readFileSync(bodyFile);
  fs.rmSync(dir, { recursive: true, force: true });
  return { status, headers: headersOut, headers_raw: headersRaw, data };
}

class Host {
  constructor() {
    this.state = { kv: {}, next: 1, handles: new Map() };
    this.requests = [];
    this.memory = null;
    this.instance = null;
    const imports = {
      agent2api: {
        call: (ptr, len) => {
          const request = JSON.parse(this.read(ptr, len));
          this.requests.push(request);
          const reply = this.dispatch(request);
          const bytes = Buffer.from(JSON.stringify(reply));
          const out = this.instance.exports.a2a_alloc(bytes.length);
          new Uint8Array(this.memory.buffer, out, bytes.length).set(bytes);
          this.reply = { ptr: out, len: bytes.length };
          return bytes.length;
        },
        read: (ptr, cap) => {
          const bytes = new Uint8Array(this.memory.buffer, this.reply.ptr, this.reply.len);
          new Uint8Array(this.memory.buffer, ptr, Math.min(cap, bytes.length)).set(bytes);
          return bytes.length;
        },
      },
    };
    this.instance = new WebAssembly.Instance(new WebAssembly.Module(fs.readFileSync(WASM)), imports);
    this.memory = this.instance.exports.memory;
  }

  read(ptr, len) {
    return Buffer.from(new Uint8Array(this.memory.buffer, ptr, len)).toString("utf8");
  }

  dispatch({ method, params }) {
    switch (method) {
      case "clock.now": return { result: Date.now() };
      case "random.bytes": return { result: crypto.randomBytes(params.length).toString("base64") };
      case "runtime.platform": return { result: "win" };
      case "runtime.architecture": return { result: "x86_64" };
      case "lock.acquire": return { result: "lock" };
      case "lock.release": return { result: true };
      case "state.get": {
        const key = `${params.scope}:${params.conversation || params.session || ""}:${params.key}`;
        const entry = this.state.kv[key];
        return {
          result: {
            revision: entry?.revision ?? 0,
            schema: params.schema,
            value: entry?.value ?? null,
            compatible: !entry || entry.schema === params.schema,
          },
        };
      }
      case "state.compare_exchange": {
        const key = `${params.scope}:${params.conversation || params.session || ""}:${params.key}`;
        const current = this.state.kv[key] ?? { revision: 0, value: null };
        if (current.revision !== params.revision) return { result: { updated: false } };
        this.state.kv[key] = { revision: current.revision + 1, schema: params.schema, value: params.value };
        return { result: { updated: true } };
      }
      case "http.open": {
        const response = curl(params);
        const id = String(this.state.next++);
        this.state.handles.set(id, { data: response.data, served: false });
        return { result: { id, status: response.status, headers: response.headers, headers_raw: response.headers_raw } };
      }
      case "http.read": {
        const entry = this.state.handles.get(String(params.id));
        if (!entry || entry.served) {
          this.state.handles.delete(String(params.id));
          return { result: { done: true } };
        }
        entry.served = true;
        return { result: { data: entry.data.toString("base64"), done: false } };
      }
      case "http.close": return { result: true };
      default: return { result: null };
    }
  }

  call(method, params = {}) {
    const payload = Buffer.from(JSON.stringify({ method, params }));
    const ptr = this.instance.exports.a2a_alloc(payload.length);
    new Uint8Array(this.memory.buffer, ptr, payload.length).set(payload);
    const packed = this.instance.exports.a2a_call(ptr, payload.length);
    const length = Number(packed >> 32n);
    const outPtr = Number(packed & 0xffffffffn);
    return JSON.parse(this.read(outPtr, length));
  }
}

let failures = 0;
const check = (name, ok, detail = "") => {
  if (ok) console.log(`  ok  ${name}`);
  else { failures += 1; console.log(`  FAIL ${name} ${detail}`); }
};

try {
  const host = new Host();

  console.log("== 方式顺序、客户端画像与交互表单声明");
  {
    const reply = host.call("admin.action", { action: "auth.methods", provider: "phanthy", payload: { locale: "zh-CN" } });
    const methods = reply.result?.methods ?? [];
    check("手机号登录在第二位", methods[1]?.label === "手机号验证码登录" && methods[1]?.methodIndex === 1);
    check("粘贴凭据在第三位", methods[2]?.methodIndex === 2 && methods[2]?.label.includes("refresh_token"));
    check("手机号登录带客户端画像选择", methods[1]?.prompts?.some((p) => p.key === "clientProfile" && p.default === "macos-arm64"));
    check("手机号登录改为应用内交互 OAuth", methods[1]?.type === "oauth" && methods[1]?.browserMode === "none"
      && methods[1]?.manualCallback === false && methods[1]?.embeddedOnly !== true && methods[1]?.desktopOnly !== true, JSON.stringify(methods[1]));
    check("手机号登录不再用 SMS/内置窗口字段", methods[1]?.sms === undefined && methods[1]?.prompts?.some((p) => p.key === "name"));
  }

  console.log("== login.start 交互步骤（手机号 + 腾讯滑块）");
  let flow = "";
  let phoneStep = "";
  let codeStep = "";
  {
    const hostFlow = "login_" + "a".repeat(64);
    const start = host.call("login.start", {
      flow: hostFlow,
      payload: { methodIndex: 1, locale: "zh-CN", inputs: { name: "手机号测试", clientProfile: "windows-x64" } },
    });
    const result = start.result || {};
    flow = result.flow || "";
    phoneStep = result.interaction?.id || "";
    check("复用主程序分配的流程标识", flow === hostFlow, JSON.stringify(start).slice(0, 300));
    check("不使用外部浏览器/内置窗口", result.login_ui?.browserMode === "none" && result.login_ui?.manualCallback === false
      && result.login_ui?.captureCallback === false, JSON.stringify(result.login_ui));
    check("不返回官方网页地址", result.url === "", JSON.stringify(result.url));
    check("声明手机号输入字段", result.interaction?.fields?.some((f) => f.key === "phone" && f.type === "text") && phoneStep);
    check("声明腾讯 TCaptcha 滑块", result.interaction?.captcha?.engine === "tcaptcha"
      && result.interaction?.captcha?.appId === "199564173" && result.interaction?.captcha?.region === "cn",
      JSON.stringify(result.interaction?.captcha));
    const stats = await (await fetch(`http://127.0.0.1:${PORT}/__stats`)).json();
    check("启动时预取官网登录页与脚本", stats.loginPage === 1 && stats.staticChunks >= 1, JSON.stringify(stats));
    check("尚未发送验证码", stats.sendAction === 0 && stats.failures.length === 0, JSON.stringify(stats));
  }

  console.log("== login.poll 返回当前交互步骤");
  {
    const poll = host.call("login.poll", { flow });
    check("轮询返回同一手机号步骤", poll.result?.state === "pending" && poll.result?.interaction?.id === phoneStep
      && poll.result?.interaction?.captcha?.engine === "tcaptcha", JSON.stringify(poll.result).slice(0, 300));
  }

  console.log("== 第一步校验与官方滑块失败重试");
  {
    const stale = host.call("login.submit", {
      flow, interaction: "stale-step", inputs: { phone: "13800138000" },
      captcha: { ticket: "mock-ticket-ok", randstr: "mock-randstr-ok" },
    });
    check("步骤号过期被拒绝", Boolean(stale.error?.message) && String(stale.error.message).includes("步骤"), JSON.stringify(stale));

    const badPhone = host.call("login.submit", {
      flow, interaction: phoneStep, inputs: { phone: "12345" },
      captcha: { ticket: "mock-ticket-ok", randstr: "mock-randstr-ok" },
    });
    check("非法手机号被拒绝", Boolean(badPhone.error?.message) && String(badPhone.error.message).includes("11 位"), JSON.stringify(badPhone));

    const extraCaptcha = host.call("login.submit", {
      flow, interaction: phoneStep, inputs: { phone: "13800138000" },
      captcha: { ticket: "mock-ticket-ok", randstr: "mock-randstr-ok", extra: "x" },
    });
    check("验证码参数多余字段被拒绝", Boolean(extraCaptcha.error?.message) && String(extraCaptcha.error.message).includes("腾讯滑块"), JSON.stringify(extraCaptcha));

    const badCaptcha = host.call("login.submit", {
      flow, interaction: phoneStep, inputs: { phone: "13800138000" },
      captcha: { ticket: "mock-ticket-bad", randstr: "mock-randstr-bad" },
    });
    check("官方滑块失败原样返回", Boolean(badCaptcha.error?.message) && String(badCaptcha.error.message).includes("安全验证失败"), JSON.stringify(badCaptcha));
    const poll = host.call("login.poll", { flow });
    check("滑块失败后仍停留在手机号步骤", poll.result?.state === "pending" && poll.result?.interaction?.id === phoneStep, JSON.stringify(poll.result).slice(0, 300));
    let stats = await (await fetch(`http://127.0.0.1:${PORT}/__stats`)).json();
    check("滑块失败只调用了一次发送动作", stats.sendAction === 1 && stats.sendSuccess === 0 && stats.failures.length === 0, JSON.stringify(stats));
  }

  console.log("== 发送短信验证码成功并切到验证码步骤");
  {
    const sent = host.call("login.submit", {
      flow, interaction: phoneStep, inputs: { phone: "13800138000" },
      captcha: { ticket: "mock-ticket-ok", randstr: "mock-randstr-ok" },
    });
    codeStep = sent.result?.interaction?.id || "";
    check("返回验证码步骤", sent.result?.state === "pending" && codeStep && codeStep !== phoneStep
      && sent.result?.interaction?.fields?.length === 1 && sent.result.interaction.fields[0].key === "code", JSON.stringify(sent.result).slice(0, 400));
    check("验证码步骤不再要求滑块", !sent.result?.interaction?.captcha, JSON.stringify(sent.result?.interaction?.captcha));
    check("提示掩码手机号", String(sent.result?.interaction?.message || "").includes("138****8000"), sent.result?.interaction?.message);
    const poll = host.call("login.poll", { flow });
    check("轮询切到验证码步骤", poll.result?.state === "pending" && poll.result?.interaction?.id === codeStep, JSON.stringify(poll.result).slice(0, 300));
    const stats = await (await fetch(`http://127.0.0.1:${PORT}/__stats`)).json();
    check("发送成功且 mock 校验通过", stats.sendAction === 2 && stats.sendSuccess === 1 && stats.failures.length === 0, JSON.stringify(stats));
  }

  console.log("== 第二步验证码校验、失败恢复与自动换票入账");
  {
    const stale = host.call("login.submit", {
      flow, interaction: phoneStep, inputs: { code: "123456" }, captcha: null,
    });
    check("旧步骤提交被拒绝", Boolean(stale.error?.message) && String(stale.error.message).includes("步骤"), JSON.stringify(stale));

    const badCodeFormat = host.call("login.submit", {
      flow, interaction: codeStep, inputs: { code: "12ab" }, captcha: null,
    });
    check("验证码格式错误被拒绝", Boolean(badCodeFormat.error?.message) && String(badCodeFormat.error.message).includes("6 位"), JSON.stringify(badCodeFormat));

    const wrongCode = host.call("login.submit", {
      flow, interaction: codeStep, inputs: { code: "000000" }, captcha: null,
    });
    check("官网验证码错误原样返回", Boolean(wrongCode.error?.message) && String(wrongCode.error.message).includes("验证码无效"), JSON.stringify(wrongCode));
    const poll = host.call("login.poll", { flow });
    check("验证码错误后步骤可重试", poll.result?.state === "pending" && poll.result?.interaction?.id === codeStep, JSON.stringify(poll.result).slice(0, 300));

    const done = host.call("login.submit", {
      flow, interaction: codeStep, inputs: { code: "123456" }, captcha: null,
    });
    const account = done.result?.account;
    check("登录完成", done.result?.state === "done" && Boolean(account), JSON.stringify(done).slice(0, 400));
    check("账号 identity 正确", account?.identity === "phanthy-acct-sms-1", String(account?.identity));
    check("应用所选 Windows 画像", account?.secret?.device?.clientProfile === "windows-x64"
      && account?.secret?.device?.platform === "win32", JSON.stringify(account?.secret?.device ?? null).slice(0, 220));
    check("备注名生效", account?.public?.name === "手机号测试", String(account?.public?.name));
    const stats = await (await fetch(`http://127.0.0.1:${PORT}/__stats`)).json();
    check("发码/登录/OAuth/换票/资料全部完成", stats.sendSuccess === 1 && stats.loginAction === 2 && stats.loginSuccess === 1
      && stats.oauthAuthorize === 1 && stats.oauthContinue === 1 && stats.token === 1 && stats.profile === 1, JSON.stringify(stats));
    check("mock 无校验失败", stats.failures.length === 0, JSON.stringify(stats.failures));
  }

  console.log("== 完成后不可重放");
  {
    const replay = host.call("login.submit", {
      flow, interaction: codeStep, inputs: { code: "123456" }, captcha: null,
    });
    check("重复提交被拒绝", Boolean(replay.error?.message), JSON.stringify(replay));
    const poll = host.call("login.poll", { flow });
    check("完成后轮询提示已结束", poll.result?.state === "failed", JSON.stringify(poll.result));
  }

  console.log("== 取消、未知画像与默认画像");
  {
    const missingFlow = host.call("login.start", { payload: { methodIndex: 1, inputs: {} } });
    check("缺少主程序流程标识被拒绝", Boolean(missingFlow.error?.message) && String(missingFlow.error.message).includes("主程序分配"), JSON.stringify(missingFlow));

    const badProfile = host.call("login.start", {
      flow: "login_" + "c".repeat(64),
      payload: { methodIndex: 1, inputs: { clientProfile: "linux-x64" } },
    });
    check("拒绝未知客户端画像", Boolean(badProfile.error?.message) && String(badProfile.error.message).includes("不支持的客户端画像"), JSON.stringify(badProfile));

    const hostFlow2 = "login_" + "b".repeat(64);
    const started = host.call("login.start", { flow: hostFlow2, payload: { methodIndex: 1, inputs: {} } });
    const flow2 = started.result?.flow || "";
    const step2 = started.result?.interaction?.id || "";
    check("默认画像流程可启动且复用主程序 flow", flow2 === hostFlow2 && Boolean(step2), JSON.stringify(started).slice(0, 200));
    const cancel = host.call("login.cancel", { flow: flow2 });
    check("取消成功", cancel.result?.state === "cancelled", JSON.stringify(cancel));
    const poll = host.call("login.poll", { flow: flow2 });
    check("取消后轮询失败", poll.result?.state === "failed", JSON.stringify(poll.result));
    const after = host.call("login.submit", {
      flow: flow2, interaction: step2, inputs: { phone: "13800138000" },
      captcha: { ticket: "mock-ticket-ok", randstr: "mock-randstr-ok" },
    });
    check("取消后提交被拒绝", Boolean(after.error?.message), JSON.stringify(after));
  }
} finally {
  mock.kill();
}

if (failures > 0) {
  console.error(`sms test failed: ${failures}`);
  process.exit(1);
}
console.log("ALL PASS");