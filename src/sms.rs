//! 手机号验证码登录（应用内交互表单 + 腾讯 TCaptcha 滑块）。
//!
//! 通过宿主 `login.interaction.v1` 在 Agent2API 应用内渲染手机号表单和
//! `login.captcha.tcaptcha.v1` 腾讯滑块验证码；用户完成滑块后，插件调用官网
//! 当前登录页的 Next.js Server Action `sendPhoneLoginCodeAction` 发送短信，
//! 再切到验证码步骤调用 `phoneLoginAction` 完成官网登录，并以网页会话走
//! OAuth 授权码 + PKCE（S256）换票入账。插件不绕过验证码，也不会自行发短信。

use std::collections::BTreeMap;

use agent2api_wasm_sdk::{
    self as sdk, http,
    login::{Captcha, Field, Interaction},
    json, Error, Result, Value,
};

use crate::api::{self, BASE, CALLBACK, CLIENT_ID, SCOPE};
use crate::util::{form_encode, percent_decode, pick_str, random_b64url, random_hex, sha256_b64url};

const KEY: &str = "phanthy.sms_login";
const FLOW_KEY: &str = "phanthy.sms_flow";
const SCHEMA: u32 = 1;
const TTL_MS: i64 = 10 * 60 * 1000;
/// 宿主保留登录代理 15 分钟；流程结束后仍靠该标记识别旧流程的轮询并返回 failed。
const FLOW_TTL_MS: i64 = 15 * 60 * 1000;
const METHOD_INDEX: u64 = 1;
const LOGIN_URL: &str = "https://code.phanthy.com/login";
const TCAPTCHA_APP_ID: &str = "199564173";
const SESSION_COOKIE: &str = "phanthy_session";
const MAX_CODE_ATTEMPTS: u64 = 5;
const WEB_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

fn load() -> Result<sdk::state::Snapshot> {
    sdk::state::get(sdk::state::Scope::Login, KEY, SCHEMA)
}

fn load_flow_marker() -> Result<sdk::state::Snapshot> {
    sdk::state::get(sdk::state::Scope::Login, FLOW_KEY, SCHEMA)
}

/// 记住最近一次手机号登录使用的主程序流程号；主状态清理后用它把旧流程的 poll/submit 继续交给短信模块处理。
fn remember_flow(flow: &str) -> Result<()> {
    let current = load_flow_marker()?;
    let _ = sdk::state::compare_exchange(
        sdk::state::Scope::Login,
        FLOW_KEY,
        SCHEMA,
        current.revision,
        json!({ "flow": flow, "created_at": sdk::now() }),
        FLOW_TTL_MS,
    )?;
    Ok(())
}

fn store(previous: &sdk::state::Snapshot, value: Value) -> Result<()> {
    if !sdk::state::compare_exchange(
        sdk::state::Scope::Login,
        KEY,
        SCHEMA,
        previous.revision,
        value,
        TTL_MS,
    )? {
        return Err(Error::http(409, "登录状态已变化，请重新发起").with_code("account_changed"));
    }
    Ok(())
}

fn clear_state() {
    if let Ok(current) = load() {
        if !current.value.is_null() {
            let _ = sdk::state::compare_exchange(
                sdk::state::Scope::Login,
                KEY,
                SCHEMA,
                current.revision,
                Value::Null,
                1000,
            );
        }
    }
}

fn clear_flow(flow: &str) {
    if let Ok(current) = load() {
        if !current.value.is_null() && current.value["flow"].as_str() == Some(flow) {
            let _ = sdk::state::compare_exchange(
                sdk::state::Scope::Login,
                KEY,
                SCHEMA,
                current.revision,
                Value::Null,
                1000,
            );
        }
    }
}

pub fn cancel() {
    clear_state();
}

fn flow_text(params: &Value) -> Option<String> {
    for node in [
        &params["flow"],
        &params["state"],
        &params["flowId"],
        &params["flow_id"],
        &params["loginFlow"],
        &params["payload"]["flow"],
        &params["payload"]["state"],
        &params["payload"]["flowId"],
        &params["payload"]["loginFlow"],
        &params["login"]["flow"],
    ] {
        if let Some(text) = node.as_str() {
            let text = text.trim();
            if !text.is_empty() && text.len() <= 256 {
                return Some(text.to_string());
            }
        }
    }
    None
}

pub fn is_flow(params: &Value) -> bool {
    let Some(flow) = flow_text(params) else {
        return false;
    };
    if let Ok(snapshot) = load() {
        if snapshot.compatible
            && !snapshot.value.is_null()
            && snapshot.value["flow"].as_str() == Some(flow.as_str())
        {
            return true;
        }
    }
    if let Ok(marker) = load_flow_marker() {
        if marker.compatible
            && !marker.value.is_null()
            && marker.value["flow"].as_str() == Some(flow.as_str())
        {
            return true;
        }
    }
    false
}

fn request_flow(params: &Value) -> Result<String> {
    flow_text(params).ok_or_else(|| Error::http(400, "手机号登录流程无效，请重新发起"))
}

fn live(snapshot: &sdk::state::Snapshot, flow: &str, now: i64) -> bool {
    let created = snapshot.value["created_at"].as_i64().unwrap_or(0);
    let deadline = snapshot.value["deadline"].as_i64().unwrap_or(0);
    snapshot.compatible
        && created > 0
        && deadline > now
        && snapshot.value["flow"].as_str() == Some(flow)
}

fn field(key: &str, label: &str) -> Field {
    Field {
        key: key.to_string(),
        label: label.to_string(),
        kind: "text".to_string(),
        secret: false,
        optional: false,
        options: Vec::new(),
    }
}

fn phone_interaction(step: &str) -> Interaction {
    Interaction {
        id: step.to_string(),
        title: "手机号验证码登录".to_string(),
        message: "请输入 +86 中国大陆手机号，完成腾讯滑块验证后点击「继续」，系统将向该号码发送短信验证码。".to_string(),
        fields: vec![field("phone", "手机号（+86）")],
        captcha: Some(Captcha::tcaptcha(TCAPTCHA_APP_ID, None, Some("cn"))),
        qr: None,
    }
}

fn code_interaction(step: &str, phone: &str) -> Interaction {
    Interaction {
        id: step.to_string(),
        title: "输入短信验证码".to_string(),
        message: format!(
            "验证码已发送至 +86 {}。请输入收到的 6 位短信验证码并点击「继续」。",
            mask_phone(phone)
        ),
        fields: vec![field("code", "短信验证码")],
        captcha: None,
        qr: None,
    }
}

fn interaction_for(value: &Value) -> Result<Interaction> {
    let step = value["step"]
        .as_str()
        .filter(|step| !step.is_empty())
        .ok_or_else(|| Error::http(409, "手机号登录步骤无效，请重新发起"))?;
    match value["phase"].as_str().unwrap_or("") {
        "code" | "verifying" => Ok(code_interaction(step, value["phone"].as_str().unwrap_or(""))),
        "phone" | "sending" => Ok(phone_interaction(step)),
        _ => Err(Error::http(409, "手机号登录步骤无效，请重新发起")),
    }
}

fn mask_phone(phone: &str) -> String {
    if phone.len() == 11 && phone.bytes().all(|byte| byte.is_ascii_digit()) {
        format!("{}****{}", &phone[..3], &phone[7..])
    } else {
        phone.to_string()
    }
}

fn normalize_phone(raw: &str) -> Result<String> {
    let phone = raw.trim();
    if phone.len() != 11 || !phone.starts_with('1') || !phone.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Error::http(400, "请输入 11 位中国大陆手机号"));
    }
    Ok(phone.to_string())
}

fn normalize_code(raw: &str) -> Result<String> {
    let code = raw.trim();
    if code.len() != 6 || !code.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Error::http(400, "请输入 6 位短信验证码"));
    }
    Ok(code.to_string())
}

fn normalize_captcha(captcha: &Value) -> Result<(String, String)> {
    let invalid = || Error::http(400, "请完成当前步骤的腾讯滑块验证");
    let object = captcha
        .as_object()
        .filter(|object| object.len() == 2 && object.contains_key("ticket") && object.contains_key("randstr"))
        .ok_or_else(invalid)?;
    let ticket = object
        .get("ticket")
        .and_then(Value::as_str)
        .filter(|value| {
            !value.trim().is_empty() && value.len() <= 4096 && !value.chars().any(char::is_control)
        })
        .ok_or_else(invalid)?;
    let randstr = object
        .get("randstr")
        .and_then(Value::as_str)
        .filter(|value| {
            !value.trim().is_empty() && value.len() <= 256 && !value.chars().any(char::is_control)
        })
        .ok_or_else(invalid)?;
    Ok((ticket.to_string(), randstr.to_string()))
}

pub fn start(params: &Value) -> Result<Value> {
    if params["payload"]
        .get("methodIndex")
        .is_some_and(|index| index.as_u64() != Some(METHOD_INDEX))
    {
        return Err(Error::http(400, "手机号登录方式索引不正确"));
    }
    let inputs = if params["payload"]["inputs"].is_object() {
        &params["payload"]["inputs"]
    } else {
        &params["inputs"]
    };
    let name = pick_str(inputs, &["name"]).trim().to_string();
    let requested_profile = pick_str(inputs, &["clientProfile", "profile"]);
    let client_profile = if requested_profile.trim().is_empty() {
        crate::profile::DEFAULT_PROFILE.to_string()
    } else {
        crate::profile::parse(&requested_profile)?.id.to_string()
    };

    // 宿主 `login.start` 会分配流程号并在返回后校验 result.flow 必须与之一致，插件不能自行生成。
    let flow = flow_text(params)
        .ok_or_else(|| Error::http(400, "缺少主程序分配的登录流程标识，请升级 Agent2API 后重新发起登录"))?;
    let step = random_hex(16)?;
    let now = sdk::now();
    let current = load()?;
    if !current.value.is_null() {
        let _ = sdk::state::compare_exchange(
            sdk::state::Scope::Login,
            KEY,
            SCHEMA,
            current.revision,
            Value::Null,
            1000,
        );
    }
    let fresh = load()?;
    let mut cookies = BTreeMap::new();
    let page = fetch_login_page(&mut cookies)?;
    let send_action = resolve_send_action_id(&page.html, &mut cookies)?;
    store(
        &fresh,
        json!({
            "phase": "phone",
            "created_at": now,
            "deadline": now.saturating_add(TTL_MS),
            "flow": flow,
            "step": step,
            "name": name,
            "clientProfile": client_profile,
            "phone": "",
            "attempts": 0,
            "cookies": cookies_to_value(&cookies),
            "sendAction": send_action
        }),
    )?;
    let _ = remember_flow(&flow);
    let mut started = sdk::login::start(&flow, phone_interaction(&step));
    started["login_ui"] = json!({
        "browserMode": "none",
        "manualCallback": false,
        "callbackInput": "url",
        "cookieCapture": null,
        "captureCallback": false
    });
    Ok(started)
}

pub fn poll(params: &Value) -> Result<Value> {
    let Some(flow) = flow_text(params) else {
        return Ok(json!({ "state": "failed", "message": "手机号登录流程无效，请重新发起" }));
    };
    let snapshot = load()?;
    if !live(&snapshot, &flow, sdk::now()) {
        if !snapshot.value.is_null() && snapshot.value["flow"].as_str() == Some(flow.as_str()) {
            clear_flow(&flow);
        }
        return Ok(json!({ "state": "failed", "message": "手机号登录已过期或已结束，请重新发起" }));
    }
    match interaction_for(&snapshot.value) {
        Ok(interaction) => Ok(sdk::login::pending(Some(interaction))),
        Err(error) => Ok(json!({ "state": "failed", "message": error.message })),
    }
}

pub fn submit(params: &Value) -> Result<Value> {
    let flow = request_flow(params)?;
    let previous = load()?;
    if previous.value.is_null() || !previous.compatible {
        return Err(Error::http(409, "手机号登录流程已过期或已结束，请重新发起"));
    }
    if !live(&previous, &flow, sdk::now()) {
        clear_flow(&flow);
        return Err(Error::http(409, "手机号登录已过期，请重新发起"));
    }
    let step = params["interaction"].as_str().map(str::trim).unwrap_or("");
    if step.is_empty() || previous.value["step"].as_str() != Some(step) {
        return Err(Error::http(409, "手机号登录步骤已变化，请刷新表单"));
    }
    match previous.value["phase"].as_str().unwrap_or("") {
        "phone" => submit_phone(&previous, params, &flow),
        "code" => submit_code(&previous, params, &flow),
        "sending" => Err(Error::http(409, "正在发送验证码，请稍候")),
        "verifying" => Err(Error::http(409, "正在验证验证码，请稍候")),
        _ => Err(Error::http(409, "手机号登录步骤无效，请重新发起")),
    }
}

fn submit_phone(previous: &sdk::state::Snapshot, params: &Value, flow: &str) -> Result<Value> {
    let phone = normalize_phone(params["inputs"]["phone"].as_str().unwrap_or(""))?;
    let (ticket, randstr) = normalize_captcha(&params["captcha"])?;
    let base = previous.value.clone();
    let mut running = base.clone();
    running["phase"] = json!("sending");
    store(previous, running)?;

    let mut cookies = cookies_from(&base["cookies"]);
    let result = (|| -> Result<()> {
        let page = fetch_login_page(&mut cookies)?;
        let action_id = match base["sendAction"]
            .as_str()
            .filter(|value| valid_action_id(value))
        {
            Some(value) => value.to_string(),
            None => resolve_send_action_id(&page.html, &mut cookies)?,
        };
        send_phone_code(&action_id, &page.form, &mut cookies, &phone, &ticket, &randstr)
    })();

    let current = load()?;
    let still_running = current.compatible
        && current.value["flow"].as_str() == Some(flow)
        && current.value["phase"].as_str() == Some("sending");
    match result {
        Ok(()) => {
            if !still_running {
                return Err(Error::http(409, "登录状态已变化，请重新发起").with_code("account_changed"));
            }
            let next_step = random_hex(16)?;
            let mut next = current.value.clone();
            next["phase"] = json!("code");
            next["step"] = json!(next_step);
            next["phone"] = json!(phone);
            next["attempts"] = json!(0);
            next["cookies"] = cookies_to_value(&cookies);
            store(&current, next.clone())?;
            Ok(sdk::login::pending(Some(code_interaction(
                next["step"].as_str().unwrap_or(""),
                &phone,
            ))))
        }
        Err(error) => {
            if still_running {
                let mut back = current.value.clone();
                back["phase"] = json!("phone");
                back["cookies"] = cookies_to_value(&cookies);
                let _ = store(&current, back);
            }
            Err(error)
        }
    }
}

fn submit_code(previous: &sdk::state::Snapshot, params: &Value, flow: &str) -> Result<Value> {
    let code = normalize_code(params["inputs"]["code"].as_str().unwrap_or(""))?;
    let attempts = previous.value["attempts"].as_u64().unwrap_or(0);
    if attempts >= MAX_CODE_ATTEMPTS {
        return Err(Error::http(429, "验证码尝试次数过多，请取消后重新发起手机号登录"));
    }
    let phone = previous.value["phone"]
        .as_str()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| Error::http(409, "手机号登录状态无效，请重新发起"))?
        .to_string();
    let base = previous.value.clone();
    let mut running = base.clone();
    running["phase"] = json!("verifying");
    running["attempts"] = json!(attempts + 1);
    store(previous, running)?;

    let mut cookies = cookies_from(&base["cookies"]);
    let restore = |cookies: &BTreeMap<String, String>, error: Error| -> Result<Value> {
        if let Ok(current) = load() {
            let still_verifying = current.compatible
                && current.value["flow"].as_str() == Some(flow)
                && current.value["step"].as_str() == base["step"].as_str()
                && current.value["phase"].as_str() == Some("verifying");
            if still_verifying {
                let mut back = current.value.clone();
                back["phase"] = json!("code");
                back["cookies"] = cookies_to_value(cookies);
                let _ = store(&current, back);
            }
        }
        Err(error)
    };

    let page = match fetch_login_page(&mut cookies) {
        Ok(page) => page,
        Err(error) => return restore(&cookies, error),
    };
    if let Err(error) = submit_phone_login(&page.form, &mut cookies, &phone, &code) {
        return restore(&cookies, error);
    }

    // 验证码已通过并建立网页会话；后续换票失败时验证码已消耗，只能重新发起。
    let verifier = random_b64url(32)?;
    let challenge = sha256_b64url(&verifier);
    let state = random_hex(16)?;
    let oauth_code = match fetch_oauth_code(&mut cookies, &challenge, &state) {
        Ok(code) => code,
        Err(error) => {
            clear_flow(flow);
            return Err(error);
        }
    };
    let name = base["name"].as_str().unwrap_or("");
    let client_profile = base["clientProfile"]
        .as_str()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or(crate::profile::DEFAULT_PROFILE);
    let account = match crate::login::account_from_code(&oauth_code, &verifier, name, Some(client_profile)) {
        Ok(account) => account,
        Err(error) => {
            clear_flow(flow);
            return Err(error);
        }
    };
    clear_flow(flow);
    Ok(sdk::login::done(account))
}

fn send_phone_code(
    action_id: &str,
    form: &LoginForm,
    cookies: &mut BTreeMap<String, String>,
    phone: &str,
    ticket: &str,
    randstr: &str,
) -> Result<()> {
    let reply = post_action(
        action_id,
        form,
        cookies,
        phone,
        "",
        Some((ticket, randstr)),
        "发送短信验证码",
    )?;
    if !(200..400).contains(&reply.status) {
        let message = action_error(&reply.text)
            .unwrap_or_else(|| format!("官网发送短信验证码失败（HTTP {}）", reply.status));
        return Err(Error::http(
            if (400..500).contains(&reply.status) { 400 } else { 502 },
            message,
        ));
    }
    if let Some(message) = action_error(&reply.text) {
        return Err(Error::http(400, message));
    }
    if !action_ok(&reply.text) {
        return Err(Error::http(502, "官网未确认短信验证码已发送，请稍后重试"));
    }
    Ok(())
}

fn submit_phone_login(
    form: &LoginForm,
    cookies: &mut BTreeMap<String, String>,
    phone: &str,
    code: &str,
) -> Result<()> {
    let reply = post_action(
        &form.action_id,
        form,
        cookies,
        phone,
        code,
        None,
        "手机号登录",
    )?;
    let has_session = cookies
        .get(SESSION_COOKIE)
        .is_some_and(|value| !value.is_empty());
    if !(200..400).contains(&reply.status) {
        let message = action_error(&reply.text)
            .unwrap_or_else(|| format!("官网手机号登录失败（HTTP {}）", reply.status));
        return Err(Error::http(
            if (400..500).contains(&reply.status) { 400 } else { 502 },
            message,
        ));
    }
    if let Some(message) = action_error(&reply.text) {
        return Err(Error::http(400, message));
    }
    if !has_session {
        if let Some(target) = reply.location.or(reply.action_redirect) {
            if let Some(message) = error_from_location(&target) {
                return Err(Error::http(400, message));
            }
        }
        return Err(Error::http(502, "官网登录未返回有效会话，请确认验证码后重试"));
    }
    Ok(())
}

struct ActionReply {
    status: u16,
    text: String,
    location: Option<String>,
    action_redirect: Option<String>,
}

#[allow(clippy::too_many_arguments)]
fn post_action(
    action_id: &str,
    form: &LoginForm,
    cookies: &mut BTreeMap<String, String>,
    phone: &str,
    code: &str,
    captcha: Option<(&str, &str)>,
    label: &str,
) -> Result<ActionReply> {
    let boundary = format!("----WebKitFormBoundary{}", random_hex(12)?);
    let body = multipart_body(form, phone, code, captcha, &boundary);
    let mut headers = json!({
        "user-agent": WEB_UA,
        "accept": "text/x-component",
        "accept-language": "zh-CN,zh;q=0.9",
        "origin": BASE,
        "referer": LOGIN_URL,
        "next-action": action_id,
        "content-type": format!("multipart/form-data; boundary={boundary}"),
        "accept-encoding": "gzip, deflate"
    });
    let cookie = cookie_header(cookies);
    if !cookie.is_empty() {
        headers["cookie"] = json!(cookie);
    }
    let response = http::open_raw_timeout("POST", LOGIN_URL, headers, Some(&body), 30_000)
        .map_err(|error| Error::http(502, format!("{label}请求失败：{}", error.message)))?;
    let status = response.status;
    let headers_value = response.headers.clone();
    let location = response
        .header_values("location")
        .first()
        .map(|value| value.to_string());
    let action_redirect = response
        .header_values("x-action-redirect")
        .first()
        .map(|value| value.to_string());
    absorb_cookies(cookies, &response);
    let bytes = api::decode(&headers_value, response.bytes(2 * 1024 * 1024).unwrap_or_default())?;
    let text = String::from_utf8_lossy(&bytes).to_string();
    Ok(ActionReply {
        status,
        text,
        location,
        action_redirect,
    })
}

fn fetch_login_page(cookies: &mut BTreeMap<String, String>) -> Result<LoginPage> {
    let mut headers = json!({
        "user-agent": WEB_UA,
        "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "accept-language": "zh-CN,zh;q=0.9",
        "accept-encoding": "gzip, deflate"
    });
    let cookie = cookie_header(cookies);
    if !cookie.is_empty() {
        headers["cookie"] = json!(cookie);
    }
    let response = http::open_raw_timeout("GET", LOGIN_URL, headers, None, 30_000)?;
    let status = response.status;
    let headers_value = response.headers.clone();
    absorb_cookies(cookies, &response);
    let bytes = api::decode(&headers_value, response.bytes(1024 * 1024).unwrap_or_default())?;
    if status != 200 {
        return Err(Error::http(502, format!("打开 Phanthy 官网登录页失败（HTTP {status}）")));
    }
    let html = String::from_utf8_lossy(&bytes).to_string();
    let form = parse_login_form(&html)?;
    Ok(LoginPage { html, form })
}

struct LoginPage {
    html: String,
    form: LoginForm,
}

fn resolve_send_action_id(html: &str, cookies: &mut BTreeMap<String, String>) -> Result<String> {
    let scripts = script_srcs(html);
    if scripts.is_empty() {
        return Err(Error::http(502, "官网登录页未找到脚本资源，暂时无法发送短信验证码"));
    }
    let runtime = |path: &str| {
        ["/polyfills-", "/webpack-", "/main-app-", "/4bd1b696-", "/1255-"]
            .iter()
            .any(|marker| path.contains(marker))
    };
    let mut ordered: Vec<String> = Vec::new();
    for path in &scripts {
        if path.contains("/app/login/page-") && !ordered.contains(path) {
            ordered.push(path.clone());
        }
    }
    for path in scripts.iter().rev() {
        if !ordered.contains(path) && !runtime(path) {
            ordered.push(path.clone());
        }
    }
    for path in scripts.iter().rev() {
        if !ordered.contains(path) {
            ordered.push(path.clone());
        }
    }
    for path in ordered {
        let url = if path.starts_with("http://") || path.starts_with("https://") {
            path
        } else if path.starts_with('/') {
            format!("{BASE}{path}")
        } else {
            continue;
        };
        if !url.starts_with(BASE) {
            continue;
        }
        let mut headers = json!({
            "user-agent": WEB_UA,
            "accept": "application/javascript,text/javascript,*/*;q=0.8",
            "accept-language": "zh-CN,zh;q=0.9",
            "referer": LOGIN_URL,
            "accept-encoding": "gzip, deflate"
        });
        let cookie = cookie_header(cookies);
        if !cookie.is_empty() {
            headers["cookie"] = json!(cookie);
        }
        let Ok(response) = http::open_raw_timeout("GET", &url, headers, None, 20_000) else {
            continue;
        };
        let status = response.status;
        let headers_value = response.headers.clone();
        absorb_cookies(cookies, &response);
        if !(200..300).contains(&status) {
            continue;
        }
        let Ok(bytes) = api::decode(&headers_value, response.bytes(2 * 1024 * 1024).unwrap_or_default())
        else {
            continue;
        };
        let text = String::from_utf8_lossy(&bytes);
        if let Some(action_id) = extract_send_action_id(&text) {
            return Ok(action_id);
        }
    }
    Err(Error::http(502, "官网登录页脚本已更新，暂时无法定位发送验证码动作，请稍后重试"))
}

fn script_srcs(html: &str) -> Vec<String> {
    let lower = html.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut out = Vec::new();
    let mut cursor = 0;
    while let Some(relative) = lower[cursor..].find("<script") {
        let start = cursor + relative;
        let Some(end_relative) = bytes[start..].iter().position(|byte| *byte == b'>') else {
            break;
        };
        let end = start + end_relative + 1;
        let tag = &html[start..end];
        if let Some(src) = attr_value(tag, "src") {
            let src = src.trim().to_string();
            if !src.is_empty() && !out.contains(&src) {
                out.push(src);
            }
        }
        cursor = end;
    }
    out
}

fn extract_send_action_id(js: &str) -> Option<String> {
    let marker = "sendPhoneLoginCodeAction";
    let index = js.find(marker)?;
    let window_start = index.saturating_sub(600);
    let window = &js[window_start..index];
    if let Some(reference) = window.rfind("createServerReference") {
        let after = &window[reference..];
        let quote = after.find(['"', '\''])?;
        let rest = &after[quote + 1..];
        let end = rest.find(['"', '\''])?;
        let candidate = &rest[..end];
        if valid_action_id(candidate) {
            return Some(candidate.to_string());
        }
    }
    let tail_start = index.saturating_sub(360);
    let tail = &js[tail_start..index];
    let bytes = tail.as_bytes();
    let mut candidates = Vec::new();
    let mut cursor = 0;
    while cursor < bytes.len() {
        let quote = bytes[cursor];
        if quote == b'"' || quote == b'\'' {
            let start = cursor + 1;
            let Some(relative_end) = bytes[start..].iter().position(|byte| *byte == quote) else {
                break;
            };
            let end = start + relative_end;
            let candidate = &tail[start..end];
            if valid_action_id(candidate) {
                candidates.push(candidate.to_string());
            }
            cursor = end + 1;
        } else {
            cursor += 1;
        }
    }
    candidates.pop()
}

fn valid_action_id(value: &str) -> bool {
    (16..=128).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

#[derive(Debug)]
struct LoginForm {
    action_id: String,
    ref_field: String,
    bound_field: String,
    arg_field: String,
    bound_value: String,
    bound_arg: String,
    action_key: String,
    next: String,
}

fn parse_login_form(html: &str) -> Result<LoginForm> {
    let lower = html.to_ascii_lowercase();
    let mut search_from = 0;
    while let Some(relative) = lower[search_from..].find("<form") {
        let start = search_from + relative;
        let Some(open_end) = lower[start..].find('>').map(|index| start + index) else {
            break;
        };
        let Some(close_rel) = lower[open_end + 1..].find("</form>") else {
            break;
        };
        let end = open_end + 1 + close_rel;
        let fragment = &html[start..end];
        let fragment_lower = &lower[start..end];
        search_from = end + "</form>".len();

        let has_phone = fragment_lower.contains("name=\"phone\"") || fragment_lower.contains("name='phone'");
        let has_code = fragment_lower.contains("name=\"code\"") || fragment_lower.contains("name='code'");
        let is_employee = fragment_lower.contains("name=\"password\"")
            || fragment_lower.contains("name=\"emaillocalpart\"");
        let is_register = fragment_lower.contains("name=\"invitecode\"");
        if !has_phone || !has_code || is_employee || is_register {
            continue;
        }
        let mut hidden = BTreeMap::new();
        let mut cursor = 0;
        while let Some(relative) = fragment_lower[cursor..].find("<input") {
            let tag_start = cursor + relative;
            let Some(tag_end_rel) = fragment_lower[tag_start..].find('>') else {
                break;
            };
            let tag_end = tag_start + tag_end_rel + 1;
            let tag = &fragment[tag_start..tag_end];
            cursor = tag_end;
            let kind = attr_value(tag, "type").unwrap_or_default();
            if !kind.eq_ignore_ascii_case("hidden") {
                continue;
            }
            let Some(name) = attr_value(tag, "name") else {
                continue;
            };
            let value = attr_value(tag, "value").unwrap_or_default();
            hidden.insert(name, value);
        }
        let Some((ref_field, suffix)) = hidden.iter().find_map(|(name, _)| {
            let suffix = name.strip_prefix("$ACTION_REF_")?;
            (!suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit()))
                .then(|| (name.clone(), suffix.to_string()))
        }) else {
            return Err(Error::http(502, "官网手机号登录表单缺少动作标识"));
        };
        let bound_field = format!("$ACTION_{suffix}:0");
        let arg_field = format!("$ACTION_{suffix}:1");
        let bound_value = hidden
            .get(&bound_field)
            .cloned()
            .ok_or_else(|| Error::http(502, "官网手机号登录表单缺少动作参数"))?;
        let bound: Value = serde_json::from_str(&bound_value)
            .map_err(|_| Error::http(502, "官网手机号登录动作参数格式异常"))?;
        let action_id = bound["id"]
            .as_str()
            .map(str::trim)
            .filter(|value| valid_action_id(value))
            .ok_or_else(|| Error::http(502, "官网手机号登录动作标识无效"))?
            .to_string();
        let bound_arg = hidden
            .get(&arg_field)
            .cloned()
            .unwrap_or_else(|| "[\"$undefined\"]".to_string());
        let action_key = hidden
            .get("$ACTION_KEY")
            .cloned()
            .filter(|value| {
                !value.is_empty() && value.len() <= 256 && !value.chars().any(char::is_control)
            })
            .ok_or_else(|| Error::http(502, "官网手机号登录表单缺少动作密钥"))?;
        let next = hidden
            .get("next")
            .cloned()
            .unwrap_or_else(|| "/account".to_string());
        if bound_value.len() > 1024
            || bound_arg.len() > 512
            || !next.starts_with('/')
            || next.len() > 256
            || next.chars().any(|ch| ch.is_control() || ch.is_whitespace())
        {
            return Err(Error::http(502, "官网手机号登录表单参数无效"));
        }
        return Ok(LoginForm {
            action_id,
            ref_field,
            bound_field,
            arg_field,
            bound_value,
            bound_arg,
            action_key,
            next,
        });
    }
    Err(Error::http(502, "官网登录页未找到手机号登录表单，可能页面结构已更新"))
}

fn multipart_body(
    form: &LoginForm,
    phone: &str,
    code: &str,
    captcha: Option<(&str, &str)>,
    boundary: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(2048);
    let mut push_field = |name: &str, value: &str| {
        out.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        out.extend_from_slice(
            format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n").as_bytes(),
        );
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    };
    push_field(&format!("_1_{}", form.ref_field), "");
    push_field(&format!("_1_{}", form.bound_field), &form.bound_value);
    push_field(&format!("_1_{}", form.arg_field), &form.bound_arg);
    push_field("_1_$ACTION_KEY", &form.action_key);
    push_field("_1_next", &form.next);
    push_field("_1_phone", phone);
    push_field("_1_code", code);
    if let Some((ticket, randstr)) = captcha {
        push_field("_1_captchaTicket", ticket);
        push_field("_1_captchaRandstr", randstr);
    }
    push_field("0", "[\"$undefined\",\"$K1\"]");
    out.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    out
}

fn action_error(text: &str) -> Option<String> {
    for line in text.lines() {
        let line = line.trim();
        let Some((prefix, rest)) = line.split_once(':') else {
            continue;
        };
        if prefix.is_empty() || !prefix.chars().all(|ch| ch.is_ascii_digit()) {
            continue;
        }
        let Ok(value) = serde_json::from_str::<Value>(rest.trim()) else {
            continue;
        };
        if let Some(message) = value["error"]
            .as_str()
            .map(str::trim)
            .filter(|message| !message.is_empty())
        {
            return Some(truncate(message, 300));
        }
        if let Some(message) = value["error"]["message"]
            .as_str()
            .map(str::trim)
            .filter(|message| !message.is_empty())
        {
            return Some(truncate(message, 300));
        }
    }
    serde_json::from_str::<Value>(text).ok().and_then(|value| {
        value["error"]
            .as_str()
            .map(str::trim)
            .filter(|message| !message.is_empty())
            .map(|message| truncate(message, 300))
    })
}

fn action_ok(text: &str) -> bool {
    for line in text.lines() {
        let line = line.trim();
        let Some((prefix, rest)) = line.split_once(':') else {
            continue;
        };
        if prefix.is_empty() || !prefix.chars().all(|ch| ch.is_ascii_digit()) {
            continue;
        }
        let Ok(value) = serde_json::from_str::<Value>(rest.trim()) else {
            continue;
        };
        if value["ok"].as_bool() == Some(true) || value["ok"].as_i64() == Some(1) {
            return true;
        }
    }
    serde_json::from_str::<Value>(text)
        .ok()
        .is_some_and(|value| value["ok"].as_bool() == Some(true) || value["ok"].as_i64() == Some(1))
}

fn error_from_location(location: &str) -> Option<String> {
    for key in ["error_description=", "error=", "message="] {
        if let Some(index) = location.find(key) {
            let rest = &location[index + key.len()..];
            let end = rest.find(['&', '#']).unwrap_or(rest.len());
            let message = percent_decode(&rest[..end]);
            let message = message.trim();
            if !message.is_empty() {
                return Some(truncate(message, 300));
            }
        }
    }
    None
}

fn truncate(value: &str, max: usize) -> String {
    value.chars().take(max).collect()
}

fn tag_attr(tag: &str, name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    for quote in ['"', '\''] {
        let needle = format!("{name}={quote}");
        let mut from = 0;
        while let Some(relative) = lower[from..].find(&needle) {
            let index = from + relative;
            let boundary_ok = index == 0
                || matches!(lower.as_bytes()[index - 1], b' ' | b'\t' | b'\r' | b'\n' | b'<');
            if boundary_ok {
                let start = index + needle.len();
                let end = tag[start..].find(quote)? + start;
                return Some(html_decode(&tag[start..end]));
            }
            from = index + needle.len();
        }
    }
    None
}

fn attr_value(tag: &str, name: &str) -> Option<String> {
    tag_attr(tag, name)
}

fn html_decode(value: &str) -> String {
    value
        .replace("&quot;", "\"")
        .replace("&#34;", "\"")
        .replace("&#x22;", "\"")
        .replace("&#x27;", "'")
        .replace("&#39;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

fn cookies_to_value(cookies: &BTreeMap<String, String>) -> Value {
    let mut object = serde_json::Map::new();
    for (name, value) in cookies {
        if valid_cookie_name(name) && valid_cookie_value(value) {
            object.insert(name.clone(), Value::String(value.clone()));
        }
    }
    Value::Object(object)
}

fn cookies_from(value: &Value) -> BTreeMap<String, String> {
    let mut cookies = BTreeMap::new();
    if let Some(object) = value.as_object() {
        for (name, value) in object {
            if cookies.len() >= 64 {
                break;
            }
            let Some(value) = value.as_str() else {
                continue;
            };
            if !valid_cookie_name(name) || !valid_cookie_value(value) {
                continue;
            }
            cookies.insert(name.clone(), value.to_string());
        }
    }
    cookies
}

fn valid_cookie_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

fn valid_cookie_value(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 8192
        && !value
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b';')
}

fn cookie_header(cookies: &BTreeMap<String, String>) -> String {
    let mut out = String::new();
    for (name, value) in cookies {
        let piece = format!("{name}={value}");
        if !out.is_empty() {
            out.push_str("; ");
        }
        out.push_str(&piece);
        if out.len() > 8192 {
            break;
        }
    }
    out
}

fn absorb_cookies(cookies: &mut BTreeMap<String, String>, response: &http::Response) {
    for header in response.header_values("set-cookie") {
        for piece in split_set_cookie_header(header) {
            let first = piece.split(';').next().unwrap_or("").trim();
            let Some((name, value)) = first.split_once('=') else {
                continue;
            };
            let name = name.trim();
            let value = value.trim();
            if !valid_cookie_name(name) {
                continue;
            }
            if value.is_empty() {
                cookies.remove(name);
            } else if valid_cookie_value(value) && cookies.len() < 64 {
                cookies.insert(name.to_string(), value.to_string());
            }
        }
    }
}

fn split_set_cookie_header(header: &str) -> Vec<&str> {
    let bytes = header.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0;
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b',' {
            let mut cursor = index + 1;
            while cursor < bytes.len() && bytes[cursor] == b' ' {
                cursor += 1;
            }
            let name_start = cursor;
            while cursor < bytes.len()
                && (bytes[cursor].is_ascii_alphanumeric() || matches!(bytes[cursor], b'_' | b'-' | b'.'))
            {
                cursor += 1;
            }
            if cursor > name_start && cursor < bytes.len() && bytes[cursor] == b'=' {
                parts.push(&header[start..index]);
                start = name_start;
                index = cursor + 1;
                continue;
            }
        }
        index += 1;
    }
    parts.push(&header[start..]);
    parts
}

fn fetch_oauth_code(
    cookies: &mut BTreeMap<String, String>,
    challenge: &str,
    state: &str,
) -> Result<String> {
    let mut current = format!(
        "{BASE}/oauth/authorize?code=true&client_id={}&response_type=code&redirect_uri={}&scope={}&code_challenge={}&code_challenge_method=S256&state={}",
        form_encode(CLIENT_ID),
        form_encode(CALLBACK),
        form_encode(SCOPE),
        form_encode(challenge),
        form_encode(state)
    );
    for _ in 0..6 {
        if !current.starts_with(BASE) {
            return Err(Error::http(502, "官网授权发生跨域跳转，已停止跟随"));
        }
        let mut headers = json!({
            "user-agent": WEB_UA,
            "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "accept-language": "zh-CN,zh;q=0.9",
            "referer": LOGIN_URL,
            "accept-encoding": "gzip, deflate"
        });
        let cookie = cookie_header(cookies);
        if !cookie.is_empty() {
            headers["cookie"] = json!(cookie);
        }
        let response = http::open_raw_timeout("GET", &current, headers, None, 30_000)?;
        let status = response.status;
        let headers_value = response.headers.clone();
        let location = response.header_values("location").first().map(|value| value.to_string());
        absorb_cookies(cookies, &response);
        if (300..400).contains(&status) {
            let Some(target) = location else {
                return Err(Error::http(502, "官网授权跳转缺少地址"));
            };
            if let Some(code) = code_in_location(&target) {
                if let Some(returned) = state_in_location(&target) {
                    if returned != state {
                        return Err(Error::http(502, "官网授权 state 不匹配，请重新登录"));
                    }
                }
                return Ok(code);
            }
            let next = resolve_location(&current, &target);
            if next.starts_with(&format!("{BASE}/login")) || next == format!("{BASE}/login") {
                return Err(Error::http(400, "官网登录会话未生效，请重新发起手机号登录"));
            }
            if !next.starts_with(BASE) {
                return Err(Error::http(502, "官网授权发生跨域跳转，已停止跟随"));
            }
            current = next;
            continue;
        }
        let bytes = api::decode(&headers_value, response.bytes(1024 * 1024).unwrap_or_default())?;
        if (200..300).contains(&status) {
            let text = String::from_utf8_lossy(&bytes);
            if let Some(code) = code_in_success_text(&text) {
                return Ok(code);
            }
            return Err(Error::http(502, "官网未自动返回 OAuth 授权码"));
        }
        return Err(Error::http(502, format!("官网 OAuth 授权失败（HTTP {status}）")));
    }
    Err(Error::http(502, "官网授权跳转次数过多"))
}

fn resolve_location(current: &str, location: &str) -> String {
    let target = location.trim();
    if target.starts_with("https://") || target.starts_with("http://") {
        return target.to_string();
    }
    if target.starts_with('/') {
        return format!("{BASE}{target}");
    }
    let base_path = current.split(['?', '#']).next().unwrap_or(current);
    let directory = base_path.rsplit_once('/').map(|(dir, _)| dir).unwrap_or(BASE);
    format!("{directory}/{target}")
}

fn code_in_location(location: &str) -> Option<String> {
    let index = location.find("code=")?;
    let rest = &location[index + 5..];
    let end = rest
        .find(|ch: char| matches!(ch, '&' | '#' | '"' | '\'' | '\\') || ch.is_whitespace())
        .unwrap_or(rest.len());
    let code = percent_decode(&rest[..end]);
    (!code.is_empty() && code.len() <= 4096).then_some(code)
}

fn state_in_location(location: &str) -> Option<String> {
    let index = location.find("state=")?;
    let rest = &location[index + 6..];
    let end = rest
        .find(|ch: char| matches!(ch, '&' | '#' | '"' | '\'' | '\\') || ch.is_whitespace())
        .unwrap_or(rest.len());
    let state = percent_decode(&rest[..end]);
    (!state.is_empty() && state.len() <= 512).then_some(state)
}

fn code_in_success_text(text: &str) -> Option<String> {
    if let Some(index) = text.find("/oauth/code/success?") {
        let slice = &text[index..];
        let end = slice
            .find(|ch: char| matches!(ch, '"' | '\'' | '<' | '>' | '\\') || ch.is_whitespace())
            .unwrap_or(slice.len());
        if let Some(code) = code_in_location(&slice[..end]) {
            return Some(code);
        }
    }
    if let Some(index) = text.find("\"code\":\"") {
        let rest = &text[index + 8..];
        let end = rest.find('"').unwrap_or(rest.len());
        let code = rest[..end].replace("\\/", "/");
        if !code.is_empty() && code.len() <= 4096 && !code.chars().any(char::is_control) {
            return Some(code);
        }
    }
    None
}