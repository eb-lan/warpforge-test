mod backend;
mod fonts;
mod i18n;
#[cfg(test)]
mod tests;

use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, atomic::{AtomicBool, Ordering}};
use std::net::{IpAddr, SocketAddr};

use backend::{
    call_api, Account, EndpointResult, EnvInfo, Obfuscation, ProviderInfo, RenderOptions,
    ServiceResult, SmokeResponse,
};
use eframe::egui;
use i18n::{tr, Lang};
use serde::Serialize;

#[derive(Clone, Copy, PartialEq, Eq)]
enum RightTab {
    Endpoints,
    Dns,
    Smoke,
    Preview,
}

enum TaskResult {
    Env(Result<EnvInfo, String>),
    Register(Result<Account, String>),
    AccountReady(Account),
    Preset(Result<Obfuscation, String>, bool),
    SaveProviders(Result<(Vec<ProviderInfo>, String), String>),
    Endpoints(Result<Vec<EndpointResult>, String>),
    Dns(Result<Vec<ServiceResult>, String>),
    Smoke(Result<SmokeResponse, String>),
    Render(Result<(String, bool), String>),
}

struct WarpForgeApp {
    rx: Receiver<TaskResult>,
    tx: mpsc::Sender<TaskResult>,
    lang: Lang,
    busy: Option<String>,
    cancel: Arc<AtomicBool>,
    env_pending: bool,
    status: String,
    is_error: bool,

    // Environment
    active_vpn: Vec<String>,
    can_bypass_mark: bool,
    providers: Vec<ProviderInfo>,

    // WARP Account & Global
    account: Option<Account>,
    account_path: String,
    fresh_reg: bool,
    proxy_url: String,
    use_bypass_mark: bool,
    bypass_mark: String,

    // Config & Obfuscation Settings
    obf: Obfuscation,
    i1_input: String,
    endpoint: String,
    dns_input: String,
    selected_service: String,
    new_dns_label: String,
    new_dns_target: String,
    new_dns_standard: bool,
    mtu: i32,
    keepalive_enabled: bool,
    keepalive_sec: i32,
    ipv6: bool,
    allowed_ips: String,
    out_path: String,

    // Scan Tuning
    sample_per_pool: i32,
    workers: i32,
    all_ports: bool,
    dns_probes: i32,
    compare_direct: bool,

    // Results
    tab: RightTab,
    endpoints: Vec<EndpointResult>,
    services: Vec<ServiceResult>,
    smoke: Option<SmokeResponse>,
    conf_preview: String,
    preview_edited: bool,
}

impl WarpForgeApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        fonts::install_cyrillic_fonts(&cc.egui_ctx);
        let mut app = Self::initial();
        // Only local environment and presets; never scan on startup.
        app.spawn_env(cc.egui_ctx.clone());
        app.spawn_preset(
            cc.egui_ctx.clone(), "2.0".into(), "quic".into(), String::new(), false, false,
        );
        app
    }

    fn initial() -> Self {
        let (tx, rx) = mpsc::channel();
        let lang = Lang::detect();

        Self {
            rx,
            tx,
            lang,
            busy: None,
            cancel: Arc::new(AtomicBool::new(false)),
            env_pending: true,
            status: tr(
                lang,
                "Готов. Настройте параметры, при необходимости просканируйте эндпоинты/DNS и сгенерируйте конфиг.",
                "Ready. Adjust settings, optionally scan endpoints/DNS, and generate your config.",
            )
            .into(),
            is_error: false,
            active_vpn: Vec::new(),
            can_bypass_mark: false,
            providers: Vec::new(),
            account: None,
            account_path: "warp-account.json".into(),
            fresh_reg: false,
            proxy_url: String::new(),
            use_bypass_mark: false,
            bypass_mark: "0xca6c".into(),
            obf: Obfuscation::default(),
            i1_input: String::new(),
            endpoint: String::new(),
            dns_input: "1.1.1.1, 1.0.0.1".into(),
            selected_service: "all".into(),
            new_dns_label: String::new(),
            new_dns_target: String::new(),
            new_dns_standard: false,
            mtu: 1280,
            keepalive_enabled: true,
            keepalive_sec: 25,
            ipv6: false,
            allowed_ips: String::new(),
            out_path: "awg-warp.conf".into(),
            sample_per_pool: 4,
            workers: 16,
            all_ports: false,
            dns_probes: 3,
            compare_direct: false,
            tab: RightTab::Endpoints,
            endpoints: Vec::new(),
            services: Vec::new(),
            smoke: None,
            conf_preview: String::new(),
            preview_edited: false,
        }
    }

    fn t(&self, ru: &'static str, en: &'static str) -> &'static str {
        tr(self.lang, ru, en)
    }

    fn effective_bypass_mark(&self) -> String {
        if self.use_bypass_mark {
            self.bypass_mark.trim().to_string()
        } else {
            String::new()
        }
    }

    fn parsed_dns(&self) -> Vec<String> {
        self.dns_input
            .split(|c: char| c == ',' || c == ';' || c.is_whitespace())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    }

    fn render_options(&self) -> RenderOptions {
        RenderOptions {
            endpoint: self.endpoint.trim().to_string(),
            dns: self.parsed_dns(),
            ipv6: self.ipv6,
            mtu: self.mtu,
            keepalive: if self.keepalive_enabled {
                self.keepalive_sec.max(1)
            } else {
                0
            },
            allowed_ips: self.allowed_ips.trim().to_string(),
        }
    }

    fn spawn_task<F>(&mut self, ctx: egui::Context, label: &str, f: F)
    where
        F: FnOnce(&AtomicBool) -> TaskResult + Send + 'static,
    {
        if self.busy.is_some() {
            return;
        }
        self.cancel = Arc::new(AtomicBool::new(false));
        let cancel = self.cancel.clone();
        self.busy = Some(label.to_string());
        self.is_error = false;
        let tx = self.tx.clone();
        std::thread::spawn(move || {
            let res = f(&cancel);
            let _ = tx.send(res);
            ctx.request_repaint();
        });
    }

    fn spawn_env(&self, ctx: egui::Context) {
        let tx = self.tx.clone();
        let lang_code = self.lang.code().to_string();
        std::thread::spawn(move || {
            let res = call_api::<(), EnvInfo>(&AtomicBool::new(false), "env", &lang_code, None);
            let _ = tx.send(TaskResult::Env(res));
            ctx.request_repaint();
        });
    }

    fn spawn_preset(
        &mut self,
        ctx: egui::Context,
        version: String,
        i1_profile: String,
        i1_input: String,
        randomize_awg30: bool,
        i1_only: bool,
    ) {
        #[derive(Serialize)]
        struct Req {
            version: String,
            i1_profile: String,
            i1_input: String,
            randomize_awg30: bool,
        }
        let lang_code = self.lang.code().to_string();
        let label = self.t("Загрузка пресета...", "Loading preset...");
        self.spawn_task(ctx, label, move |cancel| {
            let res = call_api(
                cancel,
                "preset",
                &lang_code,
                Some(&Req {
                    version,
                    i1_profile,
                    i1_input,
                    randomize_awg30,
                }),
            );
            TaskResult::Preset(res, i1_only)
        });
    }

    fn spawn_save_providers(&mut self, ctx: egui::Context, providers: Vec<ProviderInfo>, selected: String) {
        #[derive(Serialize)]
        struct Req {
            path: String,
            providers: Vec<ProviderInfo>,
        }
        #[derive(serde::Deserialize)]
        struct Resp {
            saved: usize,
        }
        if providers.is_empty() {
            self.fail("Оставьте хотя бы один DNS-сервис.", "Keep at least one DNS service.");
            return;
        }
        let lang_code = self.lang.code().to_string();
        let label = self.t("Сохранение dns-providers.json...", "Saving dns-providers.json...");
        self.spawn_task(ctx, label, move |cancel| {
            let request = Req { path: "dns-providers.json".into(), providers };
            let res: Result<Resp, String> = call_api(
                cancel,
                "save-providers",
                &lang_code,
                Some(&request),
            );
            TaskResult::SaveProviders(res.and_then(|r| {
                if r.saved == request.providers.len() {
                    Ok((request.providers, selected))
                } else {
                    Err("Incomplete DNS list".into())
                }
            }))
        });
    }

    fn spawn_account_task<F>(&mut self, ctx: egui::Context, label: &str, reuse: bool, action: F)
    where
        F: FnOnce(&AtomicBool, Account) -> TaskResult + Send + 'static,
    {
        #[derive(Serialize)]
        struct RegReq {
            account_path: String,
            fresh: bool,
            reuse: bool,
            proxy: String,
            bypass_mark: String,
        }
        let request = RegReq {
            account_path: self.account_path.trim().into(),
            fresh: self.fresh_reg,
            reuse,
            proxy: self.proxy_url.clone(),
            bypass_mark: self.effective_bypass_mark(),
        };
        let lang = self.lang;
        let tx = self.tx.clone();
        let cached = self.account.clone().filter(|_| reuse && !request.fresh);
        self.spawn_task(ctx, label, move |cancel| {
            let account = if let Some(account) = cached {
                account
            } else {
                match call_api::<_, Account>(cancel, "register", lang.code(), Some(&request)) {
                    Ok(account) => {
                        // Keep the key even when the subsequent scan or render fails.
                        if reuse {
                            let _ = tx.send(TaskResult::AccountReady(account.clone()));
                        }
                        account
                    }
                    Err(e) => return TaskResult::Register(Err(e)),
                }
            };
            action(cancel, account)
        });
    }

    fn fail(&mut self, ru: &'static str, en: &'static str) -> bool {
        self.status = self.t(ru, en).into();
        self.is_error = true;
        false
    }

    fn valid_endpoint(&mut self) -> bool {
        self.endpoint.trim().parse::<SocketAddr>().is_ok_and(|addr| addr.port() != 0)
            || self.fail("Укажите Endpoint в формате IP:порт или [IPv6]:порт.",
                         "Enter an endpoint as IP:port or [IPv6]:port.")
    }

    fn valid_dns(&mut self) -> bool {
        let dns = self.parsed_dns();
        (!dns.is_empty() && dns.iter().all(|ip| ip.parse::<IpAddr>().is_ok()))
            || self.fail("DNS: укажите корректные IP-адреса.", "DNS: enter valid IP addresses.")
    }

    fn valid_awg(&mut self) -> bool {
        let o = &self.obf;
        if o.jmin > o.jmax {
            return self.fail("Jmin не может превышать Jmax.", "Jmin must not exceed Jmax.");
        }
        if o.awg31 != (o.version == "3.1")
            || o.awg30 != matches!(o.version.as_str(), "3.0" | "3.1")
            || (o.version == "1.5" && (o.emit_s3_s4 || o.s3 != 0 || o.s4 != 0))
        {
            return self.fail("Параметры не соответствуют версии AWG.", "Settings do not match the AWG version.");
        }
        if o.i1.trim().contains(['\r', '\n']) || o.i2.trim().contains(['\r', '\n']) {
            return self.fail("I1 и I2 должны занимать по одной строке.", "I1 and I2 must each fit on one line.");
        }
        true
    }

    fn invalidate_config(&mut self) {
        self.conf_preview.clear();
        self.preview_edited = false;
        self.smoke = None;
    }

    fn clear_scans(&mut self) {
        self.endpoints.clear();
        self.services.clear();
        self.invalidate_config();
    }

    fn forget_account(&mut self) {
        self.account = None;
        self.clear_scans();
    }

    fn spawn_register(&mut self, ctx: egui::Context) {
        self.forget_account();
        let label = self.t("Регистрация WARP...", "Registering WARP...");
        self.spawn_account_task(ctx, label, false, |_, acct| TaskResult::Register(Ok(acct)));
    }

    fn spawn_scan_endpoints(&mut self, ctx: egui::Context) {
        if !self.valid_awg() {
            return;
        }
        #[derive(Serialize)]
        struct Req {
            account: Account,
            obfuscation: Obfuscation,
            sample: i32,
            workers: i32,
            all_ports: bool,
            bypass_mark: String,
        }
        #[derive(serde::Deserialize)]
        struct Resp {
            #[serde(default, deserialize_with = "backend::de_null_default")]
            endpoints: Vec<EndpointResult>,
        }

        self.endpoints.clear();
        let mark = self.effective_bypass_mark();
        let obf = self.obf.clone();
        let sample = self.sample_per_pool;
        let workers = self.workers;
        let all_ports = self.all_ports;
        let lang_code = self.lang.code().to_string();
        self.tab = RightTab::Endpoints;

        let label = self.t("Сканирование WARP эндпоинтов...", "Scanning WARP endpoints...");
        self.spawn_account_task(ctx, label, true, move |cancel, acct| {
            let res: Result<Resp, String> = call_api(
                cancel,
                "scan-endpoints",
                &lang_code,
                Some(&Req {
                    account: acct,
                    obfuscation: obf,
                    sample,
                    workers,
                    all_ports,
                    bypass_mark: mark,
                }),
            );
            TaskResult::Endpoints(res.map(|r| r.endpoints))
        });
    }

    fn spawn_scan_dns(&mut self, ctx: egui::Context) {
        #[derive(Serialize)]
        struct Req {
            account: Account,
            obfuscation: Obfuscation,
            endpoint: String,
            service_keys: Vec<String>,
            providers: Vec<ProviderInfo>,
            probes: i32,
            compare_direct: bool,
            bypass_mark: String,
        }
        #[derive(serde::Deserialize)]
        struct Resp {
            #[serde(default, deserialize_with = "backend::de_null_default")]
            services: Vec<ServiceResult>,
        }

        if !self.valid_endpoint() || !self.valid_awg() {
            return;
        }
        self.services.clear();
        let mark = self.effective_bypass_mark();
        let obf = self.obf.clone();
        let endpoint = self.endpoint.trim().to_string();
        let service_key = self.selected_service.clone();
        let providers = self.providers.clone();
        let probes = self.dns_probes;
        let compare_direct = self.compare_direct;
        let lang_code = self.lang.code().to_string();
        self.tab = RightTab::Dns;

        let label = self.t("Проверка DNS-сеток...", "Checking DNS service grids...");
        self.spawn_account_task(ctx, label, true, move |cancel, acct| {
            let keys = if service_key == "all" {
                vec![]
            } else {
                vec![service_key]
            };
            let res: Result<Resp, String> = call_api(
                cancel,
                "scan-dns",
                &lang_code,
                Some(&Req {
                    account: acct,
                    obfuscation: obf,
                    endpoint,
                    service_keys: keys,
                    providers,
                    probes,
                    compare_direct,
                    bypass_mark: mark,
                }),
            );
            TaskResult::Dns(res.map(|r| r.services))
        });
    }

    fn spawn_smoke(&mut self, ctx: egui::Context) {
        if !self.valid_endpoint() || !self.valid_dns() || !self.valid_awg() {
            return;
        }
        #[derive(Serialize)]
        struct Req {
            account: Account,
            obfuscation: Obfuscation,
            endpoint: String,
            dns: Vec<String>,
            mtu: i32,
            bypass_mark: String,
        }

        self.smoke = None;
        let mark = self.effective_bypass_mark();
        let obf = self.obf.clone();
        let endpoint = self.endpoint.trim().to_string();
        let dns = self.parsed_dns();
        let mtu = self.mtu;
        let lang_code = self.lang.code().to_string();
        self.tab = RightTab::Smoke;

        let label = self.t("Smoke Test в памяти (netstack)...", "Running in-memory smoke test...");
        self.spawn_account_task(ctx, label, true, move |cancel, acct| {
            TaskResult::Smoke(call_api(
                cancel,
                "smoke",
                &lang_code,
                Some(&Req {
                    account: acct,
                    obfuscation: obf,
                    endpoint,
                    dns,
                    mtu,
                    bypass_mark: mark,
                }),
            ))
        });
    }

    fn spawn_render(&mut self, ctx: egui::Context, save_to_disk: bool) {
        #[derive(Serialize)]
        struct Req {
            account: Account,
            obfuscation: Obfuscation,
            options: RenderOptions,
            out_path: String,
        }
        #[derive(serde::Deserialize)]
        struct Resp {
            conf: String,
        }

        if !self.valid_endpoint() || !self.valid_dns() || !self.valid_awg() {
            return;
        }
        if self.ipv6 && self.mtu < 1280 {
            self.fail("Для IPv6 нужен MTU не менее 1280.", "IPv6 requires MTU of at least 1280.");
            return;
        }
        if !self.allowed_ips.trim().is_empty() && !self.allowed_ips.split(',').all(valid_route) {
            self.fail("AllowedIPs: укажите сети в формате CIDR через запятую.",
                      "AllowedIPs: enter comma-separated CIDR networks.");
            return;
        }
        let obf = self.obf.clone();
        let options = self.render_options();
        let out_path = if save_to_disk {
            self.out_path.trim().to_string()
        } else {
            String::new()
        };
        if save_to_disk && out_path.is_empty() {
            self.fail("Укажите путь к файлу.", "Enter an output path.");
            return;
        }
        if save_to_disk && out_path == self.account_path.trim() {
            self.fail("Конфиг не должен перезаписывать аккаунт.", "Choose a file other than the account file.");
            return;
        }
        if save_to_disk && self.preview_edited {
            if self.conf_preview.trim().is_empty() {
                self.fail("Предпросмотр пуст.", "The preview is empty.");
                return;
            }
            let text = self.conf_preview.clone();
            let label = self.t("Сохранение конфига...", "Saving configuration...");
            self.spawn_task(ctx, label, move |_| {
                TaskResult::Render(save_preview(&out_path, &text).map(|_| (text, true)))
            });
            return;
        }
        let lang_code = self.lang.code().to_string();
        self.tab = RightTab::Preview;

        let label = self.t("Генерация конфига...", "Generating config...");
        self.spawn_account_task(ctx, label, true, move |cancel, acct| {
            if options.ipv6 && acct.ipv6.is_empty() {
                return TaskResult::Render(Err("WARP: IPv6 unavailable".into()));
            }
            let res: Result<Resp, String> = call_api(
                cancel,
                "render",
                &lang_code,
                Some(&Req {
                    account: acct,
                    obfuscation: obf,
                    options,
                    out_path,
                }),
            );
            TaskResult::Render(res.map(|r| (r.conf, save_to_disk)))
        });
    }

    fn poll_results(&mut self) {
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                TaskResult::Env(Ok(info)) => {
                    self.env_pending = false;
                    self.active_vpn = info.active_vpn;
                    self.can_bypass_mark = info.can_bypass_mark;
                    self.providers = info.providers;
                    if !self.active_vpn.is_empty() && self.can_bypass_mark {
                        self.use_bypass_mark = true;
                    }
                }
                TaskResult::Env(Err(e)) => {
                    self.env_pending = false;
                    self.is_error = true;
                    self.status = format!(
                        "{}: {e}",
                        self.t("Не удалось загрузить окружение", "Failed to load environment")
                    );
                }
                TaskResult::AccountReady(acct) => {
                    self.account = Some(acct);
                    self.fresh_reg = false;
                }
                TaskResult::Register(Ok(acct)) => {
                    self.fresh_reg = false;
                    self.busy = None;
                    self.is_error = false;
                    self.status = format!(
                        "{}: {} ({})",
                        self.t("WARP аккаунт готов", "WARP account ready"),
                        acct.ipv4,
                        acct.id
                    );
                    self.account = Some(acct);
                }
                TaskResult::Register(Err(e)) => {
                    self.busy = None;
                    self.is_error = true;
                    self.status = format!(
                        "{}: {e}",
                        self.t("Ошибка регистрации", "Registration error")
                    );
                }
                TaskResult::Preset(Ok(new_obf), i1_only) => {
                    self.busy = None;
                    let keep_env_err = self.is_error
                        && !i1_only
                        && self.status.starts_with(self.t(
                            "Не удалось загрузить окружение",
                            "Failed to load environment",
                        ));
                    if !keep_env_err {
                        self.is_error = false;
                    }
                    self.clear_scans();
                    if i1_only {
                        self.obf.profile = new_obf.profile;
                        self.obf.i1 = new_obf.i1;
                        self.obf.i2 = new_obf.i2;
                        if !keep_env_err {
                            self.status = format!(
                                "{} ({})",
                                self.t("Сгенерирован I1", "Generated I1"),
                                self.obf.profile
                            );
                        }
                    } else {
                        self.obf = new_obf;
                        if !keep_env_err {
                            self.status = format!(
                                "{} AWG {} (profile={})",
                                self.t("Применён пресет", "Applied preset"),
                                self.obf.version,
                                self.obf.profile
                            );
                        }
                    }
                }
                TaskResult::Preset(Err(e), _) => {
                    self.busy = None;
                    self.is_error = true;
                    self.status = format!(
                        "{}: {e}",
                        self.t("Ошибка генерации I1", "I1 generation error")
                    );
                }
                TaskResult::SaveProviders(Ok((providers, selected))) => {
                    let n = providers.len();
                    if n > self.providers.len() {
                        self.new_dns_label.clear();
                        self.new_dns_target.clear();
                    }
                    self.providers = providers;
                    self.selected_service = selected;
                    self.services.clear();
                    self.busy = None;
                    self.is_error = false;
                    self.status = format!(
                        "{}: {n}",
                        self.t(
                            "Сохранено DNS-сервисов в dns-providers.json",
                            "Saved DNS services to dns-providers.json"
                        )
                    );
                }
                TaskResult::SaveProviders(Err(e)) => {
                    self.busy = None;
                    self.is_error = true;
                    self.status = format!(
                        "{}: {e}",
                        self.t("Ошибка сохранения dns-providers.json", "Failed to save dns-providers.json")
                    );
                }
                TaskResult::Endpoints(Ok(list)) => {
                    self.busy = None;
                    self.is_error = false;
                    self.status = format!(
                        "{}: {}",
                        self.t("Найдено рабочих эндпоинтов", "Working endpoints found"),
                        list.len()
                    );
                    if self.endpoint.is_empty() {
                        if let Some(first) = list.first() {
                            self.services.clear();
                            self.invalidate_config();
                            self.endpoint = first.endpoint.clone();
                        }
                    }
                    self.endpoints = list;
                }
                TaskResult::Endpoints(Err(e)) => {
                    self.busy = None;
                    self.is_error = true;
                    self.status = format!(
                        "{}: {e}",
                        self.t("Ошибка скана эндпоинтов", "Endpoint scan error")
                    );
                }
                TaskResult::Dns(Ok(list)) => {
                    self.busy = None;
                    self.is_error = false;
                    self.status = format!(
                        "{}: {}",
                        self.t("Проверено DNS-сервисов", "DNS services checked"),
                        list.len()
                    );
                    if list.len() == 1 && !list[0].healthy_ips.is_empty() {
                        self.invalidate_config();
                        self.dns_input = list[0].healthy_ips.join(", ");
                    }
                    self.services = list;
                }
                TaskResult::Dns(Err(e)) => {
                    self.busy = None;
                    self.is_error = true;
                    self.status = format!("{}: {e}", self.t("Ошибка скана DNS", "DNS scan error"));
                }
                TaskResult::Smoke(Ok(resp)) => {
                    self.busy = None;
                    self.is_error = false;
                    self.status = format!(
                        "{}: {} ({}, {})",
                        self.t("Smoke Test завершён", "Smoke test finished"),
                        resp.meta.colo,
                        resp.meta.loc,
                        resp.meta.exit_ip
                    );
                    self.smoke = Some(resp);
                }
                TaskResult::Smoke(Err(e)) => {
                    self.busy = None;
                    self.is_error = true;
                    self.status = format!("{}: {e}", self.t("Smoke Test ошибка", "Smoke test error"));
                }
                TaskResult::Render(Ok((conf, saved))) => {
                    self.busy = None;
                    self.is_error = false;
                    if !saved {
                        self.preview_edited = false;
                    }
                    self.conf_preview = conf;
                    if saved {
                        self.status = format!(
                            "{} {}",
                            self.t("Конфиг сохранён в", "Config saved to"),
                            self.out_path.trim()
                        );
                    } else {
                        self.status = self
                            .t("Предпросмотр конфига обновлён", "Config preview updated")
                            .into();
                    }
                }
                TaskResult::Render(Err(e)) => {
                    self.busy = None;
                    self.is_error = true;
                    self.status = format!(
                        "{}: {e}",
                        self.t("Ошибка генерации конфига", "Config generation error")
                    );
                }
            }
        }
    }

    fn switch_lang(&mut self, ctx: &egui::Context, target: Lang) {
        if self.lang == target {
            return;
        }
        self.lang = target;
        self.is_error = false;
        let title = tr(
            target,
            "warpforge — Генератор конфигов AmneziaWG WARP",
            "warpforge — AmneziaWG WARP Config Generator",
        );
        ctx.send_viewport_cmd(egui::ViewportCommand::Title(title.to_string()));
        self.status = tr(
            target,
            "Язык переключён на русский.",
            "Language switched to English.",
        )
        .into();
    }

    fn draw_top_bar(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let lang = self.lang;
        egui::Panel::top("top_bar").show(ui, |ui| {
            if self.busy.is_some() || self.env_pending {
                ui.disable();
            }
            ui.horizontal_wrapped(|ui| {
                ui.heading("warpforge GUI");
                ui.separator();

                ui.label(tr(lang, "Тип конфига:", "Config type:"));
                for ver in ["1.5", "2.0", "3.0", "3.1"] {
                    let selected = self.obf.version == ver;
                    let tip = match ver {
                        "1.5" => tr(lang, "AmneziaWG 1.0+ (максимальная совместимость, без S3/S4)", "AmneziaWG 1.0+ (max compatibility, no S3/S4)"),
                        "2.0" => tr(lang, "AmneziaWG 2.0+ (S1..S4 + QUIC I1)", "AmneziaWG 2.0+ (S1..S4 + QUIC I1)"),
                        "3.0" => tr(lang, "AmneziaWG 3.0+ (ContentPaddingAddition и тайминги)", "AmneziaWG 3.0+ (ContentPaddingAddition & timings)"),
                        _ => tr(lang, "AmneziaWG 3.1+ (RandomTrailers + DisableCookies)", "AmneziaWG 3.1+ (RandomTrailers + DisableCookies)"),
                    };
                    if ui
                        .selectable_label(selected, format!("WARP {ver}"))
                        .on_hover_text(tip)
                        .clicked()
                        && !selected
                    {
                        // Keep the current version and its hint until the preset succeeds.
                        let prof = if ver == "3.0" || ver == "3.1" {
                            "sip"
                        } else {
                            "quic"
                        };
                        self.spawn_preset(
                            ctx.clone(),
                            ver.to_string(),
                            prof.to_string(),
                            self.i1_input.clone(),
                            ver == "3.0" || ver == "3.1",
                            false,
                        );
                    }
                }

                ui.separator();
                let is_busy = self.busy.is_some();
                if ui
                    .add_enabled(
                        !is_busy,
                        egui::Button::new(tr(lang, "Предпросмотр .conf", "Preview .conf")),
                    )
                    .clicked()
                {
                    self.spawn_render(ctx.clone(), false);
                }
                if ui
                    .add_enabled(
                        !is_busy,
                        egui::Button::new(tr(lang, "Сохранить .conf", "Save .conf")),
                    )
                    .clicked()
                {
                    self.spawn_render(ctx.clone(), true);
                }
                if !self.conf_preview.is_empty()
                    && ui.button(tr(lang, "Копировать", "Copy")).clicked()
                {
                    ctx.copy_text(self.conf_preview.clone());
                    self.is_error = false;
                    self.status = tr(
                        lang,
                        "Конфиг скопирован в буфер обмена.",
                        "Config copied to clipboard.",
                    )
                    .into();
                }

                ui.separator();
                if ui.selectable_label(lang == Lang::Ru, "RU").clicked() {
                    self.switch_lang(&ctx, Lang::Ru);
                }
                if ui.selectable_label(lang == Lang::En, "EN").clicked() {
                    self.switch_lang(&ctx, Lang::En);
                }
            });

            let compat_hint = match self.obf.version.as_str() {
                "1.5" => tr(
                    lang,
                    "Режим WARP 1.5 -> нужен клиент AmneziaWG 1.0+ (не обычный WireGuard)",
                    "Mode WARP 1.5 -> requires AmneziaWG client 1.0+ (not plain WireGuard)",
                ),
                "2.0" => tr(
                    lang,
                    "Режим WARP 2.0 -> нужен клиент AmneziaWG 2.0+ (S1..S4 + QUIC I1, не обычный WireGuard)",
                    "Mode WARP 2.0 -> requires AmneziaWG client 2.0+ (S1..S4 + QUIC I1, not plain WireGuard)",
                ),
                "3.0" => tr(
                    lang,
                    "Режим WARP 3.0 -> нужен клиент AmneziaWG 3.0+ (для старых клиентов выберите 2.0 или 1.5)",
                    "Mode WARP 3.0 -> requires AmneziaWG client 3.0+ (use 2.0 or 1.5 for older clients)",
                ),
                _ => tr(
                    lang,
                    "Режим WARP 3.1 -> нужен клиент AmneziaWG 3.1+ (для старых клиентов выберите 2.0 или 1.5)",
                    "Mode WARP 3.1 -> requires AmneziaWG client 3.1+ (use 2.0 or 1.5 for older clients)",
                ),
            };
            ui.small(compat_hint);

            if !self.active_vpn.is_empty() {
                ui.horizontal_wrapped(|ui| {
                    ui.colored_label(
                        egui::Color32::from_rgb(235, 180, 70),
                        format!(
                            "{}: {} —",
                            tr(lang, "Активный VPN", "Active VPN"),
                            self.active_vpn.join(", ")
                        ),
                    );
                    if self.can_bypass_mark {
                        ui.checkbox(
                            &mut self.use_bypass_mark,
                            tr(lang, "Обход через SO_MARK", "Bypass via SO_MARK"),
                        );
                        if self.use_bypass_mark {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.bypass_mark)
                                    .desired_width(70.0),
                            );
                        }
                    } else {
                        ui.small(tr(
                            lang,
                            "нет прав на SO_MARK: работа пойдёт через VPN (для чистого канала запустите с sudo -E или выключите VPN)",
                            "no SO_MARK permission: traffic goes over VPN (run with sudo -E or disable VPN for a direct scan)",
                        ));
                    }
                });
            }
        });
    }

    fn draw_left_settings(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let is_busy = self.busy.is_some();
        let lang = self.lang;

        egui::Panel::left("settings_panel")
            .default_size(430.0)
            .min_size(360.0)
            .show(ui, |ui| {
                if is_busy || self.env_pending {
                    ui.disable();
                }
                egui::ScrollArea::vertical().show(ui, |ui| {
                    // 1. WARP Account
                    ui.collapsing(
                        tr(lang, "1. Аккаунт WARP (локальные ключи)", "1. WARP Account (local keys)"),
                        |ui| {
                            ui.horizontal(|ui| {
                                ui.label(tr(lang, "Файл кэша:", "Cache file:"));
                                if ui.text_edit_singleline(&mut self.account_path).changed() {
                                    self.forget_account();
                                }
                            });
                            ui.horizontal(|ui| {
                                ui.label(tr(lang, "Proxy API (опц.):", "Proxy API (opt.):"));
                                ui.text_edit_singleline(&mut self.proxy_url);
                            });
                            ui.horizontal(|ui| {
                                if ui.checkbox(
                                    &mut self.fresh_reg,
                                    tr(lang, "Свежая регистрация", "Fresh registration"),
                                ).changed() {
                                    self.forget_account();
                                }
                                if ui
                                    .add_enabled(
                                        !is_busy,
                                        egui::Button::new(tr(
                                            lang,
                                            "Регистрация / Обновить ключи",
                                            "Register / Rotate Keys",
                                        )),
                                    )
                                    .clicked()
                                {
                                    self.spawn_register(ctx.clone());
                                }
                            });
                            if let Some(a) = &self.account {
                                ui.small(format!("ID: {} | IPv4: {}", a.id, a.ipv4));
                            } else {
                                ui.small(tr(
                                    lang,
                                    "Ключи будут зарегистрированы автоматически при первом действии.",
                                    "Keys will be registered automatically on first action.",
                                ));
                            }
                        },
                    );

                    ui.separator();

                    // 2. Network & Endpoint
                    ui.heading(tr(lang, "2. Сеть и Endpoint", "2. Network & Endpoint"));
                    ui.horizontal(|ui| {
                        ui.label("Endpoint:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.endpoint).hint_text(
                                tr(
                                    lang,
                                    "IP:port (например 162.159.192.248:2408)",
                                    "IP:port (e.g. 162.159.192.248:2408)",
                                ),
                            ),
                        );
                    });
                    ui.horizontal(|ui| {
                        ui.label(tr(lang, "Сэмпл/подсеть:", "Sample/subnet:"));
                        ui.add(egui::DragValue::new(&mut self.sample_per_pool).range(1..=15));
                        ui.checkbox(&mut self.all_ports, tr(lang, "Все порты", "All ports"));
                        if ui
                            .add_enabled(
                                !is_busy,
                                egui::Button::new(tr(lang, "Сканировать эндпоинты", "Scan Endpoints")),
                            )
                            .clicked()
                        {
                            self.spawn_scan_endpoints(ctx.clone());
                        }
                    });

                    ui.horizontal(|ui| {
                        ui.label("MTU:");
                        ui.add(egui::DragValue::new(&mut self.mtu).range(576..=1500));
                        ui.checkbox(&mut self.keepalive_enabled, "Keepalive:");
                        if self.keepalive_enabled {
                            ui.add(egui::DragValue::new(&mut self.keepalive_sec).range(5..=120));
                            ui.label(tr(lang, "сек", "sec"));
                        }
                        ui.checkbox(&mut self.ipv6, "IPv6 (::/0)");
                    });
                    ui.horizontal(|ui| {
                        ui.label("AllowedIPs:");
                        let routes = if self.ipv6 { "0.0.0.0/0, ::/0" } else { "0.0.0.0/0" };
                        ui.add(egui::TextEdit::singleline(&mut self.allowed_ips).hint_text(routes));
                    });

                    ui.separator();

                    // 3. DNS grid
                    ui.heading(tr(lang, "3. DNS-сетка сервиса", "3. DNS Service Grid"));
                    ui.horizontal(|ui| {
                        ui.label(tr(lang, "Сервис:", "Service:"));
                        let all_label = tr(lang, "Все сервисы (сравнить)", "All services (compare)");
                        let current_label = if self.selected_service == "all" {
                            all_label.to_string()
                        } else {
                            self.providers
                                .iter()
                                .find(|p| p.key == self.selected_service)
                                .map(|p| p.label.clone())
                                .unwrap_or_else(|| self.selected_service.clone())
                        };
                        egui::ComboBox::from_id_salt("dns_service_combo")
                            .selected_text(current_label)
                            .show_ui(ui, |ui| {
                                ui.selectable_value(
                                    &mut self.selected_service,
                                    "all".to_string(),
                                    all_label,
                                );
                                for p in &self.providers {
                                    let mut text = p.label.clone();
                                    if p.standard {
                                        text.push_str(" (Standard)");
                                    } else if !p.static_ips.is_empty() {
                                        let unit = tr(lang, "узлов", "nodes");
                                        text.push_str(&format!(" ({} {})", p.static_ips.len(), unit));
                                    }
                                    if !p.note.is_empty() {
                                        text.push_str(&format!(" — {}", p.note));
                                    }
                                    ui.selectable_value(
                                        &mut self.selected_service,
                                        p.key.clone(),
                                        text,
                                    );
                                }
                            });
                    });
                    ui.horizontal(|ui| {
                        ui.label(tr(lang, "Запросов:", "Probes:"));
                        ui.add(egui::DragValue::new(&mut self.dns_probes).range(1..=10));
                        ui.checkbox(
                            &mut self.compare_direct,
                            tr(lang, "Сравнить с прямым", "Compare direct"),
                        );
                        if ui
                            .add_enabled(
                                !is_busy,
                                egui::Button::new(tr(lang, "Проверить DNS-сетку", "Check DNS Grid")),
                            )
                            .clicked()
                        {
                            self.spawn_scan_dns(ctx.clone());
                        }
                    });
                    ui.horizontal(|ui| {
                        ui.label("DNS =");
                        ui.text_edit_singleline(&mut self.dns_input);
                    });

                    ui.collapsing(
                        tr(
                            lang,
                            "Редактор списка DNS (dns-providers.json)",
                            "Edit DNS List (dns-providers.json)",
                        ),
                        |ui| {
                            ui.horizontal(|ui| {
                                ui.label(tr(lang, "Название:", "Name:"));
                                ui.text_edit_singleline(&mut self.new_dns_label);
                            });
                            ui.horizontal(|ui| {
                                ui.label(tr(lang, "Домен или IP:", "Domain or IPs:"));
                                ui.add(egui::TextEdit::singleline(&mut self.new_dns_target).hint_text(
                                    tr(
                                        lang,
                                        "dns.example.com или 1.2.3.4, 5.6.7.8",
                                        "dns.example.com or 1.2.3.4, 5.6.7.8",
                                    ),
                                ));
                            });
                            ui.horizontal(|ui| {
                                ui.checkbox(
                                    &mut self.new_dns_standard,
                                    tr(lang, "Обычный (без обхода)", "Standard (no geo-bypass)"),
                                );
                                if ui.button(tr(lang, "Добавить", "Add")).clicked()
                                    && !self.new_dns_target.trim().is_empty()
                                {
                                    let target = self.new_dns_target.trim().to_string();
                                    let label = if self.new_dns_label.trim().is_empty() {
                                        target.clone()
                                    } else {
                                        self.new_dns_label.trim().to_string()
                                    };
                                    let Some(key) = provider_key(&label, &self.providers) else {
                                        self.fail("Название уже занято.", "Name already in use.");
                                        return;
                                    };
                                    let Some((host, static_ips)) = provider_target(&target) else {
                                        self.fail("Укажите домен или список IP.", "Enter a domain or IP list.");
                                        return;
                                    };
                                    let mut providers = self.providers.clone();
                                    providers.push(ProviderInfo {
                                        key: key.clone(),
                                        label,
                                        host,
                                        static_ips,
                                        standard: self.new_dns_standard,
                                        note: String::new(),
                                    });
                                    self.spawn_save_providers(ctx.clone(), providers, key);
                                }
                                if self.selected_service != "all"
                                    && ui.button(tr(lang, "Удалить выбранный", "Delete Selected")).clicked()
                                {
                                    let mut providers = self.providers.clone();
                                    if let Some(i) = providers.iter().position(|p| p.key == self.selected_service) {
                                        providers.remove(i);
                                        self.spawn_save_providers(ctx.clone(), providers, "all".into());
                                    }
                                }
                            });
                        },
                    );

                    ui.separator();

                    // 4. Obfuscation I1 / I2 / Jc
                    ui.heading(tr(lang, "4. Обфускация (AWG)", "4. Obfuscation (AWG)"));
                    ui.horizontal(|ui| {
                        ui.label(tr(lang, "Профиль I1:", "I1 Profile:"));
                        egui::ComboBox::from_id_salt("i1_profile_combo")
                            .selected_text(&self.obf.profile)
                            .show_ui(ui, |ui| {
                                for p in ["quic", "dns", "sip", "raw", "none", "custom"] {
                                    ui.selectable_value(&mut self.obf.profile, p.to_string(), p);
                                }
                            });
                        if ui
                            .add_enabled(
                                !is_busy,
                                egui::Button::new(tr(lang, "Сгенерировать I1", "Generate I1")),
                            )
                            .clicked()
                        {
                            self.spawn_preset(
                                ctx.clone(),
                                self.obf.version.clone(),
                                self.obf.profile.clone(),
                                self.i1_input.clone(),
                                false,
                                true,
                            );
                        }
                    });
                    ui.horizontal(|ui| {
                        ui.label(tr(lang, "Домен / текст для I1:", "Domain / text for I1:"));
                        ui.add(egui::TextEdit::singleline(&mut self.i1_input).hint_text(
                            tr(
                                lang,
                                "vk.com / google.com / текст (для raw)",
                                "example.com / google.com / text (for raw)",
                            ),
                        ));
                    });
                    ui.horizontal(|ui| {
                        ui.label("Jc:");
                        ui.add(egui::DragValue::new(&mut self.obf.jc).range(0..=128));
                        ui.label("Jmin:");
                        ui.add(egui::DragValue::new(&mut self.obf.jmin).range(0..=1000));
                        ui.label("Jmax:");
                        ui.add(egui::DragValue::new(&mut self.obf.jmax).range(0..=1280));
                    });
                    ui.label(tr(lang, "I1 (CPS / свой пакет):", "I1 (CPS / custom packet):"));
                    ui.add(
                        egui::TextEdit::multiline(&mut self.obf.i1)
                            .desired_rows(2)
                            .desired_width(f32::INFINITY)
                            .font(egui::TextStyle::Monospace),
                    );
                    ui.label(tr(
                        lang,
                        "I2 (опционально, например SIP 100 Trying):",
                        "I2 (optional, e.g. SIP 100 Trying):",
                    ));
                    ui.add(
                        egui::TextEdit::multiline(&mut self.obf.i2)
                            .desired_rows(2)
                            .desired_width(f32::INFINITY)
                            .font(egui::TextStyle::Monospace),
                    );

                    ui.collapsing(
                        tr(lang, "Расширенные S1..S4 / H1..H4", "Advanced S1..S4 / H1..H4"),
                        |ui| {
                            ui.checkbox(
                                &mut self.obf.emit_s3_s4,
                                tr(lang, "Включить S3/S4 (AWG 2.0+)", "Enable S3/S4 (AWG 2.0+)"),
                            );
                            ui.horizontal(|ui| {
                                ui.label("S1:");
                                ui.add(egui::DragValue::new(&mut self.obf.s1));
                                ui.label("S2:");
                                ui.add(egui::DragValue::new(&mut self.obf.s2));
                                ui.label("S3:");
                                ui.add(egui::DragValue::new(&mut self.obf.s3));
                                ui.label("S4:");
                                ui.add(egui::DragValue::new(&mut self.obf.s4));
                            });
                            ui.horizontal(|ui| {
                                ui.label("H1:");
                                ui.add(egui::DragValue::new(&mut self.obf.h1));
                                ui.label("H2:");
                                ui.add(egui::DragValue::new(&mut self.obf.h2));
                                ui.label("H3:");
                                ui.add(egui::DragValue::new(&mut self.obf.h3));
                                ui.label("H4:");
                                ui.add(egui::DragValue::new(&mut self.obf.h4));
                            });
                        },
                    );

                    ui.separator();

                    // 5. AWG 3.0 & 3.1
                    ui.heading(tr(lang, "5. Настройки AWG 3.0 и 3.1", "5. AWG 3.0 & 3.1 Settings"));
                    ui.horizontal(|ui| {
                        ui.label(format!("AWG {}", self.obf.version));
                        if (self.obf.awg30 || self.obf.awg31)
                            && ui.button(tr(lang, "Случайно", "Randomize")).clicked()
                        {
                            randomize_awg30_fields(&mut self.obf);
                            self.status = tr(
                                lang,
                                "Сгенерированы случайные параметры AWG 3.0.",
                                "Randomized AWG 3.0 parameters.",
                            )
                            .into();
                        }
                    });
                    if self.obf.awg30 || self.obf.awg31 {
                        egui::Grid::new("awg3_grid").num_columns(2).show(ui, |ui| {
                            ui.label("ContentPaddingAddition:");
                            ui.text_edit_singleline(&mut self.obf.content_padding_addition);
                            ui.end_row();

                            ui.label("RekeyAfterTime:");
                            ui.text_edit_singleline(&mut self.obf.rekey_after_time);
                            ui.end_row();

                            ui.label("RekeyTimeout:");
                            ui.text_edit_singleline(&mut self.obf.rekey_timeout);
                            ui.end_row();

                            ui.label("RejectAfterTime:");
                            ui.text_edit_singleline(&mut self.obf.reject_after_time);
                            ui.end_row();

                            ui.label("KeepaliveTimeout:");
                            ui.text_edit_singleline(&mut self.obf.keepalive_timeout);
                            ui.end_row();

                            ui.label("MaxHandshakeAttempts:");
                            ui.text_edit_singleline(&mut self.obf.max_handshake_attempts);
                            ui.end_row();
                        });
                    }
                    if self.obf.awg31 {
                        ui.horizontal(|ui| {
                            ui.checkbox(&mut self.obf.random_trailers, "RandomTrailers = on");
                            ui.checkbox(&mut self.obf.disable_cookies, "DisableCookies = on");
                        });
                    }

                    ui.separator();
                    ui.horizontal(|ui| {
                        ui.label(tr(lang, "Сохранить в:", "Output file:"));
                        ui.text_edit_singleline(&mut self.out_path);
                    });
                });
            });
    }

    fn draw_right_panel(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let is_busy = self.busy.is_some();
        let lang = self.lang;

        egui::CentralPanel::default().show(ui, |ui| {
            if is_busy || self.env_pending {
                ui.disable();
            }
            ui.horizontal(|ui| {
                ui.selectable_value(
                    &mut self.tab,
                    RightTab::Endpoints,
                    tr(lang, "Эндпоинты", "Endpoints"),
                );
                ui.selectable_value(&mut self.tab, RightTab::Dns, tr(lang, "DNS-сетки", "DNS Grids"));
                ui.selectable_value(&mut self.tab, RightTab::Smoke, "Smoke Test");
                ui.selectable_value(
                    &mut self.tab,
                    RightTab::Preview,
                    tr(lang, "Предпросмотр .conf", "Config Preview"),
                );
            });
            ui.separator();

            match self.tab {
                RightTab::Endpoints => {
                    if self.endpoints.is_empty() {
                        ui.label(self.t(
                            "Сканирование не запускалось. Нажмите «Сканировать эндпоинты» слева или введите Endpoint вручную.",
                            "No endpoint scan run yet. Click \"Scan Endpoints\" on the left or enter an Endpoint manually.",
                        ));
                    } else {
                        let lbl_select = self.t("Выбрать", "Select");
                        let lbl_selected = self.t("Выбран", "Selected");
                        let lbl_chosen = self.t("Выбран эндпоинт", "Selected endpoint");
                        let mut picked: Option<String> = None;

                        egui::ScrollArea::vertical().show(ui, |ui| {
                            egui::Grid::new("ep_table")
                                .striped(true)
                                .spacing([14.0, 6.0])
                                .show(ui, |ui| {
                                    ui.strong("#");
                                    ui.strong("Endpoint");
                                    ui.strong("Ping");
                                    ui.strong("Loss");
                                    ui.strong("Node");
                                    ui.strong("Loc");
                                    ui.strong("Exit IP");
                                    ui.strong("");
                                    ui.end_row();

                                    for (idx, ep) in self.endpoints.iter().enumerate() {
                                        let is_cur = self.endpoint == ep.endpoint;
                                        ui.label(format!("{}", idx + 1));
                                        ui.monospace(&ep.endpoint);
                                        ui.label(format!("{}ms", ep.rtt_ms));
                                        ui.label(format!("{:.0}%", ep.loss * 100.0));
                                        ui.label(&ep.colo);
                                        ui.label(&ep.loc);
                                        ui.monospace(&ep.exit_ip);
                                        let btn = if is_cur { lbl_selected } else { lbl_select };
                                        if ui.button(btn).clicked() {
                                            picked = Some(ep.endpoint.clone());
                                        }
                                        ui.end_row();
                                    }
                                });
                        });

                        if let Some(ep) = picked {
                            self.status = format!("{lbl_chosen}: {ep}");
                            self.endpoint = ep;
                        }
                    }
                }
                RightTab::Dns => {
                    if self.services.is_empty() {
                        ui.label(self.t(
                            "Выберите Endpoint и нажмите «Проверить DNS-сетку» слева.",
                            "Choose an endpoint and click \"Check DNS Grid\" on the left.",
                        ));
                    } else {
                        let lbl_nodes = self.t("узлов", "nodes");
                        let lbl_use = self.t("Использовать сетку", "Use Grid");
                        let lbl_tags = self.t("Теги", "Tags");
                        let lbl_healthy = self.t("Живые IP", "Healthy IPs");
                        let lbl_dead = self.t("Мёртвые (исключены)", "Dead (excluded)");
                        let lbl_chosen = self.t("Выбрана сетка", "Selected grid");
                        let mut picked: Option<(String, String)> = None;

                        egui::ScrollArea::vertical().show(ui, |ui| {
                            for svc in &self.services {
                                ui.group(|ui| {
                                    ui.horizontal_wrapped(|ui| {
                                        ui.strong(&svc.label);
                                        ui.label(format!("[{}]", svc.category));
                                        ui.label(format!(
                                            "{}: {}/{}",
                                            lbl_nodes,
                                            svc.healthy_ips.len(),
                                            svc.total_nodes
                                        ));
                                        ui.label(format!("web={}ms", svc.web_ms));
                                        if svc.stab_total > 0 {
                                            ui.label(format!(
                                                "stab={}/{} ({}ms)",
                                                svc.stab_ok, svc.stab_total, svc.https_ms
                                            ));
                                        }
                                        if svc.exit != "-" {
                                            ui.label(format!("exit={}", svc.exit));
                                        }
                                        if !svc.healthy_ips.is_empty()
                                            && ui.button(lbl_use).clicked()
                                        {
                                            picked = Some((
                                                svc.label.clone(),
                                                svc.healthy_ips.join(", "),
                                            ));
                                        }
                                    });
                                    if !svc.tags.is_empty() {
                                        ui.small(format!("{lbl_tags}: {}", svc.tags.join(", ")));
                                    }
                                    if !svc.healthy_ips.is_empty() {
                                        ui.monospace(format!(
                                            "{lbl_healthy}: {}",
                                            svc.healthy_ips.join(", ")
                                        ));
                                    }
                                    if !svc.dead_ips.is_empty() {
                                        ui.colored_label(
                                            egui::Color32::from_rgb(220, 100, 100),
                                            format!("{lbl_dead}: {}", svc.dead_ips.join(", ")),
                                        );
                                    }
                                });
                            }
                        });

                        if let Some((label, ips)) = picked {
                            self.dns_input = ips.clone();
                            self.status = format!("{lbl_chosen} {label}: {ips}");
                        }
                    }
                }
                RightTab::Smoke => {
                    if ui
                        .add_enabled(
                            !is_busy,
                            egui::Button::new(self.t(
                                "Запустить Smoke Test в памяти",
                                "Run In-Memory Smoke Test",
                            )),
                        )
                        .clicked()
                    {
                        self.spawn_smoke(ctx);
                    }
                    ui.add_space(8.0);
                    if let Some(smoke) = &self.smoke {
                        ui.strong(format!(
                            "WARP exit: ip={} | colo={} | loc={}",
                            smoke.meta.exit_ip, smoke.meta.colo, smoke.meta.loc
                        ));
                        ui.add_space(6.0);
                        let h_srv = self.t("Сервис", "Target");
                        let h_res = self.t("Результат", "Result");
                        egui::Grid::new("smoke_grid")
                            .striped(true)
                            .spacing([16.0, 6.0])
                            .show(ui, |ui| {
                                ui.strong(h_srv);
                                ui.strong("Resolved IP");
                                ui.strong(h_res);
                                ui.strong("RTT");
                                ui.end_row();
                                for c in &smoke.checks {
                                    ui.label(&c.target);
                                    ui.monospace(&c.resolved);
                                    if c.err.is_empty() {
                                        ui.colored_label(
                                            egui::Color32::from_rgb(90, 200, 120),
                                            format!("HTTP {}", c.code),
                                        );
                                        ui.label(format!("{}ms", c.rtt_ms));
                                    } else {
                                        ui.colored_label(
                                            egui::Color32::from_rgb(220, 90, 90),
                                            &c.err,
                                        );
                                        ui.label("-");
                                    }
                                    ui.end_row();
                                }
                            });
                    } else {
                        ui.label(self.t(
                            "Тест проверяет реальную связку Endpoint + DNS через изолированный netstack.",
                            "Verifies your actual Endpoint + DNS combination inside an isolated netstack tunnel.",
                        ));
                    }
                }
                RightTab::Preview => {
                    if self.conf_preview.is_empty() && !self.preview_edited {
                        ui.label(self.t(
                            "Нажмите «Предпросмотр .conf» или «Сохранить .conf» сверху.",
                            "Click \"Preview .conf\" or \"Save .conf\" in the top bar.",
                        ));
                    } else {
                        egui::ScrollArea::vertical().show(ui, |ui| {
                            if ui.add(
                                egui::TextEdit::multiline(&mut self.conf_preview)
                                    .desired_width(f32::INFINITY)
                                    .desired_rows(26)
                                    .font(egui::TextStyle::Monospace),
                            ).changed() {
                                self.preview_edited = true;
                            }
                        });
                    }
                }
            }
        });
    }
}

impl eframe::App for WarpForgeApp {
    fn logic(&mut self, _ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_results();
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let options = self.render_options();
        let obf = self.obf.clone();
        let mark = self.effective_bypass_mark();
        self.draw_top_bar(ui);

        egui::Panel::bottom("status_bar").show(ui, |ui| {
            ui.horizontal(|ui| {
                if let Some(b) = &self.busy {
                    ui.spinner();
                    if ui.button(self.t("Отмена", "Cancel")).clicked() {
                        self.cancel.store(true, Ordering::Relaxed);
                    }
                    ui.label(b);
                } else if self.is_error {
                    ui.colored_label(egui::Color32::from_rgb(230, 95, 95), &self.status);
                } else {
                    ui.label(&self.status);
                }
            });
        });

        self.draw_left_settings(ui);
        self.draw_right_panel(ui);
        if self.obf != obf || self.effective_bypass_mark() != mark {
            self.clear_scans();
        } else if options != self.render_options() {
            if options.endpoint != self.endpoint.trim() {
                self.services.clear();
            }
            self.invalidate_config();
        }
    }
}

fn valid_route(value: &str) -> bool {
    let Some((addr, bits)) = value.trim().split_once('/') else { return false };
    match (addr.parse::<IpAddr>(), bits.parse::<u8>()) {
        (Ok(ip), Ok(n)) => n <= if ip.is_ipv4() { 32 } else { 128 },
        _ => false,
    }
}

fn provider_key(label: &str, providers: &[ProviderInfo]) -> Option<String> {
    let key = label.to_lowercase().chars()
        .map(|c| if c.is_alphanumeric() { c } else { '-' })
        .collect::<String>();
    let taken = key == "all" || key.trim_matches('-').is_empty() || providers.iter().any(|p| {
        p.key.to_lowercase() == key || p.label.to_lowercase() == label.to_lowercase()
            || p.label.to_lowercase() == key || p.host.to_lowercase() == key
    });
    (!taken).then_some(key)
}

fn provider_target(target: &str) -> Option<(String, Vec<String>)> {
    let ips = target.split(',').map(|s| s.trim().parse::<IpAddr>())
        .collect::<Result<Vec<_>, _>>();
    if let Ok(ips) = ips {
        return Some((String::new(), ips.iter().map(ToString::to_string).collect()));
    }
    let domain = target.len() <= 253 && target.contains('.')
        && target.chars().any(|c| c.is_ascii_alphabetic())
        && target.split('.').all(|part| (1..=63).contains(&part.len())
            && !part.starts_with('-') && !part.ends_with('-')
            && part.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'));
    domain.then(|| (target.into(), Vec::new()))
}

fn save_preview(path: &str, text: &str) -> Result<(), String> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.write(true).create(true).truncate(true).open(path)
        .and_then(|mut file| file.write_all(text.as_bytes()))
        .map_err(|e| e.to_string())
}

fn randomize_awg30_fields(obf: &mut Obfuscation) {
    let mut seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9e3779b97f4a7c15);
    if seed == 0 {
        seed = 0x9e3779b97f4a7c15;
    }
    let mut next_range = |lo_min: u64, lo_max: u64, hi_min: u64, hi_max: u64| -> String {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let lo = lo_min + (seed % (lo_max - lo_min + 1));
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let hi = hi_min + (seed % (hi_max - hi_min + 1));
        format!("{lo}-{hi}")
    };
    obf.awg30 = true;
    obf.content_padding_addition = next_range(5, 49, 50, 110);
    obf.max_handshake_attempts = next_range(5, 24, 25, 40);
    obf.keepalive_timeout = next_range(5, 10, 11, 25);
    obf.reject_after_time = next_range(50, 99, 100, 200);
    obf.rekey_after_time = next_range(50, 99, 100, 150);
    obf.rekey_timeout = next_range(3, 9, 10, 15);
}

fn main() -> eframe::Result<()> {
    let lang = Lang::detect();
    let title = tr(
        lang,
        "warpforge — Генератор конфигов AmneziaWG WARP",
        "warpforge — AmneziaWG WARP Config Generator",
    );
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1120.0, 760.0])
            .with_min_inner_size([860.0, 560.0])
            .with_title(title),
        ..Default::default()
    };
    eframe::run_native(
        "warpforge-gui",
        options,
        Box::new(|cc| Ok(Box::new(WarpForgeApp::new(cc)))),
    )
}
