mod backend;
mod fonts;
mod i18n;

use std::sync::mpsc::{self, Receiver};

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
    Preset(Result<Obfuscation, String>, bool),
    SaveProviders(Result<usize, String>),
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
}

impl WarpForgeApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        fonts::install_cyrillic_fonts(&cc.egui_ctx);
        let (tx, rx) = mpsc::channel();
        let lang = Lang::detect();

        let app = Self {
            rx,
            tx,
            lang,
            busy: None,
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
            allowed_ips: "0.0.0.0/0".into(),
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
        };

        // Load only local env & initial I1 preset (NO automatic network scan on startup!).
        app.spawn_env(cc.egui_ctx.clone());
        app.spawn_preset(
            cc.egui_ctx.clone(),
            "2.0".into(),
            "quic".into(),
            String::new(),
            false,
            false,
        );
        app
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
            .split(',')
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
        F: FnOnce() -> TaskResult + Send + 'static,
    {
        self.busy = Some(label.to_string());
        self.is_error = false;
        let tx = self.tx.clone();
        std::thread::spawn(move || {
            let res = f();
            let _ = tx.send(res);
            ctx.request_repaint();
        });
    }

    fn spawn_env(&self, ctx: egui::Context) {
        let tx = self.tx.clone();
        let lang_code = self.lang.code().to_string();
        std::thread::spawn(move || {
            let res = call_api::<(), EnvInfo>("env", &lang_code, None);
            let _ = tx.send(TaskResult::Env(res));
            ctx.request_repaint();
        });
    }

    fn spawn_preset(
        &self,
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
        let tx = self.tx.clone();
        let lang_code = self.lang.code().to_string();
        std::thread::spawn(move || {
            let res = call_api(
                "preset",
                &lang_code,
                Some(&Req {
                    version,
                    i1_profile,
                    i1_input,
                    randomize_awg30,
                }),
            );
            let _ = tx.send(TaskResult::Preset(res, i1_only));
            ctx.request_repaint();
        });
    }

    fn spawn_save_providers(&mut self, ctx: egui::Context) {
        #[derive(Serialize)]
        struct Req {
            path: String,
            providers: Vec<ProviderInfo>,
        }
        #[derive(serde::Deserialize)]
        struct Resp {
            saved: usize,
        }
        let providers = self.providers.clone();
        let lang_code = self.lang.code().to_string();
        let label = self.t("Сохранение dns-providers.json...", "Saving dns-providers.json...");
        self.spawn_task(ctx, label, move || {
            let res: Result<Resp, String> = call_api(
                "save-providers",
                &lang_code,
                Some(&Req {
                    path: "dns-providers.json".into(),
                    providers,
                }),
            );
            TaskResult::SaveProviders(res.map(|r| r.saved))
        });
    }

    fn ensure_account_sync(
        account: Option<Account>,
        account_path: &str,
        fresh: bool,
        proxy: &str,
        bypass_mark: &str,
        lang_code: &str,
    ) -> Result<Account, String> {
        if let Some(a) = account {
            return Ok(a);
        }
        #[derive(Serialize)]
        struct RegReq<'a> {
            account_path: &'a str,
            fresh: bool,
            proxy: &'a str,
            bypass_mark: &'a str,
        }
        call_api(
            "register",
            lang_code,
            Some(&RegReq {
                account_path,
                fresh,
                proxy,
                bypass_mark,
            }),
        )
    }

    fn spawn_register(&mut self, ctx: egui::Context) {
        let acct_path = self.account_path.clone();
        let fresh = self.fresh_reg;
        let proxy = self.proxy_url.clone();
        let mark = self.effective_bypass_mark();
        let lang_code = self.lang.code().to_string();
        let label = self.t("Регистрация WARP...", "Registering WARP...");
        self.spawn_task(ctx, label, move || {
            TaskResult::Register(Self::ensure_account_sync(
                None,
                &acct_path,
                fresh,
                &proxy,
                &mark,
                &lang_code,
            ))
        });
    }

    fn spawn_scan_endpoints(&mut self, ctx: egui::Context) {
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

        let acct_opt = self.account.clone();
        let acct_path = self.account_path.clone();
        let fresh = self.fresh_reg;
        let proxy = self.proxy_url.clone();
        let mark = self.effective_bypass_mark();
        let obf = self.obf.clone();
        let sample = self.sample_per_pool;
        let workers = self.workers;
        let all_ports = self.all_ports;
        let lang_code = self.lang.code().to_string();
        self.tab = RightTab::Endpoints;

        let label = self.t("Сканирование WARP эндпоинтов...", "Scanning WARP endpoints...");
        self.spawn_task(ctx, label, move || {
            let acct = match Self::ensure_account_sync(
                acct_opt,
                &acct_path,
                fresh,
                &proxy,
                &mark,
                &lang_code,
            ) {
                Ok(a) => a,
                Err(e) => return TaskResult::Endpoints(Err(e)),
            };
            let res: Result<Resp, String> = call_api(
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

        let acct_opt = self.account.clone();
        let acct_path = self.account_path.clone();
        let fresh = self.fresh_reg;
        let proxy = self.proxy_url.clone();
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
        self.spawn_task(ctx, label, move || {
            let acct = match Self::ensure_account_sync(
                acct_opt,
                &acct_path,
                fresh,
                &proxy,
                &mark,
                &lang_code,
            ) {
                Ok(a) => a,
                Err(e) => return TaskResult::Dns(Err(e)),
            };
            let keys = if service_key == "all" {
                vec![]
            } else {
                vec![service_key]
            };
            let res: Result<Resp, String> = call_api(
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
        if self.endpoint.trim().is_empty() {
            self.is_error = true;
            self.status = self
                .t(
                    "Укажите или выберите Endpoint перед проверкой.",
                    "Enter or select an Endpoint before running smoke test.",
                )
                .into();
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

        let acct_opt = self.account.clone();
        let acct_path = self.account_path.clone();
        let fresh = self.fresh_reg;
        let proxy = self.proxy_url.clone();
        let mark = self.effective_bypass_mark();
        let obf = self.obf.clone();
        let endpoint = self.endpoint.trim().to_string();
        let dns = self.parsed_dns();
        let mtu = self.mtu;
        let lang_code = self.lang.code().to_string();
        self.tab = RightTab::Smoke;

        let label = self.t("Smoke Test в памяти (netstack)...", "Running in-memory smoke test...");
        self.spawn_task(ctx, label, move || {
            let acct = match Self::ensure_account_sync(
                acct_opt,
                &acct_path,
                fresh,
                &proxy,
                &mark,
                &lang_code,
            ) {
                Ok(a) => a,
                Err(e) => return TaskResult::Smoke(Err(e)),
            };
            TaskResult::Smoke(call_api(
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

        let acct_opt = self.account.clone();
        let acct_path = self.account_path.clone();
        let fresh = self.fresh_reg;
        let proxy = self.proxy_url.clone();
        let mark = self.effective_bypass_mark();
        let obf = self.obf.clone();
        let options = self.render_options();
        let out_path = if save_to_disk {
            self.out_path.trim().to_string()
        } else {
            String::new()
        };
        let lang_code = self.lang.code().to_string();
        self.tab = RightTab::Preview;

        let label = self.t("Генерация конфига...", "Generating config...");
        self.spawn_task(ctx, label, move || {
            let acct = match Self::ensure_account_sync(
                acct_opt,
                &acct_path,
                fresh,
                &proxy,
                &mark,
                &lang_code,
            ) {
                Ok(a) => a,
                Err(e) => return TaskResult::Render(Err(e)),
            };
            let res: Result<Resp, String> = call_api(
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
                    self.active_vpn = info.active_vpn;
                    self.can_bypass_mark = info.can_bypass_mark;
                    self.providers = info.providers;
                    if !self.active_vpn.is_empty() && self.can_bypass_mark {
                        self.use_bypass_mark = true;
                    }
                }
                TaskResult::Env(Err(e)) => {
                    self.is_error = true;
                    self.status = format!(
                        "{}: {e}",
                        self.t("Не удалось загрузить окружение", "Failed to load environment")
                    );
                }
                TaskResult::Register(Ok(acct)) => {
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
                TaskResult::SaveProviders(Ok(n)) => {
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
                    self.conf_preview = conf;
                    if saved {
                        self.status = format!(
                            "{} {}",
                            self.t("Конфиг сохранён в", "Config saved to"),
                            self.out_path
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

    fn apply_version_preset(&mut self, version: &str) {
        self.obf.version = version.to_string();
        match version {
            "1.5" => {
                self.obf.emit_s3_s4 = false;
                self.obf.awg30 = false;
                self.obf.awg31 = false;
                self.obf.random_trailers = false;
                self.obf.disable_cookies = false;
            }
            "2.0" => {
                self.obf.emit_s3_s4 = true;
                self.obf.awg30 = false;
                self.obf.awg31 = false;
                self.obf.random_trailers = false;
                self.obf.disable_cookies = false;
            }
            "3.0" => {
                self.obf.emit_s3_s4 = true;
                self.obf.awg30 = true;
                if self.obf.content_padding_addition.is_empty() {
                    self.obf.content_padding_addition = "27-97".into();
                }
                self.obf.awg31 = false;
                self.obf.random_trailers = false;
                self.obf.disable_cookies = false;
            }
            "3.1" => {
                self.obf.emit_s3_s4 = true;
                self.obf.awg30 = true;
                if self.obf.content_padding_addition.is_empty() {
                    self.obf.content_padding_addition = "27-97".into();
                }
                self.obf.awg31 = true;
                self.obf.random_trailers = true;
                self.obf.disable_cookies = true;
            }
            _ => {}
        }
    }

    fn switch_lang(&mut self, ctx: &egui::Context, target: Lang) {
        if self.lang == target {
            return;
        }
        self.lang = target;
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
                        self.apply_version_preset(ver);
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
                egui::ScrollArea::vertical().show(ui, |ui| {
                    // 1. WARP Account
                    ui.collapsing(
                        tr(lang, "1. Аккаунт WARP (локальные ключи)", "1. WARP Account (local keys)"),
                        |ui| {
                            ui.horizontal(|ui| {
                                ui.label(tr(lang, "Файл кэша:", "Cache file:"));
                                ui.text_edit_singleline(&mut self.account_path);
                            });
                            ui.horizontal(|ui| {
                                ui.label(tr(lang, "Proxy API (опц.):", "Proxy API (opt.):"));
                                ui.text_edit_singleline(&mut self.proxy_url);
                            });
                            ui.horizontal(|ui| {
                                ui.checkbox(
                                    &mut self.fresh_reg,
                                    tr(lang, "Свежая регистрация", "Fresh registration"),
                                );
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
                        ui.text_edit_singleline(&mut self.allowed_ips);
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
                                    let key = label
                                        .to_lowercase()
                                        .chars()
                                        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
                                        .collect::<String>();
                                    let looks_like_ips = target.split(',').all(|part| {
                                        let p = part.trim();
                                        !p.is_empty()
                                            && p.chars().all(|c| c.is_ascii_digit() || c == '.')
                                    });
                                    let (host, static_ips) = if looks_like_ips {
                                        (
                                            String::new(),
                                            target
                                                .split(',')
                                                .map(|s| s.trim().to_string())
                                                .filter(|s| !s.is_empty())
                                                .collect(),
                                        )
                                    } else {
                                        (target, Vec::new())
                                    };
                                    self.providers.push(ProviderInfo {
                                        key: key.clone(),
                                        label,
                                        host,
                                        static_ips,
                                        standard: self.new_dns_standard,
                                        note: String::new(),
                                    });
                                    self.selected_service = key;
                                    self.new_dns_label.clear();
                                    self.new_dns_target.clear();
                                    self.spawn_save_providers(ctx.clone());
                                }
                                if self.selected_service != "all"
                                    && ui.button(tr(lang, "Удалить выбранный", "Delete Selected")).clicked()
                                {
                                    let key = self.selected_service.clone();
                                    self.providers.retain(|p| p.key != key);
                                    self.selected_service = "all".into();
                                    self.spawn_save_providers(ctx.clone());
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
                        ui.checkbox(&mut self.obf.awg30, "AWG 3.0");
                        ui.checkbox(&mut self.obf.awg31, "AWG 3.1");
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
                            "Нажмите «Проверить DNS-сетку» слева (проверка пойдёт в памяти через выбранный Endpoint или напрямую).",
                            "Click \"Check DNS Grid\" on the left (probes run in memory via the selected Endpoint or directly).",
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
                    if self.conf_preview.is_empty() {
                        ui.label(self.t(
                            "Нажмите «Предпросмотр .conf» или «Сохранить .conf» сверху.",
                            "Click \"Preview .conf\" or \"Save .conf\" in the top bar.",
                        ));
                    } else {
                        egui::ScrollArea::vertical().show(ui, |ui| {
                            ui.add(
                                egui::TextEdit::multiline(&mut self.conf_preview)
                                    .desired_width(f32::INFINITY)
                                    .desired_rows(26)
                                    .font(egui::TextStyle::Monospace),
                            );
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
        self.draw_top_bar(ui);

        egui::Panel::bottom("status_bar").show(ui, |ui| {
            ui.horizontal(|ui| {
                if let Some(b) = &self.busy {
                    ui.spinner();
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
    }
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
