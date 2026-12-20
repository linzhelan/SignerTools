#![cfg_attr(
    all(target_os = "windows", not(debug_assertions)),
    windows_subsystem = "windows"
)]

#[macro_use]
mod language;
mod keys_page;
mod profiles;
mod sign_page;
mod signing;
mod verification;

use gpui::{
    App, Bounds, ClipboardItem, Context, Entity, ExternalPaths, Focusable, FontWeight,
    PathPromptOptions, SharedString, TitlebarOptions, Window, WindowBounds, WindowOptions, div,
    prelude::*, px, rgb, size,
};
use gpui_component::{
    Root, Theme,
    checkbox::Checkbox,
    input::{Input, InputState},
};
use keys_page::KeysPage;
use language::tr;
use profiles::{Profile, Profiles};
use sign_page::SignPage;
use std::{fmt::Display, path::PathBuf, time::Duration};
use verification::{
    DetailGroup, DigestFormat, PackageKind, SignerWarning, Verification, WarningLevel,
};

const INK: u32 = 0x16304d;
const MUTED: u32 = 0x526782;
const BORDER: u32 = 0xdce7f5;
const BLUE: u32 = 0x215ac5;
const SELECTED: u32 = 0xe4eeff;
const SUCCESS: u32 = 0x216a50;
const WARNING_BG: u32 = 0xfdf6e4;
const WARNING_BORDER: u32 = 0xf0d8a8;
const WARNING_TEXT: u32 = 0x8a5a00;

const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
const REPOSITORY_URL: &str = "https://github.com/linzhelan/SignerTools";

/// 验签页待查看的密钥库，需要 storePassword 才能读取条目信息。
struct KeystoreInspect {
    path: PathBuf,
    password: Entity<InputState>,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Page {
    #[default]
    Sign,
    Verify,
    Keys,
    Settings,
}

impl Page {
    fn title(self) -> &'static str {
        match self {
            Self::Sign => tr("签名", "Sign"),
            Self::Verify => tr("验签", "Verify"),
            Self::Keys => tr("签名管理", "Profiles"),
            Self::Settings => tr("设置", "Settings"),
        }
    }
}

#[derive(Clone, Copy)]
enum Picker {
    Sign,
    Verify,
    Import,
    Output { sign_after: bool },
}

struct SignerTools {
    page: Page,
    store: Option<Profiles>,
    profiles: Vec<Profile>,
    startup_error: Option<String>,
    busy: Option<&'static str>,
    notice: Option<(bool, String)>,
    signing: SignPage,
    keys: KeysPage,
    verification: Option<Verification>,
    keystore: Option<KeystoreInspect>,
    uppercase: bool,
    colon: bool,
    warnings_open: bool,
    copied_key: Option<String>,
}

impl SignerTools {
    fn new() -> Self {
        let (store, profiles, startup_error) =
            match Profiles::open().and_then(|store| store.load().map(|records| (store, records))) {
                Ok((store, records)) => (Some(store), records, None),
                Err(error) => (None, Vec::new(), Some(error.to_string())),
            };
        Self {
            page: Page::Sign,
            store,
            profiles,
            startup_error,
            busy: None,
            notice: None,
            signing: SignPage::default(),
            keys: KeysPage::default(),
            verification: None,
            keystore: None,
            uppercase: false,
            colon: false,
            warnings_open: false,
            copied_key: None,
        }
    }

    fn choose(&mut self, picker: Picker, window: &mut Window, cx: &mut Context<Self>) {
        let page = self.page;
        let prompt = match picker {
            Picker::Sign => tr("选择 APK 或 AAB", "Choose APK or AAB"),
            Picker::Verify => tr("选择 APK、AAB 或密钥库", "Choose APK, AAB or keystore"),
            Picker::Import => tr("选择密钥库文件", "Choose keystore"),
            Picker::Output { .. } => tr("选择签名输出目录", "Choose output folder"),
        };
        let directories = matches!(picker, Picker::Output { .. });
        let dialog = cx.prompt_for_paths(PathPromptOptions {
            files: !directories,
            directories,
            multiple: matches!(picker, Picker::Sign),
            prompt: Some(prompt.into()),
        });
        cx.spawn_in(window, async move |this, cx| {
            let picked = dialog.await;
            let _ = this.update_in(cx, |view, window, cx| {
                if view.page != page || view.busy.is_some() {
                    return;
                }
                let paths = match picked {
                    Ok(Ok(Some(paths))) if !paths.is_empty() => paths,
                    Ok(Ok(_)) => return,
                    _ => {
                        view.notice = Some((
                            false,
                            tr("无法打开文件选择器。", "Could not open the file picker.").into(),
                        ));
                        cx.notify();
                        return;
                    }
                };
                view.notice = None;
                if matches!(picker, Picker::Sign | Picker::Verify)
                    && paths
                        .iter()
                        .any(|path| PackageKind::from_path(path).is_none())
                {
                    let hint = if matches!(picker, Picker::Sign) {
                        tr("请选择 .apk 或 .aab 文件。", "Choose an .apk or .aab file.")
                    } else {
                        tr(
                            "请选择 .apk、.aab、.jks 或 .keystore 文件。",
                            "Choose an .apk, .aab, .jks or .keystore file.",
                        )
                    };
                    view.notice = Some((false, hint.into()));
                    cx.notify();
                    return;
                }
                if let Picker::Sign = picker {
                    view.signing.add_files(paths);
                } else {
                    let path = paths.into_iter().next().expect("path selected");
                    match picker {
                        Picker::Verify => view.verify_package(path, window, cx),
                        Picker::Import => view.keys.start_import(path, window, cx),
                        Picker::Output { sign_after } => {
                            view.signing.output = Some(path);
                            if sign_after && view.page == Page::Sign {
                                view.sign_batch(window, cx);
                            }
                        }
                        Picker::Sign => unreachable!(),
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn drop_files(&mut self, files: &ExternalPaths, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy.is_some() {
            return;
        }
        let paths = files.paths();
        match self.page {
            Page::Sign => {
                let packages: Vec<_> = paths
                    .iter()
                    .filter(|path| {
                        PackageKind::from_path(path).is_some_and(|kind| !kind.is_keystore())
                    })
                    .cloned()
                    .collect();
                self.notice = if packages.is_empty() {
                    Some((
                        false,
                        tr("请拖入 APK 或 AAB 文件。", "Drop APK or AAB files here.").into(),
                    ))
                } else if packages.len() < paths.len() {
                    Some((
                        false,
                        tr(
                            "已跳过 APK 和 AAB 以外的文件。",
                            "Skipped files other than APKs and AABs.",
                        )
                        .into(),
                    ))
                } else {
                    None
                };
                self.signing.add_files(packages);
            }
            Page::Verify => match paths {
                [path] if PackageKind::from_path(path).is_some() => {
                    self.verify_package(path.clone(), window, cx)
                }
                _ => {
                    self.notice = Some((
                        false,
                        tr(
                            "请拖入单个 APK、AAB、JKS 或 keystore 文件。",
                            "Drop one APK, AAB, JKS or keystore file here.",
                        )
                        .into(),
                    ))
                }
            },
            Page::Keys => match paths {
                [path] if path.is_file() => {
                    self.notice = None;
                    self.keys.start_import(path.clone(), window, cx);
                }
                _ => {
                    self.notice = Some((
                        false,
                        tr("请拖入单个密钥库文件。", "Drop one keystore file here.").into(),
                    ))
                }
            },
            Page::Settings => {}
        }
        cx.notify();
    }

    fn verify_package(&mut self, path: PathBuf, window: &mut Window, cx: &mut Context<Self>) {
        self.warnings_open = false;
        self.copied_key = None;
        // 密钥库需要 storePassword，先进入密码输入状态。
        if PackageKind::from_path(&path).is_some_and(|kind| kind.is_keystore()) {
            self.verification = None;
            let password = cx.new(|cx| InputState::new(window, cx).masked(true));
            password.read(cx).focus_handle(cx).focus(window, cx);
            self.keystore = Some(KeystoreInspect { path, password });
            self.notice = None;
            cx.notify();
            return;
        }
        self.keystore = None;
        self.verification = None;
        self.work(
            tr("正在验签…", "Verifying…"),
            cx,
            move || Ok::<_, std::io::Error>(verification::verify(&path)),
            |view, result| view.verification = Some(result),
        );
    }

    fn inspect_keystore(&mut self, cx: &mut Context<Self>) {
        let Some(KeystoreInspect { path, password }) = &self.keystore else {
            return;
        };
        let path = path.clone();
        let file = path.display().to_string();
        let password = password.read(cx).value().to_string();
        self.work(
            tr("正在读取密钥库…", "Reading keystore…"),
            cx,
            move || {
                Ok::<_, std::io::Error>(
                    verification::Tools::locate()?.inspect_keystore(&path, &password)?,
                )
            },
            move |view, details| {
                view.keystore = None;
                view.verification = Some(Verification::keystore(file, details));
                view.warnings_open = false;
                view.copied_key = None;
            },
        );
    }

    fn work<T: Send + 'static, E: Display + Send + 'static>(
        &mut self,
        message: &'static str,
        cx: &mut Context<Self>,
        work: impl FnOnce() -> Result<T, E> + Send + 'static,
        finish: impl FnOnce(&mut Self, T) + 'static,
    ) {
        self.busy = Some(message);
        self.notice = None;
        let job = cx.background_executor().spawn(async move { work() });
        cx.spawn(async move |this, cx| {
            let result = job.await;
            let _ = this.update(cx, |view, cx| {
                view.busy = None;
                match result {
                    Ok(value) => finish(view, value),
                    Err(error) => view.notice = Some((false, error.to_string())),
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }
}

impl Render for SignerTools {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let page = self.page;
        let body = match page {
            Page::Sign => self.render_sign(cx),
            Page::Keys => self.render_keys(cx),
            Page::Verify => self.render_verify(cx),
            Page::Settings => self.render_settings(cx),
        };
        let editing = page == Page::Keys && self.keys.is_editing();
        let workspace = div()
            .id(("workspace", page as usize))
            .flex_1()
            .min_w_0()
            .min_h_0()
            .flex()
            .flex_col()
            .when(
                self.busy.is_none() && !editing && (page != Page::Keys || self.store.is_some()),
                |view| {
                    view.drag_over::<ExternalPaths>(|style, _, _, _| style.bg(rgb(0xf3f7ff)))
                        .on_drop(cx.listener(|view, files: &ExternalPaths, window, cx| {
                            view.drop_files(files, window, cx)
                        }))
                },
            )
            .child(
                div()
                    .flex_shrink_0()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .px(px(32.0))
                    .pt_6()
                    .pb_3()
                    .child(
                        div()
                            .text_size(px(27.0))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(page.title()),
                    )
                    .when_some(self.startup_error.as_ref(), |header, error| {
                        header.child(div().text_sm().text_color(rgb(0xa52d35)).child(tr_format!(
                            "无法读取签名配置：{error}",
                            "Could not load signing profiles: {error}"
                        )))
                    })
                    .when_some(self.busy, |header, status| {
                        header.child(div().text_sm().text_color(rgb(BLUE)).child(status))
                    })
                    .when_some(self.notice.as_ref(), |header, (ok, message)| {
                        header.child(
                            div()
                                .id("notice")
                                .max_h(px(104.0))
                                .overflow_y_scroll()
                                .rounded_md()
                                .px_3()
                                .py_2()
                                .bg(rgb(if *ok { 0xeaf6f2 } else { 0xfdf0f1 }))
                                .text_sm()
                                .text_color(rgb(if *ok { 0x216a50 } else { 0xa52d35 }))
                                .child(
                                    div()
                                        .flex()
                                        .items_start()
                                        .justify_between()
                                        .gap_3()
                                        .child(
                                            div()
                                                .min_w_0()
                                                .flex_1()
                                                .whitespace_normal()
                                                .child(message.clone()),
                                        )
                                        .child(self.copy_action(
                                            "notice-message",
                                            message.clone(),
                                            cx,
                                        )),
                                ),
                        )
                    }),
            )
            .child(
                div()
                    .id((
                        if editing { "form-body" } else { "page-body" },
                        page as usize,
                    ))
                    .min_h_0()
                    .flex_1()
                    .overflow_y_scroll()
                    .px(px(32.0))
                    .pt_2()
                    .pb_6()
                    .child(body),
            );

        div()
            .size_full()
            .flex()
            .tab_group()
            .on_key_down(|event, window, cx| {
                if event.keystroke.key == "tab" {
                    if event.keystroke.modifiers.shift {
                        window.focus_prev(cx);
                    } else {
                        window.focus_next(cx);
                    }
                    cx.stop_propagation();
                }
            })
            .bg(gpui::white())
            .when(cfg!(windows), |view| view.font_family("Microsoft YaHei UI"))
            .text_size(px(15.0))
            .text_color(rgb(INK))
            .child(
                div()
                    .w(px(176.0))
                    .flex_shrink_0()
                    .p_4()
                    .pt_7()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .bg(rgb(0xf3f7fc))
                    .border_r_1()
                    .border_color(rgb(BORDER))
                    .child(
                        div()
                            .ml_3()
                            .mb_6()
                            .text_size(px(19.0))
                            .font_weight(FontWeight::BOLD)
                            .child("SignerTools"),
                    )
                    .children(
                        [Page::Sign, Page::Verify, Page::Keys, Page::Settings].map(|item| {
                            div()
                                .id(item.title())
                                .tab_index(item as isize)
                                .px_3()
                                .py_2()
                                .rounded_md()
                                .border_1()
                                .border_color(gpui::transparent_black())
                                .cursor_pointer()
                                .focus(|style| style.border_color(rgb(BLUE)))
                                .when(item == page, |row| {
                                    row.bg(rgb(SELECTED))
                                        .text_color(rgb(BLUE))
                                        .font_weight(FontWeight::SEMIBOLD)
                                })
                                .when(item != page, |row| {
                                    row.hover(|style| style.bg(rgb(SELECTED)))
                                })
                                .on_click(cx.listener(move |view, _, _, cx| {
                                    if view.page != item {
                                        if view.page == Page::Keys && view.busy.is_none() {
                                            view.keys.cancel_form();
                                        }
                                        view.page = item;
                                        view.notice = None;
                                        cx.notify();
                                    }
                                }))
                                .child(item.title())
                        }),
                    ),
            )
            .child(workspace)
    }
}

fn section_title(label: impl Into<gpui::SharedString>) -> gpui::Div {
    div().font_weight(FontWeight::SEMIBOLD).child(label.into())
}

impl SignerTools {
    pub(crate) fn digest_format(&self) -> DigestFormat {
        DigestFormat {
            uppercase: self.uppercase,
            colon: self.colon,
        }
    }

    fn copy_text(&mut self, id: String, value: String, cx: &mut Context<Self>) {
        if value.is_empty() {
            return;
        }
        cx.write_to_clipboard(ClipboardItem::new_string(value));
        self.copied_key = Some(id.clone());
        cx.notify();
        cx.spawn(async move |this, cx| {
            cx.background_executor()
                .timer(Duration::from_millis(1600))
                .await;
            let _ = this.update(cx, |view, cx| {
                if view.copied_key.as_deref() == Some(id.as_str()) {
                    view.copied_key = None;
                    cx.notify();
                }
            });
        })
        .detach();
    }

    pub(crate) fn copy_action(
        &self,
        id: impl Into<String>,
        value: impl Into<String>,
        cx: &Context<Self>,
    ) -> gpui::Stateful<gpui::Div> {
        self.copy_action_named(id, tr("复制", "Copy"), value, cx)
    }

    pub(crate) fn copy_action_named(
        &self,
        id: impl Into<String>,
        label: &'static str,
        value: impl Into<String>,
        cx: &Context<Self>,
    ) -> gpui::Stateful<gpui::Div> {
        let id = id.into();
        let value = value.into();
        let copied = self.copied_key.as_deref() == Some(id.as_str());
        div()
            .id(SharedString::from(format!("copy-{id}")))
            .flex_shrink_0()
            .cursor_pointer()
            .px_1()
            .rounded_sm()
            .text_size(px(12.0))
            .text_color(rgb(if copied { SUCCESS } else { BLUE }))
            .hover(|style| style.bg(rgb(0xeaf1ff)))
            .child(if copied {
                tr("已复制", "Copied")
            } else {
                label
            })
            .on_click(
                cx.listener(move |view, _, _, cx| view.copy_text(id.clone(), value.clone(), cx)),
            )
    }

    pub(crate) fn render_digest_options(&self, cx: &Context<Self>) -> gpui::Div {
        div()
            .flex()
            .items_center()
            .gap_4()
            .child(
                Checkbox::new("digest-uppercase")
                    .label(tr("大写", "Uppercase"))
                    .checked(self.uppercase)
                    .on_click(cx.listener(|view, checked, _, cx| {
                        view.uppercase = *checked;
                        cx.notify();
                    })),
            )
            .child(
                Checkbox::new("digest-colon")
                    .label(tr("添加 : 号", "Add colons"))
                    .checked(self.colon)
                    .on_click(cx.listener(|view, checked, _, cx| {
                        view.colon = *checked;
                        cx.notify();
                    })),
            )
    }

    pub(crate) fn render_detail_groups(
        &self,
        key: &str,
        groups: &[DetailGroup],
        cx: &Context<Self>,
    ) -> gpui::Div {
        let format = self.digest_format();
        div()
            .flex()
            .flex_col()
            .gap_3()
            .children(groups.iter().enumerate().map(|(group_index, group)| {
                let mut rows = div().flex().flex_col().px_3().py_1();
                for (row_index, item) in group.rows.iter().enumerate() {
                    let shown = if item.digest {
                        format.apply(&item.value)
                    } else {
                        item.value.clone()
                    };
                    let copy_id = format!("{key}-{group_index}-{row_index}");
                    rows = rows.child(
                        div()
                            .py_2()
                            .when(row_index > 0, |row| {
                                row.border_t_1().border_color(rgb(BORDER))
                            })
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .gap_3()
                                    .when(item.label.is_empty(), |header| header.justify_end())
                                    .when(!item.label.is_empty(), |header| {
                                        header.child(
                                            div()
                                                .text_sm()
                                                .text_color(rgb(MUTED))
                                                .child(item.label.clone()),
                                        )
                                    })
                                    .child(self.copy_action(copy_id, shown.clone(), cx)),
                            )
                            .child(
                                div()
                                    .whitespace_normal()
                                    .text_size(px(14.0))
                                    .when(item.digest, |value| {
                                        value.when(cfg!(windows), |value| {
                                            value.font_family("Consolas")
                                        })
                                    })
                                    .child(shown),
                            ),
                    );
                }
                if let Some(extra) = &group.extra {
                    let copy_id = format!("{key}-{group_index}-extra");
                    let raw_output = group.title.is_none() && group.rows.is_empty();
                    let extra_label = if raw_output {
                        tr("原始输出", "Raw output")
                    } else {
                        tr("扩展信息", "Extensions")
                    };
                    rows = rows.child(
                        div()
                            .py_2()
                            .when(!group.rows.is_empty(), |section| {
                                section.border_t_1().border_color(rgb(BORDER))
                            })
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .gap_3()
                                    .child(
                                        div().text_sm().text_color(rgb(MUTED)).child(extra_label),
                                    )
                                    .child(self.copy_action(copy_id, extra.clone(), cx)),
                            )
                            .child(
                                div()
                                    .id(SharedString::from(format!("{key}-extra-{group_index}")))
                                    .max_h(px(180.0))
                                    .overflow_y_scroll()
                                    .text_size(px(12.0))
                                    .text_color(rgb(MUTED))
                                    .when(cfg!(windows), |value| value.font_family("Consolas"))
                                    .children(
                                        extra.lines().filter(|line| !line.trim().is_empty()).map(
                                            |line| {
                                                div()
                                                    .whitespace_nowrap()
                                                    .child(line.trim().to_owned())
                                            },
                                        ),
                                    ),
                            ),
                    );
                }
                let mut card = div()
                    .rounded_md()
                    .border_1()
                    .border_color(rgb(BORDER))
                    .overflow_hidden();
                if let Some(title) = &group.title {
                    card = card.child(
                        div()
                            .px_3()
                            .py_2()
                            .bg(rgb(0xf3f7fc))
                            .border_b_1()
                            .border_color(rgb(BORDER))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_size(px(14.0))
                            .child(title.clone()),
                    );
                }
                card.child(rows)
            }))
    }

    pub(crate) fn render_warnings(
        &self,
        warnings: &[SignerWarning],
        cx: &Context<Self>,
    ) -> gpui::Div {
        let open = self.warnings_open;
        let mut card = div()
            .rounded_md()
            .border_1()
            .border_color(rgb(WARNING_BORDER))
            .overflow_hidden()
            .child(
                div()
                    .id("verification-warnings-toggle")
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .px_3()
                    .py_2()
                    .bg(rgb(WARNING_BG))
                    .cursor_pointer()
                    .hover(|style| style.bg(rgb(0xf9edd4)))
                    .on_click(cx.listener(|view, _, _, cx| {
                        view.warnings_open = !view.warnings_open;
                        cx.notify();
                    }))
                    .child(
                        div()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(WARNING_TEXT))
                            .child(tr_format!(
                                "警告信息（{} 条）",
                                "Warnings ({})",
                                warnings.len()
                            )),
                    )
                    .child(
                        div()
                            .text_sm()
                            .text_color(rgb(WARNING_TEXT))
                            .child(if open {
                                tr("收起", "Collapse")
                            } else {
                                tr("展开", "Expand")
                            }),
                    ),
            );
        if open {
            card = card.child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .px_3()
                    .py_2()
                    .border_t_1()
                    .border_color(rgb(WARNING_BORDER))
                    .bg(gpui::white())
                    .children(warnings.iter().enumerate().map(|(index, warning)| {
                        let (level, color) = match warning.level {
                            WarningLevel::Error => (tr("错误", "Error"), 0xa52d35),
                            WarningLevel::Warning => (tr("警告", "Warning"), WARNING_TEXT),
                        };
                        div()
                            .flex()
                            .items_start()
                            .gap_2()
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .text_size(px(12.0))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(color))
                                    .child(level),
                            )
                            .child(
                                div()
                                    .min_w_0()
                                    .flex_1()
                                    .whitespace_normal()
                                    .text_size(px(13.0))
                                    .child(warning.message.clone()),
                            )
                            .child(self.copy_action(
                                format!("verification-warning-{index}"),
                                warning.message.clone(),
                                cx,
                            ))
                    })),
            );
        }
        card
    }

    fn render_verify(&self, cx: &Context<Self>) -> gpui::Div {
        let busy = self.busy.is_some();
        div()
            .flex()
            .flex_col()
            .gap_4()
            .child(
                div()
                    .flex()
                    .gap_2()
                    .child(
                        action(
                            "open-verification",
                            tr("打开文件", "Open file"),
                            true,
                            busy,
                        )
                        .on_click(cx.listener(|view, _, window, cx| {
                            view.choose(Picker::Verify, window, cx)
                        })),
                    )
                    .when(self.verification.is_some() || self.keystore.is_some(), |row| {
                        row.child(
                            action(
                                "close-verification",
                                tr("关闭当前文件", "Close file"),
                                false,
                                busy,
                            )
                            .on_click(cx.listener(|view, _, _, cx| {
                                view.verification = None;
                                view.keystore = None;
                                view.notice = None;
                                view.warnings_open = false;
                                view.copied_key = None;
                                cx.notify();
                            })),
                        )
                    }),
            )
            .when(self.verification.is_none() && self.keystore.is_none(), |view| {
                view.child(
                    div()
                        .px_4()
                        .py_5()
                        .rounded_md()
                        .border_1()
                        .border_color(rgb(BORDER))
                        .bg(rgb(0xf3f7fc))
                        .flex()
                        .flex_col()
                        .gap_2()
                        .child(
                            div()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(INK))
                                .child(tr("支持的文件格式", "Supported files")),
                        )
                        .child(
                            div()
                                .text_sm()
                                .text_color(rgb(MUTED))
                                .child(tr("APK、AAB — 校验应用签名并显示证书指纹", "APK and AAB files — Check signatures and view certificate fingerprints.")),
                        )
                        .child(
                            div()
                                .text_sm()
                                .text_color(rgb(MUTED))
                                .child(tr(
                                    "jks、keystore — 查看密钥库中的证书与私钥条目（需 storePassword）",
                                    "JKS and keystore files — Enter the keystore password to view certificates and private key entries.",
                                )),
                        )
                        .child(
                            div()
                                .text_sm()
                                .text_color(rgb(BLUE))
                                .pt_1()
                                .child(tr("将单个文件拖到这里，或点击上方「打开文件」选择。", "Drop one file here or select Open file.")),
                        ),
                )
            })
            .when_some(self.keystore.as_ref(), |view, inspect| {
                let password = inspect.password.clone();
                let path = inspect.path.display().to_string();
                view.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_3()
                        .border_t_1()
                        .border_color(rgb(BORDER))
                        .pt_4()
                        .child(
                            div()
                                .font_weight(FontWeight::SEMIBOLD)
                                .child(tr("查看密钥库条目", "View keystore entries")),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap_3()
                                .child(
                                    div()
                                        .min_w_0()
                                        .flex_1()
                                        .text_sm()
                                        .text_color(rgb(MUTED))
                                        .whitespace_normal()
                                        .child(path.clone()),
                                )
                                .child(self.copy_action_named(
                                    "keystore-inspect-path",
                                    tr("复制路径", "Copy path"),
                                    path,
                                    cx,
                                )),
                        )
                        .child(
                            div()
                                .flex()
                                .items_end()
                                .gap_2()
                                .child(
                                    div()
                                        .min_w_0()
                                        .flex_1()
                                        .flex()
                                        .flex_col()
                                        .gap_1()
                                        .child(
                                            div().text_sm().child(tr("storePassword", "Keystore password")),
                                        )
                                        .child(Input::new(&password).aria_label(tr("storePassword", "Keystore password"))),
                                )
                                .child(
                                    action("inspect-keystore", tr("查看条目", "View entries"), true, busy).on_click(
                                        cx.listener(|view, _, _, cx| view.inspect_keystore(cx)),
                                    ),
                                ),
                        ),
                )
            })
            .when_some(self.verification.as_ref(), |_, result| {
                let all_text = result.formatted_text(self.digest_format());
                let has_digest = result.has_digest();
                let mut block = div()
                    .flex()
                    .flex_col()
                    .gap_3()
                    .border_t_1()
                    .border_color(rgb(BORDER))
                    .pt_4()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_size(px(18.0))
                                    .child(result.status()),
                            )
                            .child(self.copy_action(
                                "verification-status",
                                result.status().to_owned(),
                                cx,
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap_3()
                            .child(
                                div()
                                    .min_w_0()
                                    .flex_1()
                                    .text_color(rgb(MUTED))
                                    .whitespace_normal()
                                    .child(result.file.clone()),
                            )
                            .child(self.copy_action_named(
                                "verification-file",
                                tr("复制路径", "Copy path"),
                                result.file.clone(),
                                cx,
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap_3()
                            .child(if has_digest {
                                self.render_digest_options(cx)
                            } else {
                                div()
                            })
                            .child(self.copy_action_named(
                                "verification-all",
                                tr("复制全部", "Copy all"),
                                all_text,
                                cx,
                            )),
                    );
                if !result.warnings.is_empty() {
                    block = block.child(self.render_warnings(&result.warnings, cx));
                }
                block.child(self.render_detail_groups("verification", &result.groups, cx))
            })
    }

    fn set_language(&mut self, locale: &str, cx: &mut Context<Self>) {
        gpui_component::set_locale(locale);
        if let Some(result) = &mut self.verification {
            result.refresh_groups();
        }
        self.notice = language::save(locale).err().map(|error| {
            (
                false,
                tr_format!(
                    "无法保存语言设置：{error}",
                    "Could not save the language setting: {error}"
                ),
            )
        });
        cx.notify();
    }

    fn render_settings(&self, cx: &Context<Self>) -> gpui::Div {
        div()
            .flex()
            .flex_col()
            .gap_5()
            .child(
                div().flex().flex_col().gap_2()
                    .child(section_title(tr("语言 / Language", "Language / 语言")))
                    .child(div().flex().gap_2().children(
                        [(language::EN, "English"), (language::ZH, "简体中文")].map(|(locale, label)| {
                            let selected = &*gpui_component::locale() == locale;
                            action(locale, label, selected, self.busy.is_some())
                                .on_click(cx.listener(move |view, _, _, cx| {
                                    view.set_language(locale, cx);
                                }))
                        })
                    )),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(section_title(tr("关于", "About")))
                    .child(
                        div()
                            .text_sm()
                            .text_color(rgb(MUTED))
                            .child(tr(
                                "SignerTools 是一款 Android 桌面签名工具，支持 APK、AAB 的单个与批量签名、独立验签，以及 JKS、PKCS#12 签名密钥的导入与创建。",
                                "SignerTools signs and verifies Android apps. Sign one or more APKs or AABs at once, or create and import JKS and PKCS#12 keystores.",
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_3()
                            .child(
                                div()
                                    .text_sm()
                                    .text_color(rgb(MUTED))
                                    .child(tr("当前版本", "Version")),
                            )
                            .child(div().text_sm().child(APP_VERSION)),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(section_title(tr("开源地址", "Source code")))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .id("repository-link")
                                    .text_sm()
                                    .text_color(rgb(BLUE))
                                    .cursor_pointer()
                                    .hover(|style| style.underline())
                                    .on_click(cx.listener(|_, _, _, cx| {
                                        cx.open_url(REPOSITORY_URL);
                                    }))
                                    .child(REPOSITORY_URL),
                            )
                            .child(self.copy_action_named(
                                "copy-repository-url",
                                tr("复制链接", "Copy link"),
                                REPOSITORY_URL,
                                cx,
                            )),
                    )
                    .child(
                        div()
                            .text_sm()
                            .text_color(rgb(MUTED))
                            .child(tr("源码采用 MIT 许可证，欢迎反馈问题与贡献。", "SignerTools is available under the MIT license. Issues and contributions are welcome.")),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(section_title(tr("数据存储", "Data storage")))
                    .child(
                        div()
                            .text_sm()
                            .text_color(rgb(MUTED))
                            .child(tr(
                                "签名配置和密钥库保存在应用目录下的 ./data/keystores；storePassword 与 keyPassword 通过系统凭据库加密保存，不会以明文写入磁盘。",
                                "SignerTools saves profiles and keystores in ./data/keystores inside the app folder. It stores passwords in your system credential manager.",
                            )),
                    ),
            )
    }
}

fn action(
    id: impl Into<gpui::ElementId>,
    label: impl Into<gpui::SharedString>,
    primary: bool,
    disabled: bool,
) -> gpui_component::button::Button {
    use gpui_component::{
        Disableable,
        button::{Button, ButtonVariants},
    };
    Button::new(id)
        .label(label)
        .when(primary, |button| button.primary())
        .disabled(disabled)
}

fn main() {
    gpui_platform::application().run(|cx: &mut App| {
        gpui_component::init(cx);
        language::init();
        Theme::update(cx, |theme| {
            theme.colors.primary = rgb(BLUE).into();
            theme.colors.button_primary = rgb(BLUE).into();
            theme.colors.button_primary_hover = rgb(0x1c4fae).into();
            theme.colors.button_primary_active = rgb(0x17428f).into();
            theme.colors.button_primary_foreground = gpui::white();
        });
        let bounds = Bounds::centered(None, size(px(960.0), px(700.0)), cx);
        let opening = cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                window_min_size: Some(size(px(760.0), px(520.0))),
                titlebar: Some(TitlebarOptions {
                    title: Some("SignerTools".into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
            |window, cx| {
                let view = cx.new(|_| SignerTools::new());
                cx.new(|cx| Root::new(view, window, cx))
            },
        );
        cx.spawn(async move |cx| {
            if let Err(error) = opening.await {
                eprintln!("Unable to open SignerTools: {error:#}");
                cx.update(|cx| cx.quit());
            }
        })
        .detach();
        cx.on_window_closed(|cx, _| {
            if cx.windows().is_empty() {
                cx.quit();
            }
        })
        .detach();
        cx.activate(true);
    });
}
