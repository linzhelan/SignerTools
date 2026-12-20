use crate::language::tr;
use crate::{
    BLUE, BORDER, MUTED, Page, Picker, SignerTools, action,
    profiles::{KeystoreFormat, NewKeystore, Passwords, Profile, Profiles, certificate_fields},
    section_title,
    signing::ApkSchemes,
    verification,
};
use gpui::{
    Context, Div, Entity, Focusable, FontWeight, PromptButton, PromptLevel, Window, div,
    prelude::*, rgb,
};
use gpui_component::{
    Disableable,
    input::{Input, InputState},
    switch::Switch,
};
use std::{io, path::PathBuf};
use uuid::Uuid;

#[derive(Default)]
pub struct KeysPage {
    form: Option<KeyForm>,
    details: Option<Uuid>,
}

enum KeyForm {
    Import {
        file: PathBuf,
        credentials: CredentialFields,
        alias: Entity<InputState>,
        aliases: Vec<String>,
    },
    Create(Box<CreateForm>),
    Credentials {
        id: Uuid,
        fields: CredentialFields,
        return_to_sign: bool,
    },
    Rename {
        id: Uuid,
        name: Entity<InputState>,
    },
    Schemes {
        id: Uuid,
        custom: bool,
        schemes: ApkSchemes,
    },
}

struct CredentialFields {
    store: Entity<InputState>,
    key: Entity<InputState>,
}

impl CredentialFields {
    fn new(window: &mut Window, cx: &mut Context<SignerTools>) -> Self {
        Self {
            store: cx.new(|cx| InputState::new(window, cx).masked(true)),
            key: cx.new(|cx| InputState::new(window, cx).masked(true)),
        }
    }

    fn read(&self, cx: &Context<SignerTools>) -> Passwords {
        Passwords {
            store: self.store.read(cx).value().to_string(),
            key: self.key.read(cx).value().to_string(),
        }
    }
}

struct CreateForm {
    format: KeystoreFormat,
    name: Entity<InputState>,
    alias: Entity<InputState>,
    years: Entity<InputState>,
    credentials: CredentialFields,
    store_confirmation: Entity<InputState>,
    key_confirmation: Entity<InputState>,
    subject: [Entity<InputState>; 6],
    show_subject: bool,
    export_path: Option<PathBuf>,
}

impl KeysPage {
    pub fn start_import(
        &mut self,
        file: PathBuf,
        window: &mut Window,
        cx: &mut Context<SignerTools>,
    ) {
        let credentials = CredentialFields::new(window, cx);
        credentials
            .store
            .read(cx)
            .focus_handle(cx)
            .focus(window, cx);
        self.form = Some(KeyForm::Import {
            file,
            credentials,
            alias: cx.new(|cx| InputState::new(window, cx)),
            aliases: Vec::new(),
        });
        self.details = None;
    }

    pub fn cancel_form(&mut self) {
        self.form = None;
    }

    pub fn is_editing(&self) -> bool {
        self.form.is_some()
    }
}

fn field(label: &'static str, state: &Entity<InputState>, required: bool, disabled: bool) -> Div {
    div()
        .min_w_0()
        .flex_1()
        .flex()
        .flex_col()
        .gap_1()
        .child(
            div()
                .flex()
                .gap_1()
                .text_sm()
                .child(label)
                .when(required, |label| {
                    label.child(div().text_color(rgb(BLUE)).child("*"))
                }),
        )
        .child(Input::new(state).aria_label(label).disabled(disabled))
}

fn form_row() -> Div {
    div().flex().gap_3()
}

fn form_actions() -> Div {
    div()
        .flex()
        .justify_end()
        .gap_2()
        .border_t_1()
        .border_color(rgb(BORDER))
        .pt_4()
}

impl SignerTools {
    fn lookup_aliases(&mut self, cx: &mut Context<Self>) {
        let Some(KeyForm::Import {
            file,
            credentials,
            aliases,
            ..
        }) = &mut self.keys.form
        else {
            return;
        };
        let file = file.clone();
        aliases.clear();
        let password = credentials.store.read(cx).value().to_string();
        if password.is_empty() {
            self.notice = Some((
                false,
                tr("请填写 storePassword。", "Enter the keystore password.").into(),
            ));
            cx.notify();
            return;
        }
        self.work(
            tr("正在读取 keyAlias…", "Reading key aliases…"),
            cx,
            move || Profiles::aliases(&file, &password),
            |view, discovered| {
                if let Some(KeyForm::Import { aliases, .. }) = &mut view.keys.form {
                    *aliases = discovered;
                }
            },
        );
    }

    fn import_profile(&mut self, cx: &mut Context<Self>) {
        let (
            Some(store),
            Some(KeyForm::Import {
                file,
                credentials,
                alias,
                ..
            }),
        ) = (self.store.clone(), &self.keys.form)
        else {
            return;
        };
        let alias = alias.read(cx).value().to_string();
        let name = file
            .file_stem()
            .map_or_else(|| alias.clone(), |name| name.to_string_lossy().into_owned());
        let file = file.clone();
        let passwords = credentials.read(cx);
        self.work(
            tr("正在导入密钥库…", "Importing keystore…"),
            cx,
            move || store.import(&file, name, alias, &passwords),
            Self::add_profile,
        );
    }

    fn begin_create(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let name = cx.new(|cx| InputState::new(window, cx));
        name.read(cx).focus_handle(cx).focus(window, cx);
        self.keys.form = Some(KeyForm::Create(Box::new(CreateForm {
            format: KeystoreFormat::Jks,
            name,
            alias: cx.new(|cx| InputState::new(window, cx).default_value("release")),
            years: cx.new(|cx| InputState::new(window, cx).default_value("25")),
            credentials: CredentialFields::new(window, cx),
            store_confirmation: cx.new(|cx| InputState::new(window, cx).masked(true)),
            key_confirmation: cx.new(|cx| InputState::new(window, cx).masked(true)),
            subject: std::array::from_fn(|index| {
                cx.new(|cx| {
                    let input = InputState::new(window, cx);
                    match index {
                        0 => input
                            .placeholder(tr("默认使用配置名称", "Defaults to the profile name")),
                        5 => input.placeholder(tr("例如 CN", "e.g. US")),
                        _ => input,
                    }
                })
            }),
            show_subject: false,
            export_path: None,
        })));
        self.keys.details = None;
        self.notice = None;
        cx.notify();
    }

    fn create_profile(&mut self, cx: &mut Context<Self>) {
        let (Some(store), Some(KeyForm::Create(form))) = (self.store.clone(), &self.keys.form)
        else {
            return;
        };
        let passwords = form.credentials.read(cx);
        if passwords.store != form.store_confirmation.read(cx).value().as_str()
            || (form.format == KeystoreFormat::Jks
                && passwords.key != form.key_confirmation.read(cx).value().as_str())
        {
            self.notice = Some((
                false,
                tr(
                    "请核对 storePassword 和 keyPassword 的确认输入。",
                    "Make sure each password matches its confirmation.",
                )
                .into(),
            ));
            cx.notify();
            return;
        }
        let Ok(years) = form.years.read(cx).value().trim().parse::<u32>() else {
            self.notice = Some((
                false,
                tr("请输入整数有效期（年）。", "Enter a whole number of years.").into(),
            ));
            cx.notify();
            return;
        };
        let options = NewKeystore {
            name: form.name.read(cx).value().trim().to_owned(),
            alias: form.alias.read(cx).value().to_string(),
            passwords: if form.format == KeystoreFormat::Pkcs12 {
                Passwords {
                    key: passwords.store.clone(),
                    ..passwords
                }
            } else {
                passwords
            },
            format: form.format,
            years,
            subject: form
                .subject
                .each_ref()
                .map(|field| field.read(cx).value().trim().to_owned()),
        };
        let path = form.export_path.clone();
        self.work(
            tr("正在创建签名密钥…", "Creating signing key…"),
            cx,
            move || {
                let profile = store.create(options)?;
                let exported = path.map(|path| store.export(profile.id, &path).map(|()| path));
                Ok::<_, io::Error>((profile, exported))
            },
            |view, (profile, exported)| {
                view.add_profile(profile);
                if let Some(exported) = exported {
                    view.notice = Some(match exported {
                        Ok(path) => (
                            true,
                            tr_format!("已创建签名配置。副本位置  {}", "Profile created. Copy saved to {}", path.display()),
                        ),
                        Err(error) => (
                            false,
                            tr_format!("已创建签名配置，副本保存失败。可在证书详情中找到密钥库。\n{error}", "Profile created, but the copy could not be saved. Open Certificate to find the keystore.\n{error}"
                            ),
                        ),
                    });
                }
            },
        );
    }

    fn choose_keystore_export(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(KeyForm::Create(form)) = &self.keys.form else {
            return;
        };
        let extension = form.format.extension();
        let name = format!("signing.{extension}");
        let directory = form
            .export_path
            .as_deref()
            .and_then(|path| path.parent())
            .map(PathBuf::from)
            .or_else(|| {
                directories::UserDirs::new().and_then(|dirs| dirs.document_dir().map(PathBuf::from))
            })
            .or_else(|| std::env::current_dir().ok())
            .unwrap_or_else(|| PathBuf::from("."));
        let current_form = form.name.clone();
        let dialog = cx.prompt_for_new_path(&directory, Some(&name));
        cx.spawn_in(window, async move |this, cx| {
            let selected = dialog.await;
            let _ = this.update_in(cx, |view, _, cx| {
                if let Some(KeyForm::Create(form)) = &mut view.keys.form
                    && form.name == current_form
                {
                    match selected {
                        Ok(Ok(Some(mut path))) => {
                            if path.extension().is_none() {
                                path.set_extension(extension);
                            }
                            if path.exists() {
                                view.notice = Some((
                                    false,
                                    tr(
                                        "请选择新的文件名，已有密钥库会保留。",
                                        "Choose a new file name to keep the existing keystore.",
                                    )
                                    .into(),
                                ));
                            } else {
                                form.export_path = Some(path);
                                view.notice = None;
                            }
                        }
                        Ok(Ok(None)) => return,
                        _ => {
                            view.notice = Some((
                                false,
                                tr(
                                    "无法打开保存位置选择器。",
                                    "Could not open the save dialog.",
                                )
                                .into(),
                            ))
                        }
                    }
                    cx.notify();
                }
            });
        })
        .detach();
    }

    pub(crate) fn begin_credentials(
        &mut self,
        id: Uuid,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let fields = CredentialFields::new(window, cx);
        fields.store.read(cx).focus_handle(cx).focus(window, cx);
        self.keys.form = Some(KeyForm::Credentials {
            id,
            fields,
            return_to_sign: self.page == Page::Sign,
        });
        self.keys.details = None;
        self.page = Page::Keys;
        self.notice = None;
        cx.notify();
    }

    fn save_credentials(&mut self, cx: &mut Context<Self>) {
        let (
            Some(store),
            Some(KeyForm::Credentials {
                id,
                fields,
                return_to_sign,
            }),
        ) = (self.store.clone(), &self.keys.form)
        else {
            return;
        };
        let profile = self
            .profiles
            .iter()
            .find(|profile| profile.id == *id)
            .expect("profile being edited exists")
            .clone();
        let passwords = fields.read(cx);
        let return_to_sign = *return_to_sign;
        self.work(
            tr("正在验证签名凭据…", "Checking signing credentials…"),
            cx,
            move || store.update_credentials(&profile, &passwords),
            move |view, ()| {
                view.keys.cancel_form();
                if return_to_sign && view.page == Page::Keys {
                    view.page = Page::Sign;
                }
                view.notice = Some((
                    true,
                    tr("签名凭据已更新。", "Signing credentials updated.").into(),
                ));
            },
        );
    }

    fn add_profile(&mut self, profile: Profile) {
        self.signing.selected = Some(profile.id);
        self.profiles.push(profile);
        self.keys.cancel_form();
        self.notice = Some((
            true,
            tr(
                "签名配置已保存，可在签名页选用。",
                "Profile saved. You can now select it on the Sign page.",
            )
            .into(),
        ));
    }

    fn rename_profile(&mut self, cx: &mut Context<Self>) {
        let (Some(store), Some(KeyForm::Rename { id, name })) =
            (self.store.clone(), &self.keys.form)
        else {
            return;
        };
        let mut profile = self
            .profiles
            .iter()
            .find(|profile| profile.id == *id)
            .expect("profile being renamed exists")
            .clone();
        profile.name = name.read(cx).value().trim().to_owned();
        if profile.name.is_empty() {
            self.notice = Some((
                false,
                tr("请输入显示名称。", "Enter a display name.").into(),
            ));
            cx.notify();
            return;
        }
        self.save_profile(store, profile, cx);
    }

    fn save_schemes(&mut self, cx: &mut Context<Self>) {
        let (
            Some(store),
            Some(KeyForm::Schemes {
                id,
                custom,
                schemes,
            }),
        ) = (self.store.clone(), &self.keys.form)
        else {
            return;
        };
        let mut profile = self
            .profiles
            .iter()
            .find(|profile| profile.id == *id)
            .expect("profile being edited exists")
            .clone();
        profile.apk_schemes = custom.then_some(*schemes);
        if let Some(schemes) = profile.apk_schemes
            && let Err(error) = schemes.validate()
        {
            self.notice = Some((false, error.to_string()));
            cx.notify();
            return;
        }
        self.save_profile(store, profile, cx);
    }

    fn save_profile(&mut self, store: Profiles, profile: Profile, cx: &mut Context<Self>) {
        self.work(
            tr("正在保存签名配置…", "Saving profile…"),
            cx,
            move || {
                store.save(&profile)?;
                Ok::<_, io::Error>(profile)
            },
            |view, updated| {
                if let Some(profile) = view
                    .profiles
                    .iter_mut()
                    .find(|profile| profile.id == updated.id)
                {
                    *profile = updated;
                }
                view.keys.cancel_form();
            },
        );
    }

    fn remove_profile(&mut self, id: Uuid, window: &mut Window, cx: &mut Context<Self>) {
        let Some(store) = self.store.clone() else {
            return;
        };
        let decision = window.prompt(
            PromptLevel::Warning,
            tr("移除签名配置？", "Remove this signing profile?"),
            Some(tr(
                "应用数据目录中的密钥库文件会保留。",
                "The keystore file will remain in the app data folder.",
            )),
            &[
                PromptButton::ok(tr("移除配置", "Remove profile")),
                PromptButton::cancel(tr("取消", "Cancel")),
            ],
            cx,
        );
        cx.spawn(async move |this, cx| {
            if decision.await != Ok(0) {
                return;
            }
            let _ = this.update(cx, |view, cx| {
                view.work(
                    tr("正在移除配置…", "Removing profile…"),
                    cx,
                    move || {
                        store.remove(id)?;
                        Ok::<_, io::Error>(Passwords::forget(id).err())
                    },
                    move |view, credential_error| {
                        view.profiles.retain(|profile| profile.id != id);
                        if view.signing.selected == Some(id) {
                            view.signing.selected = None;
                        }
                        view.keys.details = None;
                        view.keys.cancel_form();
                        view.notice = Some(
                            credential_error
                                .map_or((true, tr("已移除签名配置。", "Signing profile removed.").into()), |error| {
                                    (false, tr_format!(
                                        "已移除配置。系统凭据清除失败：{error}",
                                        "Profile removed, but the saved credentials could not be cleared: {error}",
                                    ))
                                }),
                        );
                    },
                );
            });
        })
        .detach();
    }

    pub(crate) fn render_keys(&self, cx: &Context<Self>) -> Div {
        if let Some(form) = &self.keys.form {
            return self.render_key_form(form, cx);
        }
        let busy = self.busy.is_some();
        let inactive = busy || self.store.is_none();
        let body = div().flex().flex_col().gap_4().child(
            div()
                .flex()
                .gap_2()
                .child(
                    action(
                        "import-key",
                        tr("导入密钥库", "Import keystore"),
                        true,
                        inactive,
                    )
                    .on_click(
                        cx.listener(|view, _, window, cx| view.choose(Picker::Import, window, cx)),
                    ),
                )
                .child(
                    action("new-key", tr("新建密钥库", "New keystore"), false, inactive)
                        .on_click(cx.listener(|view, _, window, cx| view.begin_create(window, cx))),
                ),
        );

        body.when(self.profiles.is_empty(), |view| {
            view.child(div().text_color(rgb(MUTED)).child(tr(
                "导入已有密钥库，或创建新的签名密钥。",
                "Import an existing keystore or create a new signing key.",
            )))
        })
        .children(self.profiles.iter().enumerate().map(|(index, profile)| {
            let id = profile.id;
            let name = profile.name.clone();
            let modes = profile.apk_schemes;
            let label = modes.map_or_else(
                || tr("自动", "Automatic").to_owned(),
                |schemes| {
                    ApkSchemes::NAMES
                        .into_iter()
                        .zip(schemes.enabled())
                        .filter_map(|(name, enabled)| enabled.then_some(name))
                        .collect::<Vec<_>>()
                        .join(" / ")
                },
            );
            div()
                .flex()
                .flex_col()
                .gap_2()
                .border_t_1()
                .border_color(rgb(BORDER))
                .pt_3()
                .child(
                    div()
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(profile.name.clone()),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(div().text_color(rgb(MUTED)).child(tr_format!(
                            "keyAlias  {}",
                            "Key alias  {}",
                            profile.alias
                        )))
                        .child(self.copy_action(
                            format!("profile-alias-{id}"),
                            profile.alias.clone(),
                            cx,
                        )),
                )
                .child(div().text_color(rgb(MUTED)).child(tr_format!(
                    "APK 签名模式  {label}",
                    "APK signing mode  {label}"
                )))
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .gap_2()
                        .child(
                            action(
                                ("apk-schemes", index),
                                tr("签名模式", "Signing mode"),
                                false,
                                busy,
                            )
                            .on_click(cx.listener(
                                move |view, _, _, cx| {
                                    view.keys.form = Some(KeyForm::Schemes {
                                        id,
                                        custom: modes.is_some(),
                                        schemes: modes.unwrap_or_default(),
                                    });
                                    view.notice = None;
                                    cx.notify();
                                },
                            )),
                        )
                        .child(
                            action(
                                ("key-certificate", index),
                                tr("证书详情", "Certificate"),
                                false,
                                busy,
                            )
                            .on_click(cx.listener(
                                move |view, _, _, cx| {
                                    view.keys.details =
                                        (view.keys.details != Some(id)).then_some(id);
                                    cx.notify();
                                },
                            )),
                        )
                        .child(
                            action(("rename-key", index), tr("重命名", "Rename"), false, busy)
                                .on_click(cx.listener(move |view, _, window, cx| {
                                    view.keys.form = Some(KeyForm::Rename {
                                        id,
                                        name: cx.new(|cx| {
                                            InputState::new(window, cx).default_value(name.clone())
                                        }),
                                    });
                                    view.notice = None;
                                    cx.notify();
                                })),
                        )
                        .child(
                            action(
                                ("update-credentials", index),
                                tr("更新凭据", "Update credentials"),
                                false,
                                busy,
                            )
                            .on_click(cx.listener(
                                move |view, _, window, cx| {
                                    view.begin_credentials(id, window, cx);
                                },
                            )),
                        )
                        .child(
                            action(
                                ("remove-key", index),
                                tr("移除配置", "Remove profile"),
                                false,
                                busy,
                            )
                            .on_click(cx.listener(
                                move |view, _, window, cx| view.remove_profile(id, window, cx),
                            )),
                        ),
                )
                .when(self.keys.details == Some(id), |view| {
                    let groups = verification::parse_keytool_groups(&profile.certificate);
                    let format = self.digest_format();
                    let all_text =
                        verification::format_groups(&groups, &profile.certificate, format);
                    let has_digest = groups
                        .iter()
                        .any(|group| group.rows.iter().any(|row| row.digest));
                    let path = self
                        .store
                        .as_ref()
                        .map(|store| store.file(id).display().to_string());
                    view.when_some(path, |view, path| {
                        view.child(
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
                                    format!("certificate-path-{id}"),
                                    tr("复制路径", "Copy path"),
                                    path,
                                    cx,
                                )),
                        )
                    })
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
                                format!("certificate-all-{id}"),
                                tr("复制全部", "Copy all"),
                                all_text,
                                cx,
                            )),
                    )
                    .child(self.render_detail_groups(
                        &format!("certificate-{id}"),
                        &groups,
                        cx,
                    ))
                })
        }))
    }

    fn render_key_form(&self, form: &KeyForm, cx: &Context<Self>) -> Div {
        let busy = self.busy.is_some();
        let cancel = action("cancel-key-edit", tr("取消", "Cancel"), false, busy).on_click(
            cx.listener(|view, _, _, cx| {
                if matches!(
                    &view.keys.form,
                    Some(KeyForm::Credentials {
                        return_to_sign: true,
                        ..
                    })
                ) {
                    view.page = Page::Sign;
                }
                view.keys.cancel_form();
                view.notice = None;
                cx.notify();
            }),
        );
        let panel = div().flex().flex_col().gap_4();
        match form {
            KeyForm::Import {
                file,
                credentials,
                alias,
                aliases,
            } => {
                let chosen = alias.clone();
                let import_path = file.display().to_string();
                panel
                    .child(section_title(tr("导入密钥库", "Import keystore")))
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
                                    .child(import_path.clone()),
                            )
                            .child(self.copy_action_named(
                                "import-keystore-path",
                                tr("复制路径", "Copy path"),
                                import_path,
                                cx,
                            )),
                    )
                    .child(field(tr("storePassword", "Keystore password"), &credentials.store, true, busy))
                    .child(
                        div()
                            .flex()
                            .items_end()
                            .gap_2()
                            .child(field(tr("keyAlias", "Key alias"), alias, true, busy))
                            .child(
                                action("list-aliases", tr("读取 keyAlias", "Load aliases"), false, busy).on_click(
                                    cx.listener(|view, _, _, cx| view.lookup_aliases(cx)),
                                ),
                            ),
                    )
                    .when(!aliases.is_empty(), |panel| {
                        panel.child(div().flex().flex_wrap().gap_2().children(
                            aliases.iter().cloned().enumerate().map(|(index, alias)| {
                                let chosen = chosen.clone();
                                let key_input = credentials.key.clone();
                                action(
                                    ("import-alias", index),
                                    alias.clone(),
                                    chosen.read(cx).value().as_str() == alias,
                                    busy,
                                )
                                .on_click(cx.listener(
                                    move |view, _, window, cx| {
                                        chosen.update(cx, |input, cx| {
                                            input.set_value(alias.clone(), window, cx)
                                        });
                                        key_input.read(cx).focus_handle(cx).focus(window, cx);
                                        view.notice = None;
                                        cx.notify();
                                    },
                                ))
                            }),
                        ))
                    })
                    .child(field(tr("keyPassword", "Key password"), &credentials.key, true, busy))
                    .child(
                        form_actions().child(cancel).child(
                            action("save-import", tr("验证并导入", "Verify and import"), true, busy)
                                .on_click(cx.listener(|view, _, _, cx| view.import_profile(cx))),
                        ),
                    )
            }
            KeyForm::Create(form) => panel
                .child(section_title(tr("密钥库", "Keystore")))
                .child(
                    div()
                        .flex()
                        .items_end()
                        .gap_3()
                        .child(field(tr("配置名称", "Profile name"), &form.name, true, busy))
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap_1()
                                .text_sm()
                                .child(tr("格式", "Format"))
                                .child(
                                    div().flex().gap_2().children(
                                        [
                                            (KeystoreFormat::Jks, "JKS"),
                                            (KeystoreFormat::Pkcs12, "PKCS#12"),
                                        ]
                                        .map(
                                            |(choice, label)| {
                                                action(label, label, form.format == choice, busy)
                                                    .on_click(cx.listener(move |view, _, _, cx| {
                                                        if let Some(KeyForm::Create(form)) =
                                                            &mut view.keys.form
                                                            && form.format != choice
                                                        {
                                                            form.format = choice;
                                                            form.export_path = None;
                                                            view.notice = None;
                                                            cx.notify();
                                                        }
                                                    }))
                                            },
                                        ),
                                    ),
                                ),
                        ),
                )
                .child(
                    form_row()
                        .child(field(tr("storePassword", "Keystore password"), &form.credentials.store, true, busy))
                        .child(field(
                            tr("确认 storePassword", "Confirm keystore password"),
                            &form.store_confirmation,
                            true,
                            busy,
                        )),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(
                            action("export-location", tr("另存副本…", "Save a copy…"), false, busy).on_click(
                                cx.listener(|view, _, window, cx| {
                                    view.choose_keystore_export(window, cx)
                                }),
                            ),
                        )
                        .child(
                            div()
                                .min_w_0()
                                .text_ellipsis_middle()
                                .text_sm()
                                .text_color(rgb(MUTED))
                                .child(form.export_path.as_ref().map_or_else(
                                    || tr("可选 · 默认保存到 ./data/keystores", "Optional · Saved in ./data/keystores by default").to_owned(),
                                    |path| path.display().to_string(),
                                )),
                        )
                        .when(form.export_path.is_some(), |row| {
                            row.child(action("clear-export", tr("取消另存", "Cancel copy"), false, busy).on_click(
                                cx.listener(|view, _, _, cx| {
                                    if let Some(KeyForm::Create(form)) = &mut view.keys.form {
                                        form.export_path = None;
                                        cx.notify();
                                    }
                                }),
                            ))
                        }),
                )
                .child(
                    div()
                        .border_t_1()
                        .border_color(rgb(BORDER))
                        .pt_4()
                        .child(section_title(tr("密钥", "Key"))),
                )
                .child(
                    form_row()
                        .child(field(tr("keyAlias", "Key alias"), &form.alias, true, busy))
                        .child(field(tr("有效期（年）", "Validity (years)"), &form.years, true, busy)),
                )
                .when(form.format == KeystoreFormat::Jks, |panel| {
                    panel.child(
                        form_row()
                            .child(field(tr("keyPassword", "Key password"), &form.credentials.key, true, busy))
                            .child(field(
                                tr("确认 keyPassword", "Confirm key password"),
                                &form.key_confirmation,
                                true,
                                busy,
                            )),
                    )
                })
                .when(form.format == KeystoreFormat::Pkcs12, |panel| {
                    panel.child(
                        div()
                            .text_sm()
                            .text_color(rgb(MUTED))
                            .child(tr("PKCS#12 使用与 storePassword 相同的 keyPassword。", "PKCS#12 uses the keystore password for the key.")),
                    )
                })
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .border_t_1()
                        .border_color(rgb(BORDER))
                        .pt_4()
                        .child(section_title(tr("证书信息（选填）", "Certificate details (optional)")))
                        .child(
                            action(
                                "toggle-subject",
                                if form.show_subject {
                                    tr("收起", "Collapse")
                                } else {
                                    tr("展开", "Expand")
                                },
                                false,
                                busy,
                            )
                            .on_click(cx.listener(|view, _, _, cx| {
                                if let Some(KeyForm::Create(form)) = &mut view.keys.form {
                                    form.show_subject = !form.show_subject;
                                    cx.notify();
                                }
                            })),
                        ),
                )
                .when(form.show_subject, |panel| {
                    panel.children(
                        certificate_fields()
                            .chunks_exact(2)
                            .zip(form.subject.chunks_exact(2))
                            .map(|(labels, inputs)| {
                                form_row().children(
                                    labels.iter().zip(inputs).map(|((_, label), input)| {
                                        field(label, input, false, busy)
                                    }),
                                )
                            }),
                    )
                })
                .child(
                    form_actions().child(cancel).child(
                        action("create-keystore", tr("创建密钥库", "Create keystore"), true, busy)
                            .on_click(cx.listener(|view, _, _, cx| view.create_profile(cx))),
                    ),
                ),
            KeyForm::Credentials { id, fields, .. } => {
                let profile = self
                    .profiles
                    .iter()
                    .find(|profile| profile.id == *id)
                    .expect("profile being edited exists");
                panel
                    .child(section_title(tr("更新凭据", "Update credentials")))
                    .child(
                        div()
                            .text_sm()
                            .text_color(rgb(MUTED))
                            .child(tr_format!("{}  ·  keyAlias  {}", "{}  ·  Key alias  {}", profile.name, profile.alias)),
                    )
                    .child(
                        form_row()
                            .child(field(tr("storePassword", "Keystore password"), &fields.store, true, busy))
                            .child(field(tr("keyPassword", "Key password"), &fields.key, true, busy)),
                    )
                    .child(
                        form_actions().child(cancel).child(
                            action("save-credentials", tr("验证并保存", "Verify and save"), true, busy)
                                .on_click(cx.listener(|view, _, _, cx| view.save_credentials(cx))),
                        ),
                    )
            }
            KeyForm::Rename { name, .. } => panel.child(field(tr("配置名称", "Profile name"), name, true, busy)).child(
                form_actions().child(cancel).child(
                    action("save-name", tr("保存名称", "Save name"), true, busy)
                        .on_click(cx.listener(|view, _, _, cx| view.rename_profile(cx))),
                ),
            ),
            KeyForm::Schemes {
                custom, schemes, ..
            } => panel
                .child(
                    div()
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(tr("APK 签名模式", "APK signing mode")),
                )
                .child(div().flex().gap_2().children(
                    [(tr("自动匹配 APK", "Automatic"), false), (tr("自定义", "Custom"), true)].map(|(label, choice)| {
                        action(label, label, *custom == choice, busy).on_click(cx.listener(
                            move |view, _, _, cx| {
                                if let Some(KeyForm::Schemes { custom, .. }) = &mut view.keys.form {
                                    *custom = choice;
                                    cx.notify();
                                }
                            },
                        ))
                    }),
                ))
                .when(*custom, |panel| {
                    panel.child(
                        div().flex().gap_4().children(
                            ApkSchemes::NAMES
                                .into_iter()
                                .zip(schemes.enabled())
                                .enumerate()
                                .map(|(index, (name, enabled))| {
                                    Switch::new(("apk-mode", index))
                                        .label(name)
                                        .color(rgb(BLUE))
                                        .checked(enabled)
                                        .disabled(busy)
                                        .on_click(cx.listener(move |view, checked, _, cx| {
                                            if let Some(KeyForm::Schemes { schemes, .. }) =
                                                &mut view.keys.form
                                            {
                                                *[
                                                    &mut schemes.v1,
                                                    &mut schemes.v2,
                                                    &mut schemes.v3,
                                                    &mut schemes.v4,
                                                ][index] = *checked;
                                                cx.notify();
                                            }
                                        }))
                                }),
                        ),
                    )
                })
                .child(
                    div()
                        .text_sm()
                        .text_color(rgb(MUTED))
                        .child(tr(
                            "v4 会额外生成 .idsig，需要同时启用 v2 或 v3。AAB 使用 JAR 签名。",
                            "v4 creates a separate .idsig file and requires v2 or v3. AAB files use JAR signing.",
                        )),
                )
                .child(
                    form_actions().child(cancel).child(
                        action("save-apk-modes", tr("保存签名模式", "Save signing mode"), true, busy)
                            .on_click(cx.listener(|view, _, _, cx| view.save_schemes(cx))),
                    ),
                ),
        }
    }
}
