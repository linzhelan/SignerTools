use crate::language::tr;
use crate::{
    BLUE, BORDER, MUTED, Page, Picker, SignerTools, action,
    profiles::{Passwords, Profile},
    section_title, signing,
};
use gpui::{Context, Div, FontWeight, Window, div, prelude::*, rgb};
use std::{path::PathBuf, sync::Arc};
use uuid::Uuid;

#[derive(Default)]
pub struct SignPage {
    files: Vec<QueuedFile>,
    pub output: Option<PathBuf>,
    pub selected: Option<Uuid>,
}

struct QueuedFile {
    path: PathBuf,
    status: FileStatus,
}

enum FileStatus {
    Pending,
    Signing,
    Signed(signing::SignedPackage),
    Failed(String),
}

impl SignPage {
    pub fn add_files(&mut self, paths: Vec<PathBuf>) {
        for path in paths {
            if !self.files.iter().any(|item| item.path == path) {
                self.files.push(QueuedFile {
                    path,
                    status: FileStatus::Pending,
                });
            }
        }
    }
}

impl SignerTools {
    fn active_profile(&self) -> Option<&Profile> {
        self.profiles
            .iter()
            .find(|profile| Some(profile.id) == self.signing.selected)
            .or_else(|| (self.profiles.len() == 1).then(|| &self.profiles[0]))
    }

    pub(crate) fn sign_batch(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy.is_some() || self.signing.files.is_empty() {
            return;
        }
        let (Some(profile), Some(store)) = (self.active_profile().cloned(), self.store.as_ref())
        else {
            return;
        };
        let Some(output) = self.signing.output.clone() else {
            self.choose(Picker::Output { sign_after: true }, window, cx);
            return;
        };
        let keystore = store.file(profile.id);
        let profile = Arc::new(profile);
        let profile_id = profile.id;
        let inputs: Vec<_> = self
            .signing
            .files
            .iter()
            .map(|item| item.path.clone())
            .collect();
        self.busy = Some(tr("正在批量签名…", "Signing files…"));
        self.notice = None;
        cx.notify();

        let executor = cx.background_executor().clone();
        cx.spawn(async move |this, cx| {
            let passwords = executor
                .spawn(async move {
                    Passwords::load(profile_id)
                        .map_err(|error| {
                            tr_format!(
                                "无法读取签名凭据。请使用「更新凭据」重新保存。\n{error}",
                                "Could not read the signing credentials. Use Update credentials to save them again.\n{error}",
                            )
                        })?
                        .ok_or_else(|| {
                            tr(
                                "此配置缺少签名凭据。请点击「更新凭据」，验证并保存后再签名。",
                                "This profile has no saved credentials. Select Update credentials to verify and save them before signing.",
                            )
                                .to_owned()
                        })
                })
                .await;
            let passwords = match passwords {
                Ok(passwords) => Arc::new(passwords),
                Err(error) => {
                    let _ = this.update(cx, |view, cx| {
                        view.busy = None;
                        view.notice = Some((false, error));
                        cx.notify();
                    });
                    return;
                }
            };
            if this
                .update(cx, |view, cx| {
                    for item in &mut view.signing.files {
                        item.status = FileStatus::Pending;
                    }
                    cx.notify();
                })
                .is_err()
            {
                return;
            }

            let count = inputs.len();
            let mut successes = 0;
            for (index, input) in inputs.into_iter().enumerate() {
                if this
                    .update(cx, |view, cx| {
                        view.signing.files[index].status = FileStatus::Signing;
                        cx.notify();
                    })
                    .is_err()
                {
                    return;
                }
                let (output, keystore, profile, passwords) = (
                    output.clone(),
                    keystore.clone(),
                    profile.clone(),
                    passwords.clone(),
                );
                let result = executor
                    .spawn(async move {
                        signing::sign_file(&input, &output, &keystore, &profile, &passwords)
                    })
                    .await;
                let status = match result {
                    Ok(package) => {
                        successes += 1;
                        FileStatus::Signed(package)
                    }
                    Err(error) => FileStatus::Failed(error.to_string()),
                };
                if this
                    .update(cx, |view, cx| {
                        view.signing.files[index].status = status;
                        cx.notify();
                    })
                    .is_err()
                {
                    return;
                }
            }
            let _ = this.update(cx, |view, cx| {
                view.busy = None;
                view.notice = Some((
                    successes == count,
                    tr_format!("已处理 {count} 个文件，成功 {successes} 个。", "Successfully signed {successes} of {count}."),
                ));
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn render_sign(&self, cx: &Context<Self>) -> Div {
        let busy = self.busy.is_some();
        let active = self.active_profile().map(|item| item.id);
        div()
            .flex()
            .flex_col()
            .gap_5()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .child(section_title(tr_format!(
                        "待签文件（{}）",
                        "Files to sign ({})",
                        self.signing.files.len()
                    )))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .when(self.signing.files.len() > 1, |row| {
                                row.child(
                                    action(
                                        "clear-queue",
                                        tr("清空列表", "Clear list"),
                                        false,
                                        busy,
                                    )
                                    .on_click(cx.listener(
                                        |view, _, _, cx| {
                                            if view.busy.is_none() {
                                                view.signing.files.clear();
                                                view.notice = None;
                                                cx.notify();
                                            }
                                        },
                                    )),
                                )
                            })
                            .child(
                                action(
                                    "choose-packages",
                                    tr("添加文件", "Add files"),
                                    self.signing.files.is_empty(),
                                    busy,
                                )
                                .on_click(cx.listener(
                                    |view, _, window, cx| view.choose(Picker::Sign, window, cx),
                                )),
                            ),
                    ),
            )
            .when(self.signing.files.is_empty(), |view| {
                view.child(
                    div()
                        .px_4()
                        .py_5()
                        .rounded_md()
                        .border_1()
                        .border_color(rgb(BORDER))
                        .bg(rgb(0xf3f7fc))
                        .text_color(rgb(MUTED))
                        .text_sm()
                        .child(tr(
                            "将 APK 或 AAB 拖到这里，也可以一次添加多个文件。",
                            "Drop one or more APK or AAB files here.",
                        )),
                )
            })
            .when(!self.signing.files.is_empty(), |view| {
                view.child(div().flex().flex_col().children(
                    self.signing.files.iter().enumerate().map(|(index, item)| {
                        let (status, color, details) = match &item.status {
                            FileStatus::Pending => (tr("待签名", "Pending"), MUTED, Vec::new()),
                            FileStatus::Signing => (tr("处理中…", "Signing…"), BLUE, Vec::new()),
                            FileStatus::Signed(package) => {
                                let mut details = vec![package.file.display().to_string()];
                                if let Some(idsig) = &package.idsig {
                                    details.push(idsig.display().to_string());
                                }
                                (tr("签名成功", "Signed"), 0x216a50, details)
                            }
                            FileStatus::Failed(error) => {
                                (tr("签名失败", "Failed"), 0xa52d35, vec![error.clone()])
                            }
                        };
                        div()
                            .py_2()
                            .border_b_1()
                            .border_color(rgb(BORDER))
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
                                            .flex()
                                            .flex_col()
                                            .child(
                                                div()
                                                    .font_weight(FontWeight::MEDIUM)
                                                    .text_ellipsis_middle()
                                                    .child(
                                                        item.path
                                                            .file_name()
                                                            .unwrap()
                                                            .to_string_lossy()
                                                            .into_owned(),
                                                    ),
                                            )
                                            .child(
                                                div()
                                                    .text_sm()
                                                    .text_color(rgb(MUTED))
                                                    .text_ellipsis_middle()
                                                    .child(
                                                        item.path
                                                            .parent()
                                                            .unwrap()
                                                            .display()
                                                            .to_string(),
                                                    ),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .flex_shrink_0()
                                            .text_sm()
                                            .text_color(rgb(color))
                                            .child(status),
                                    )
                                    .child(self.copy_action(
                                        format!("package-path-{index}"),
                                        item.path.display().to_string(),
                                        cx,
                                    ))
                                    .child(
                                        action(
                                            ("remove-package", index),
                                            tr("移除", "Remove"),
                                            false,
                                            busy,
                                        )
                                        .on_click(
                                            cx.listener(move |view, _, _, cx| {
                                                if view.busy.is_none() {
                                                    view.signing.files.remove(index);
                                                    view.notice = None;
                                                    cx.notify();
                                                }
                                            }),
                                        ),
                                    ),
                            )
                            .children(details.into_iter().enumerate().map(|(line_index, line)| {
                                div()
                                    .flex()
                                    .items_start()
                                    .justify_between()
                                    .gap_2()
                                    .pt_1()
                                    .child(
                                        div()
                                            .min_w_0()
                                            .flex_1()
                                            .text_sm()
                                            .text_color(rgb(MUTED))
                                            .whitespace_normal()
                                            .child(line.clone()),
                                    )
                                    .child(self.copy_action(
                                        format!("package-detail-{index}-{line_index}"),
                                        line,
                                        cx,
                                    ))
                            }))
                    }),
                ))
            })
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .child(section_title(tr("签名配置", "Signing profile")))
                    .when_some(active, |row, id| {
                        row.child(
                            action(
                                "fix-signing-credentials",
                                tr("更新凭据", "Update credentials"),
                                false,
                                busy,
                            )
                            .on_click(cx.listener(
                                move |view, _, window, cx| view.begin_credentials(id, window, cx),
                            )),
                        )
                    }),
            )
            .when(self.profiles.is_empty(), |view| {
                view.child(
                    div()
                        .flex()
                        .items_center()
                        .gap_3()
                        .child(div().text_sm().text_color(rgb(MUTED)).child(tr(
                            "导入或新建密钥库后即可签名。",
                            "Import or create a keystore to start signing.",
                        )))
                        .child(
                            action(
                                "go-to-keys",
                                tr("前往签名管理", "Manage profiles"),
                                false,
                                busy,
                            )
                            .on_click(cx.listener(|view, _, _, cx| {
                                view.page = Page::Keys;
                                view.notice = None;
                                cx.notify();
                            })),
                        ),
                )
            })
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap_2()
                    .children(self.profiles.iter().enumerate().map(|(index, profile)| {
                        let id = profile.id;
                        action(
                            ("signing-profile", index),
                            format!("{} ({})", profile.name, profile.alias),
                            Some(id) == active,
                            busy,
                        )
                        .on_click(cx.listener(move |view, _, _, cx| {
                            if view.signing.selected != Some(id) {
                                view.signing.selected = Some(id);
                                view.notice = None;
                                cx.notify();
                            }
                        }))
                    })),
            )
            .when_some(self.active_profile(), |view, profile| {
                view.child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(div().text_sm().text_color(rgb(MUTED)).child(tr_format!(
                            "keyAlias  {}",
                            "Key alias  {}",
                            profile.alias
                        )))
                        .child(self.copy_action(
                            format!("signing-alias-{}", profile.id),
                            profile.alias.clone(),
                            cx,
                        )),
                )
            })
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .border_t_1()
                    .border_color(rgb(BORDER))
                    .pt_4()
                    .child(
                        div()
                            .min_w_0()
                            .flex_1()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(section_title(tr("输出目录", "Output folder")))
                            .child(
                                div()
                                    .text_sm()
                                    .text_color(rgb(MUTED))
                                    .text_ellipsis_middle()
                                    .child(self.signing.output.as_ref().map_or_else(
                                        || {
                                            tr("开始签名时选择", "Choose when signing starts")
                                                .to_owned()
                                        },
                                        |output| output.display().to_string(),
                                    )),
                            ),
                    )
                    .when_some(self.signing.output.as_ref(), |row, output| {
                        row.child(self.copy_action_named(
                            "output-directory",
                            tr("复制路径", "Copy path"),
                            output.display().to_string(),
                            cx,
                        ))
                    })
                    .child(
                        action(
                            "choose-output",
                            if self.signing.output.is_some() {
                                tr("更改目录", "Change folder")
                            } else {
                                tr("选择目录", "Choose folder")
                            },
                            false,
                            busy,
                        )
                        .on_click(cx.listener(|view, _, window, cx| {
                            view.choose(Picker::Output { sign_after: false }, window, cx)
                        })),
                    )
                    .child(
                        action(
                            "sign-batch",
                            tr("开始签名", "Start signing"),
                            true,
                            busy || active.is_none() || self.signing.files.is_empty(),
                        )
                        .on_click(cx.listener(|view, _, window, cx| view.sign_batch(window, cx))),
                    ),
            )
    }
}
