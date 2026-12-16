use std::{
    env, io,
    path::{Path, PathBuf},
    process::{Command, Output},
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PackageKind {
    Apk,
    Aab,
    Keystore,
}

impl PackageKind {
    pub fn from_path(path: &Path) -> Option<Self> {
        match path.extension()?.to_str()?.to_ascii_lowercase().as_str() {
            "apk" => Some(Self::Apk),
            "aab" => Some(Self::Aab),
            "jks" | "keystore" => Some(Self::Keystore),
            _ => None,
        }
    }

    pub fn is_keystore(self) -> bool {
        matches!(self, Self::Keystore)
    }
}

pub(crate) fn idsig_path(apk: &Path) -> PathBuf {
    let mut path = apk.as_os_str().to_owned();
    path.push(".idsig");
    path.into()
}

pub struct Verification {
    pub file: String,
    pub status: &'static str,
    pub details: String,
}

pub fn verify(file: &Path) -> Verification {
    let result = match PackageKind::from_path(file) {
        Some(kind) => Tools::locate().and_then(|tools| match kind {
            PackageKind::Apk => tools.verify_apk(file).map(|(valid, details)| {
                (
                    if valid {
                        "验签通过"
                    } else {
                        "验签失败"
                    },
                    details,
                )
            }),
            PackageKind::Aab => tools.verify_aab(file),
            PackageKind::Keystore => Err(io::Error::other("密钥库需提供 storePassword 后查看条目。")),
        }),
        None => Err(io::Error::other("请选择 .apk、.aab、.jks 或 .keystore 文件。")),
    };
    let (status, details) = result.unwrap_or_else(|error| ("无法验签", error.to_string()));
    Verification {
        file: file.display().to_string(),
        status,
        details,
    }
}

pub(crate) struct Tools {
    java: PathBuf,
    android: PathBuf,
}

impl Tools {
    pub(crate) fn locate() -> io::Result<Self> {
        let bundle = env::current_exe()?.with_file_name("tools");
        let mut tools = Self {
            java: bundle.join("java"),
            android: bundle.join("android"),
        };
        if cfg!(debug_assertions) {
            if let Some(path) = env::var_os("SIGNERTOOLS_JAVA_HOME") {
                tools.java = path.into();
            }
            if let Some(path) = env::var_os("SIGNERTOOLS_BUILD_TOOLS") {
                tools.android = path.into();
            }
        }
        Ok(tools)
    }

    pub(crate) fn java_tool(&self, name: &str) -> Command {
        let program = self
            .java
            .join("bin")
            .join(format!("{name}{}", env::consts::EXE_SUFFIX));
        let mut command = tool_command(program);
        command.arg(if name == "java" {
            "-Dfile.encoding=UTF-8"
        } else {
            "-J-Dfile.encoding=UTF-8"
        });
        command
    }

    pub(crate) fn apksigner(&self) -> io::Result<Command> {
        let signer = self.android.join("lib/apksigner.jar");
        if !signer.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("找不到 apksigner：{}", signer.display()),
            ));
        }
        let mut command = self.java_tool("java");
        command.arg("-jar").arg(signer);
        Ok(command)
    }

    pub(crate) fn zipalign(&self) -> Command {
        tool_command(
            self.android
                .join(format!("zipalign{}", env::consts::EXE_SUFFIX)),
        )
    }

    pub(crate) fn verify_apk(&self, file: &Path) -> io::Result<(bool, String)> {
        let mut command = self.apksigner()?;
        command.args(["verify", "--verbose", "--print-certs"]);
        let companion = idsig_path(file);
        if companion.is_file() {
            command.arg("--v4-signature-file").arg(companion);
        }
        let output = run(command.arg(file))?;
        Ok((output.status.success(), output_text(&output)))
    }

    fn verify_aab(&self, file: &Path) -> io::Result<(&'static str, String)> {
        let output = run(self
            .java_tool("jarsigner")
            .args([
                "-J-Duser.language=en",
                "-J-Duser.country=US",
                "-verify",
                "-strict",
            ])
            .arg(file))?;
        let mut details = output_text(&output);
        let has_verdict = |message: &str| details.lines().any(|line| line.trim() == message);
        let status = match output.status.code() {
            Some(0) if has_verdict("jar verified.") => "验签通过",
            // jarsigner's code 4 covers certificate and algorithm warnings.
            Some(4) if has_verdict("jar verified, with signer errors.") => {
                "签名完整，存在签名者警告"
            }
            _ if has_verdict("jar is unsigned.") => return Ok(("文件未签名", details)),
            _ => return Ok(("验签失败", details)),
        };
        let certificate = run(self
            .java_tool("keytool")
            .args([
                "-J-Duser.language=en",
                "-J-Duser.country=US",
                "-printcert",
                "-jarfile",
            ])
            .arg(file))?;
        details.push_str("\n\n");
        details.push_str(&output_text(&certificate));
        Ok((status, details))
    }

    pub(crate) fn inspect_keystore(&self, file: &Path, password: &str) -> io::Result<String> {
        if password.is_empty() {
            return Err(io::Error::other("请填写 storePassword。"));
        }
        checked_output(
            self.java_tool("keytool")
                .args([
                    "-J-Duser.language=en",
                    "-J-Duser.country=US",
                    "-list",
                    "-v",
                    "-keystore",
                ])
                .arg(file)
                .args(["-storepass:env", "SIGNERTOOLS_STORE_PASSWORD"])
                .env("SIGNERTOOLS_STORE_PASSWORD", password),
        )
    }
}

fn tool_command(program: PathBuf) -> Command {
    #[allow(unused_mut)]
    let mut command = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    command
}

pub(crate) fn run(command: &mut Command) -> io::Result<Output> {
    command.output().map_err(|error| {
        io::Error::new(
            error.kind(),
            format!(
                "无法启动 {}：{error}",
                command.get_program().to_string_lossy()
            ),
        )
    })
}

pub(crate) fn checked_output(command: &mut Command) -> io::Result<String> {
    let output = run(command)?;
    let text = output_text(&output);
    if output.status.success() {
        Ok(text)
    } else {
        Err(io::Error::other(format!("{}：{text}", output.status)))
    }
}

pub(crate) fn output_text(output: &Output) -> String {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    format!("{stdout}\n{stderr}").trim().to_owned()
}
