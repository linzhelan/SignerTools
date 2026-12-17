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

/// 指纹等十六进制摘要的展示选项。
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct DigestFormat {
    pub uppercase: bool,
    pub colon: bool,
}

impl DigestFormat {
    pub fn apply(&self, value: &str) -> String {
        let Some(hex) = contiguous_hex(value) else {
            let mut text = value.to_owned();
            if self.uppercase {
                text.make_ascii_uppercase();
            }
            return text;
        };
        let hex = if self.uppercase {
            hex.to_ascii_uppercase()
        } else {
            hex.to_ascii_lowercase()
        };
        if self.colon {
            hex.as_bytes()
                .chunks(2)
                .map(|pair| std::str::from_utf8(pair).expect("hex digits are ASCII"))
                .collect::<Vec<_>>()
                .join(":")
        } else {
            hex
        }
    }
}

/// 去掉冒号和空白后若仍是偶数长度的十六进制串，则返回该串。
fn contiguous_hex(value: &str) -> Option<String> {
    let mut hex = String::new();
    for ch in value.chars() {
        if ch.is_ascii_hexdigit() {
            hex.push(ch);
        } else if ch != ':' && !ch.is_whitespace() {
            return None;
        }
    }
    (hex.len() >= 2 && hex.len() % 2 == 0).then_some(hex)
}

#[derive(Clone, Debug)]
pub struct SignerWarning {
    pub level: WarningLevel,
    pub message: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WarningLevel {
    Error,
    Warning,
}

#[derive(Clone, Debug)]
pub struct DetailRow {
    pub label: String,
    pub value: String,
    pub digest: bool,
}

#[derive(Clone, Debug)]
pub struct DetailGroup {
    pub title: Option<String>,
    pub rows: Vec<DetailRow>,
    pub extra: Option<String>,
}

impl DetailGroup {
    fn new(title: Option<String>) -> Self {
        Self {
            title,
            rows: Vec::new(),
            extra: None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Verification {
    pub file: String,
    pub status: &'static str,
    /// 工具输出的原始文本，解析失败时作为兜底展示。
    pub details: String,
    pub warnings: Vec<SignerWarning>,
    pub groups: Vec<DetailGroup>,
}

impl Verification {
    fn raw(file: String, status: &'static str, details: String) -> Self {
        Self {
            file,
            status,
            groups: vec![DetailGroup {
                title: None,
                rows: Vec::new(),
                extra: Some(details.clone()),
            }],
            warnings: Vec::new(),
            details,
        }
    }

    fn apk(file: String, valid: bool, details: String) -> Self {
        let status = if valid { "验签通过" } else { "验签失败" };
        if !valid {
            return Self::raw(file, status, details);
        }
        let groups = parse_apk_groups(&details);
        if groups.is_empty() {
            Self::raw(file, status, details)
        } else {
            Self {
                file,
                status,
                details,
                warnings: Vec::new(),
                groups,
            }
        }
    }

    fn aab(file: String, status: &'static str, jarsigner: String, certificate: String) -> Self {
        let details = if certificate.trim().is_empty() {
            jarsigner.clone()
        } else {
            format!("{jarsigner}\n\n{certificate}")
        };
        let mut warnings = Vec::new();
        let mut groups = Vec::new();
        if matches!(status, "验签通过" | "签名完整，存在签名者警告") {
            warnings = parse_jarsigner_warnings(&jarsigner);
            if !certificate.trim().is_empty() {
                groups = parse_keytool_groups(&certificate);
            }
        }
        if groups.is_empty() {
            let mut result = Self::raw(file, status, details);
            result.warnings = warnings;
            result
        } else {
            Self {
                file,
                status,
                details,
                warnings,
                groups,
            }
        }
    }

    pub fn keystore(file: String, details: String) -> Self {
        let groups = parse_keytool_groups(&details);
        if groups.is_empty() {
            Self::raw(file, "密钥库条目", details)
        } else {
            Self {
                file,
                status: "密钥库条目",
                details,
                warnings: Vec::new(),
                groups,
            }
        }
    }

    pub fn has_digest(&self) -> bool {
        self.groups
            .iter()
            .any(|group| group.rows.iter().any(|row| row.digest))
    }

    pub fn formatted_text(&self, format: DigestFormat) -> String {
        let mut text = format_groups(&self.groups, &self.details, format);
        let raw_fallback =
            self.groups.len() == 1 && self.groups[0].rows.is_empty() && self.groups[0].title.is_none();
        if !self.warnings.is_empty() && !raw_fallback {
            let mut lines = vec!["[警告信息]".to_owned()];
            for warning in &self.warnings {
                let level = match warning.level {
                    WarningLevel::Error => "错误",
                    WarningLevel::Warning => "警告",
                };
                lines.push(format!("{level}: {}", warning.message));
            }
            if !text.is_empty() {
                lines.push(String::new());
                lines.push(text);
            }
            text = lines.join("\n");
        }
        text
    }
}

/// 把解析后的详情拼成可复制的纯文本，遵循当前的摘要显示选项。
pub fn format_groups(groups: &[DetailGroup], fallback: &str, format: DigestFormat) -> String {
    if groups.is_empty() {
        return fallback.to_owned();
    }
    let mut lines: Vec<String> = Vec::new();
    for (index, group) in groups.iter().enumerate() {
        if index > 0 {
            lines.push(String::new());
        }
        if let Some(title) = &group.title {
            lines.push(format!("[{title}]"));
        }
        for row in &group.rows {
            let value = if row.digest {
                format.apply(&row.value)
            } else {
                row.value.clone()
            };
            if row.label.is_empty() {
                lines.push(value);
            } else {
                lines.push(format!("{}: {value}", row.label));
            }
        }
        if let Some(extra) = &group.extra {
            lines.push(extra.clone());
        }
    }
    lines.join("\n").trim().to_owned()
}

pub fn verify(file: &Path) -> Verification {
    let name = file.display().to_string();
    match PackageKind::from_path(file) {
        Some(PackageKind::Apk) => match Tools::locate().and_then(|tools| tools.verify_apk(file)) {
            Ok((valid, details)) => Verification::apk(name, valid, details),
            Err(error) => Verification::raw(name, "无法验签", error.to_string()),
        },
        Some(PackageKind::Aab) => match Tools::locate().and_then(|tools| tools.verify_aab(file)) {
            Ok((status, jarsigner, certificate)) => {
                Verification::aab(name, status, jarsigner, certificate)
            }
            Err(error) => Verification::raw(name, "无法验签", error.to_string()),
        },
        Some(PackageKind::Keystore) => Verification::raw(
            name,
            "无法验签",
            "密钥库需提供 storePassword 后查看条目。".to_owned(),
        ),
        None => Verification::raw(
            name,
            "无法验签",
            "请选择 .apk、.aab、.jks 或 .keystore 文件。".to_owned(),
        ),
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

    fn verify_aab(&self, file: &Path) -> io::Result<(&'static str, String, String)> {
        let output = run(self
            .java_tool("jarsigner")
            .args([
                "-J-Duser.language=en",
                "-J-Duser.country=US",
                "-verify",
                "-strict",
            ])
            .arg(file))?;
        let jarsigner = output_text(&output);
        let has_verdict = |message: &str| jarsigner.lines().any(|line| line.trim() == message);
        let status = match output.status.code() {
            Some(0) if has_verdict("jar verified.") => "验签通过",
            // jarsigner's code 4 covers certificate and algorithm warnings.
            Some(4) if has_verdict("jar verified, with signer errors.") => {
                "签名完整，存在签名者警告"
            }
            _ if has_verdict("jar is unsigned.") => {
                return Ok(("文件未签名", jarsigner, String::new()));
            }
            _ => return Ok(("验签失败", jarsigner, String::new())),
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
        Ok((status, jarsigner, output_text(&certificate)))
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

fn parse_apk_groups(raw: &str) -> Vec<DetailGroup> {
    let mut overview: Vec<DetailRow> = Vec::new();
    let mut signers: Vec<DetailGroup> = Vec::new();
    let mut recognized = false;

    for line in raw.lines() {
        let line = line.trim_end();
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("Signer #")
            && let Some((number, body)) = rest.split_once(' ')
            && !number.is_empty()
            && number.chars().all(|ch| ch.is_ascii_digit())
        {
            recognized = true;
            let title = format!("签名者 #{number}");
            let index = match signers
                .iter()
                .position(|group| group.title.as_deref() == Some(title.as_str()))
            {
                Some(index) => index,
                None => {
                    signers.push(DetailGroup::new(Some(title)));
                    signers.len() - 1
                }
            };
            if let Some((label, value)) = body.split_once(": ") {
                let (label, digest) = apk_signer_label(label.trim());
                signers[index].rows.push(DetailRow {
                    label,
                    value: value.trim().to_owned(),
                    digest,
                });
            } else {
                signers[index].rows.push(DetailRow {
                    label: String::new(),
                    value: body.trim().to_owned(),
                    digest: false,
                });
            }
            continue;
        }
        if trimmed == "Verifies" {
            recognized = true;
            overview.push(DetailRow {
                label: "校验结果".to_owned(),
                value: "通过".to_owned(),
                digest: false,
            });
            continue;
        }
        if let Some((label, value)) = trimmed.split_once(": ") {
            recognized = true;
            overview.push(DetailRow {
                label: apk_overview_label(label.trim()),
                value: value.trim().to_owned(),
                digest: false,
            });
            continue;
        }
        overview.push(DetailRow {
            label: String::new(),
            value: trimmed.to_owned(),
            digest: false,
        });
    }

    if !recognized {
        return Vec::new();
    }
    let mut groups = Vec::new();
    if !overview.is_empty() {
        let mut group = DetailGroup::new(Some("验签结果".to_owned()));
        group.rows = overview;
        groups.push(group);
    }
    groups.extend(signers);
    groups
}

fn apk_overview_label(label: &str) -> String {
    if let Some(rest) = label.strip_prefix("Verified using ")
        && let Some((scheme, detail)) = rest.split_once(" scheme (")
    {
        let detail = detail.trim_end_matches(')');
        return format!("{scheme} 方案（{detail}）");
    }
    match label {
        "Verified for SourceStamp" => "SourceStamp 校验".to_owned(),
        "Number of signers" => "签名者数量".to_owned(),
        other => other.to_owned(),
    }
}

fn apk_signer_label(label: &str) -> (String, bool) {
    let lower = label.to_ascii_lowercase();
    let digest = lower.contains("digest");
    let friendly = match lower.as_str() {
        "certificate dn" => "证书 DN",
        "certificate sha-256 digest" => "证书 SHA-256 摘要",
        "certificate sha-1 digest" => "证书 SHA-1 摘要",
        "certificate md5 digest" => "证书 MD5 摘要",
        "key algorithm" => "密钥算法",
        "key size (bits)" => "密钥长度（位）",
        "public key sha-256 digest" => "公钥 SHA-256 摘要",
        "public key sha-1 digest" => "公钥 SHA-1 摘要",
        "public key md5 digest" => "公钥 MD5 摘要",
        _ => return (label.to_owned(), digest),
    };
    (friendly.to_owned(), digest)
}

fn parse_jarsigner_warnings(text: &str) -> Vec<SignerWarning> {
    let mut warnings = Vec::new();
    let mut level: Option<WarningLevel> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "Error:" {
            level = Some(WarningLevel::Error);
            continue;
        }
        if trimmed == "Warning:" {
            level = Some(WarningLevel::Warning);
            continue;
        }
        if trimmed.starts_with("Re-run with") {
            level = None;
            continue;
        }
        if let Some(level) = level {
            warnings.push(SignerWarning {
                level,
                message: trimmed.to_owned(),
            });
        }
    }
    warnings
}

#[derive(Default)]
struct GroupBuilder {
    title: Option<String>,
    rows: Vec<DetailRow>,
    extra: Vec<String>,
    in_extra: bool,
}

impl GroupBuilder {
    fn new(title: Option<String>) -> Self {
        Self {
            title,
            ..Default::default()
        }
    }

    fn finish(mut self) -> Option<DetailGroup> {
        while self.extra.last().is_some_and(|line| line.trim().is_empty()) {
            self.extra.pop();
        }
        let extra = self.extra.join("\n");
        if self.rows.is_empty() && extra.trim().is_empty() {
            return None;
        }
        Some(DetailGroup {
            title: self.title,
            rows: self.rows,
            extra: (!extra.trim().is_empty()).then_some(extra),
        })
    }
}

fn flush_group(groups: &mut Vec<DetailGroup>, current: &mut Option<GroupBuilder>) {
    if let Some(builder) = current.take()
        && let Some(group) = builder.finish()
    {
        groups.push(group);
    }
}

fn current_group<'a>(
    current: &'a mut Option<GroupBuilder>,
    title: Option<String>,
) -> &'a mut GroupBuilder {
    if current.is_none() {
        *current = Some(GroupBuilder::new(title));
    }
    current.as_mut().expect("group exists")
}

/// 解析 `keytool -list -v`、`keytool -printcert` 的输出为分组详情。
pub(crate) fn parse_keytool_groups(text: &str) -> Vec<DetailGroup> {
    let mut groups: Vec<DetailGroup> = Vec::new();
    let mut current: Option<GroupBuilder> = None;
    let mut signer: Option<String> = None;

    for raw_line in text.lines() {
        let line = raw_line.trim_end();
        let trimmed = line.trim();
        if trimmed.is_empty() {
            if let Some(builder) = current.as_mut()
                && builder.in_extra
            {
                builder.extra.push(String::new());
            }
            continue;
        }
        if trimmed.chars().all(|ch| ch == '*') {
            flush_group(&mut groups, &mut current);
            signer = None;
            continue;
        }
        if let Some(alias) = trimmed.strip_prefix("Alias name: ") {
            flush_group(&mut groups, &mut current);
            signer = None;
            let builder = current_group(&mut current, Some("密钥库条目".to_owned()));
            builder.rows.push(DetailRow {
                label: "keyAlias".to_owned(),
                value: alias.trim().to_owned(),
                digest: false,
            });
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("Signer #")
            && let Some(number) = rest.strip_suffix(':')
            && !number.is_empty()
            && number.chars().all(|ch| ch.is_ascii_digit())
        {
            flush_group(&mut groups, &mut current);
            signer = Some(format!("Signer #{number}"));
            current = Some(GroupBuilder::new(Some(format!("签名者 #{number}"))));
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("Certificate #")
            && let Some(number) = rest.strip_suffix(':')
            && !number.is_empty()
            && number.chars().all(|ch| ch.is_ascii_digit())
        {
            let occupied = current
                .as_ref()
                .is_some_and(|builder| !builder.rows.is_empty() || !builder.extra.is_empty());
            if occupied {
                flush_group(&mut groups, &mut current);
            }
            if current.is_none() {
                let title = match &signer {
                    Some(signer) => format!("{signer} · 证书 #{number}"),
                    None => format!("证书 #{number}"),
                };
                current = Some(GroupBuilder::new(Some(title)));
            }
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("Certificate[")
            && let Some(number) = rest.strip_suffix("]:").and_then(|value| value.parse::<usize>().ok())
        {
            if number > 1 {
                flush_group(&mut groups, &mut current);
                let title = match &signer {
                    Some(signer) => format!("{signer} · 证书 #{number}"),
                    None => format!("证书 #{number}"),
                };
                current = Some(GroupBuilder::new(Some(title)));
            }
            continue;
        }
        if trimmed == "Certificate fingerprints:" {
            continue;
        }
        if trimmed == "Extensions:" {
            let builder = current_group(&mut current, None);
            builder.in_extra = true;
            continue;
        }
        if let Some(builder) = current.as_mut()
            && builder.in_extra
        {
            builder.extra.push(line.to_owned());
            continue;
        }
        if let Some((label, value)) = trimmed.split_once(':')
            && let Some(friendly) = fingerprint_label(label.trim())
        {
            let builder = current_group(&mut current, None);
            builder.rows.push(DetailRow {
                label: friendly.to_owned(),
                value: value.trim().to_owned(),
                digest: true,
            });
            continue;
        }
        if !raw_line.starts_with(char::is_whitespace)
            && let Some((label, value)) = raw_line.split_once(": ")
            && let Some(friendly) = keytool_label(label.trim())
        {
            let builder = current_group(&mut current, Some("密钥库".to_owned()));
            builder.rows.push(DetailRow {
                label: friendly.to_owned(),
                value: value.trim().to_owned(),
                digest: false,
            });
            continue;
        }
        if !raw_line.starts_with(char::is_whitespace)
            && let Some(rest) = trimmed.strip_prefix("Your keystore contains ")
            && let Some(number) = rest.split_whitespace().next()
        {
            let builder = current_group(&mut current, Some("密钥库".to_owned()));
            builder.rows.push(DetailRow {
                label: "条目数量".to_owned(),
                value: number.to_owned(),
                digest: false,
            });
            continue;
        }
        // 未识别的行也保留下来，保证任何文本都可查看和复制。
        let builder = current_group(&mut current, None);
        builder.rows.push(DetailRow {
            label: String::new(),
            value: trimmed.to_owned(),
            digest: false,
        });
    }
    flush_group(&mut groups, &mut current);
    groups
}

fn fingerprint_label(label: &str) -> Option<&'static str> {
    let upper = label.to_ascii_uppercase();
    match upper.as_str() {
        "SHA1" | "SHA-1" => Some("SHA-1 指纹"),
        "SHA256" | "SHA-256" => Some("SHA-256 指纹"),
        "SHA384" | "SHA-384" => Some("SHA-384 指纹"),
        "SHA512" | "SHA-512" => Some("SHA-512 指纹"),
        "MD5" => Some("MD5 指纹"),
        _ => None,
    }
}

fn keytool_label(label: &str) -> Option<&'static str> {
    Some(match label {
        "Keystore type" => "密钥库类型",
        "Keystore provider" => "密钥库提供方",
        "Creation date" => "创建日期",
        "Entry type" => "条目类型",
        "Certificate chain length" => "证书链长度",
        "Owner" => "所有者",
        "Issuer" => "颁发者",
        "Serial number" => "序列号",
        "Valid from" => "有效期",
        "Signature algorithm name" => "签名算法",
        "Subject Public Key Algorithm" => "公钥算法",
        "Version" => "版本",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const APK_OUTPUT: &str = "Verifies\n\
Verified using v1 scheme (JAR signing): false\n\
Verified using v2 scheme (APK Signature Scheme v2): true\n\
Verified using v3 scheme (APK Signature Scheme v3): false\n\
Verified using v3.1 scheme (APK Signature Scheme v3.1): false\n\
Verified using v4 scheme (APK Signature Scheme v4): false\n\
Verified for SourceStamp: false\n\
Number of signers: 1\n\
Signer #1 certificate DN: CN=Fixture\n\
Signer #1 certificate SHA-256 digest: 55cba5e9ab2b4657dbdcb0acae10449d6225dc03ef4fb285d3f5ae63825a09b2\n\
Signer #1 certificate SHA-1 digest: a0326de455784a7ec6553dbed0440e17696d9b5c\n\
Signer #1 certificate MD5 digest: f9b17784940c0114fdc3d6c615011ee6\n\
Signer #1 key algorithm: RSA\n\
Signer #1 key size (bits): 3072\n\
Signer #1 public key SHA-256 digest: c464c7638c39a2c20e0b0b9c1f24db1aac987a25d728bf10c7a408ae7c87b8c5\n\
Signer #1 public key SHA-1 digest: 6328992f45c45ae7dc5c93c66ca45a95b93994a5\n\
Signer #1 public key MD5 digest: 603b75a89b3dc3cd36b9bd9afe2896b4\n";

    #[test]
    fn parses_apk_signature_details() {
        let verification = Verification::apk("app.apk".into(), true, APK_OUTPUT.into());
        assert_eq!(verification.status, "验签通过");
        assert!(verification.has_digest());
        assert_eq!(verification.groups.len(), 2);
        assert_eq!(verification.groups[0].title.as_deref(), Some("验签结果"));
        assert_eq!(verification.groups[1].title.as_deref(), Some("签名者 #1"));
        let signer = &verification.groups[1];
        assert_eq!(signer.rows[0].label, "证书 DN");
        assert_eq!(signer.rows[0].value, "CN=Fixture");
        assert!(!signer.rows[0].digest);
        assert_eq!(signer.rows[1].label, "证书 SHA-256 摘要");
        assert!(signer.rows[1].digest);
        assert_eq!(signer.rows.len(), 9);
    }

    #[test]
    fn formats_digests_with_case_and_colons() {
        let verification = Verification::apk("app.apk".into(), true, APK_OUTPUT.into());
        let plain = verification.formatted_text(DigestFormat::default());
        assert!(plain.contains("证书 SHA-256 摘要: 55cba5e9ab2b4657dbdcb0acae10449d6225dc03ef4fb285d3f5ae63825a09b2"));

        let upper = verification.formatted_text(DigestFormat {
            uppercase: true,
            colon: false,
        });
        assert!(upper.contains("55CBA5E9AB2B4657DBDCB0ACAE10449D6225DC03EF4FB285D3F5AE63825A09B2"));

        let colon = verification.formatted_text(DigestFormat {
            uppercase: true,
            colon: true,
        });
        assert!(colon.contains("55:CB:A5:E9:AB:2B:46:57:DB:DC:B0:AC:AE:10:44:9D:62:25:DC:03:EF:4F:B2:85:D3:F5:AE:63:82:5A:09:B2"));
    }

    #[test]
    fn digest_options_normalize_case_and_separators() {
        let plain = DigestFormat::default();
        assert_eq!(plain.apply("AA:BB:CC"), "aabbcc");
        let uppercase = DigestFormat {
            uppercase: true,
            colon: false,
        };
        assert_eq!(uppercase.apply("aa:bb:cc"), "AABBCC");
        let colon = DigestFormat {
            uppercase: false,
            colon: true,
        };
        assert_eq!(colon.apply("AABBCC"), "aa:bb:cc");
        let both = DigestFormat {
            uppercase: true,
            colon: true,
        };
        assert_eq!(both.apply("aa:bb:cc"), "AA:BB:CC");
    }

    const AAB_JARSIGNER: &str = "\njar verified, with signer errors.\n\nError: \n\
This jar contains entries whose certificate chain is invalid. Reason: PKIX path building failed\n\
This jar contains entries whose signer certificate is self-signed.\n\nWarning: \n\
This jar contains entries whose signer certificate will expire within six months. \n\
This jar contains signatures that do not include a timestamp.\n\n\
Re-run with the -verbose and -certs options for more details.\n";

    const AAB_KEYTOOL: &str = "Signer #1:\n\nCertificate #1:\n\
Owner: CN=Demo, OU=Dev, O=Example, L=Shenzhen, ST=Guangdong, C=CN\n\
Issuer: CN=Demo, OU=Dev, O=Example, L=Shenzhen, ST=Guangdong, C=CN\n\
Serial number: 82a7f87cc858c4f8\n\
Valid from: Wed Dec 16 17:32:02 CST 2026 until: Sat Dec 13 17:32:02 CST 2036\n\
Certificate fingerprints:\n\
\t SHA1: EA:32:B0:ED:E7:B1:BD:B9:D3:0C:37:D7:66:7D:9D:3B:A3:07:1C:B3\n\
\t SHA256: A3:FA:C8:FE:C3:7D:72:05:28:98:C7:A1:0D:16:58:D5:0F:EE:78:D0:D2:6F:DC:07:6E:5F:A3:9D:D5:8A:DC:8D\n\
Signature algorithm name: SHA256withRSA\n\
Subject Public Key Algorithm: 2048-bit RSA key\n\
Version: 3\n\n\
Extensions: \n\n\
#1: ObjectId: 2.5.29.14 Criticality=false\n\
SubjectKeyIdentifier [\n\
KeyIdentifier [\n\
0000: 71 E0 46 D9 FC 07 F0 31   A7 1E E2 B8 7A 69 C5 E8  q.F....1....zi..\n\
0010: 81 D3 3F 62                                        ..?b\n\
]\n\
]\n";

    #[test]
    fn collapses_aab_warnings_and_parses_certificate() {
        let verification = Verification::aab(
            "app.aab".into(),
            "签名完整，存在签名者警告",
            AAB_JARSIGNER.into(),
            AAB_KEYTOOL.into(),
        );
        assert_eq!(verification.warnings.len(), 4);
        assert_eq!(verification.warnings[0].level, WarningLevel::Error);
        assert_eq!(verification.warnings[2].level, WarningLevel::Warning);
        assert_eq!(verification.groups.len(), 1);
        let group = &verification.groups[0];
        assert_eq!(group.title.as_deref(), Some("签名者 #1"));
        assert_eq!(group.rows.len(), 9);
        assert_eq!(group.rows[4].label, "SHA-1 指纹");
        assert!(group.rows[4].digest);
        assert_eq!(group.rows[5].label, "SHA-256 指纹");
        assert!(group.rows[5].digest);
        assert!(group.extra.as_ref().unwrap().contains("ObjectId: 2.5.29.14"));
    }

    #[test]
    fn parses_keystore_entries() {
        let text = "Keystore type: PKCS12\n\
Keystore provider: SUN\n\n\
Your keystore contains 1 entry\n\n\
Alias name: test\n\
Creation date: Dec 16, 2026\n\
Entry type: PrivateKeyEntry\n\
Certificate chain length: 1\n\
Certificate[1]:\n\
Owner: CN=Test\n\
Issuer: CN=Test\n\
Serial number: 559a412cca65bb8c\n\
Valid from: Wed Dec 16 17:30:51 CST 2026 until: Fri Jan 15 17:30:51 CST 2027\n\
Certificate fingerprints:\n\
\t SHA1: CB:03:CE:52:B5:55:FF:00:EC:DA:6E:49:A9:20:58:73:E6:7D:EA:05\n\
\t SHA256: 1F:73:75:DA:73:E2:34:BF:37:77:07:D7:FA:4E:1F:10:15:D1:F7:CE:17:D5:36:DD:EB:A8:86:28:D8:E0:E3:9D\n\
Signature algorithm name: SHA256withRSA\n\
Subject Public Key Algorithm: 2048-bit RSA key\n\
Version: 3\n\n\
Extensions: \n\n\
#1: ObjectId: 2.5.29.14 Criticality=false\n\
SubjectKeyIdentifier [\n\
]\n\n\
*******************************************\n\
*******************************************\n";
        let groups = parse_keytool_groups(text);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].title.as_deref(), Some("密钥库"));
        assert_eq!(groups[1].title.as_deref(), Some("密钥库条目"));
        assert_eq!(groups[1].rows[0].label, "keyAlias");
        assert_eq!(groups[1].rows[0].value, "test");
        assert!(groups[1].extra.is_some());
        assert_eq!(
            groups[1]
                .rows
                .iter()
                .filter(|row| row.digest)
                .count(),
            2
        );
    }

    #[test]
    fn failed_verification_keeps_raw_details() {
        let raw = "DOES NOT VERIFY\nERROR: JAR signer CERT.RSA: signature not found";
        let verification = Verification::apk("broken.apk".into(), false, raw.into());
        assert_eq!(verification.warnings.len(), 0);
        assert_eq!(verification.formatted_text(DigestFormat::default()), raw);
    }
}
