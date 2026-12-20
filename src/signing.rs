use crate::language::tr;
use crate::{
    profiles::{KEY_PASSWORD, Passwords, Profile, STORE_PASSWORD},
    verification::{PackageKind, Tools, checked_output, idsig_path},
};
use serde::{Deserialize, Serialize};
use std::{
    ffi::OsString,
    fs, io,
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, Serialize, Deserialize)]
pub struct ApkSchemes {
    pub v1: bool,
    pub v2: bool,
    pub v3: bool,
    pub v4: bool,
}

impl Default for ApkSchemes {
    fn default() -> Self {
        Self {
            v1: true,
            v2: true,
            v3: true,
            v4: false,
        }
    }
}

impl ApkSchemes {
    pub const NAMES: [&'static str; 4] = ["v1", "v2", "v3", "v4"];

    pub fn enabled(self) -> [bool; 4] {
        [self.v1, self.v2, self.v3, self.v4]
    }

    pub fn validate(self) -> io::Result<()> {
        if self.v4 && !(self.v2 || self.v3) {
            return Err(io::Error::other(tr(
                "启用 v4 时，请同时启用 v2 或 v3。",
                "Enable v2 or v3 to use v4.",
            )));
        }
        if !(self.v1 || self.v2 || self.v3) {
            return Err(io::Error::other(tr(
                "请至少启用一种 APK 签名模式。",
                "Select at least one APK signing scheme.",
            )));
        }
        Ok(())
    }
}

pub struct SignedPackage {
    pub file: PathBuf,
    pub idsig: Option<PathBuf>,
}

pub fn sign_file(
    input: &Path,
    output_dir: &Path,
    keystore: &Path,
    profile: &Profile,
    passwords: &Passwords,
) -> io::Result<SignedPackage> {
    let kind = PackageKind::from_path(input).ok_or_else(|| {
        io::Error::other(tr(
            "请选择 .apk 或 .aab 文件。",
            "Choose an .apk or .aab file.",
        ))
    })?;
    if kind.is_keystore() {
        return Err(io::Error::other(tr(
            "密钥库无法签名，请选择 .apk 或 .aab 文件。",
            "Choose an .apk or .aab file. A keystore cannot be signed.",
        )));
    }
    let is_apk = matches!(kind, PackageKind::Apk);
    let tools = Tools::locate()?;
    let alias = &profile.alias;
    let work = tempfile::tempdir_in(output_dir)?;
    let output = tempfile::TempPath::try_from_path(work.path().join("signed-package"))?;
    let mut v4_signature = None;
    match kind {
        PackageKind::Apk => {
            let aligned = work.path().join("aligned.apk");
            let mut signer = tools.apksigner()?;
            signer
                .arg("sign")
                .arg("--ks")
                .arg(keystore)
                .args(["--ks-key-alias", alias]);
            if let Some(schemes) = profile.apk_schemes {
                schemes.validate()?;
                for (name, enabled) in ApkSchemes::NAMES.into_iter().zip(schemes.enabled()) {
                    signer
                        .arg(format!("--{name}-signing-enabled"))
                        .arg(if enabled { "true" } else { "false" });
                }
                if schemes.v4 {
                    v4_signature = Some(idsig_path(&output));
                }
            } else {
                signer.args(["--v4-signing-enabled", "false"]);
            }
            checked_output(
                tools
                    .zipalign()
                    .args(["-P", "16", "4"])
                    .arg(input)
                    .arg(&aligned),
            )?;
            checked_output(
                signer
                    .args([
                        "--ks-pass",
                        "env:SIGNERTOOLS_STORE_PASSWORD",
                        "--key-pass",
                        "env:SIGNERTOOLS_KEY_PASSWORD",
                    ])
                    .arg("--out")
                    .arg(&output)
                    .arg(aligned)
                    .env(STORE_PASSWORD, &passwords.store)
                    .env(KEY_PASSWORD, &passwords.key),
            )?;
            let (valid, details) = tools.verify_apk(&output)?;
            if !valid {
                return Err(io::Error::other(tr_format!(
                    "自动验签失败：{details}",
                    "Verification after signing failed: {details}"
                )));
            }
        }
        PackageKind::Aab => {
            checked_output(
                tools
                    .java_tool("jarsigner")
                    .arg("-keystore")
                    .arg(keystore)
                    .args([
                        "-storepass:env",
                        STORE_PASSWORD,
                        "-keypass:env",
                        KEY_PASSWORD,
                    ])
                    .arg("-signedjar")
                    .arg(&output)
                    .arg(input)
                    .arg(alias)
                    .env(STORE_PASSWORD, &passwords.store)
                    .env(KEY_PASSWORD, &passwords.key),
            )?;
            let verdict = checked_output(
                tools
                    .java_tool("jarsigner")
                    .args([
                        "-J-Duser.language=en",
                        "-J-Duser.country=US",
                        "-verify",
                        "-strict",
                        "-keystore",
                    ])
                    .arg(keystore)
                    .args(["-storepass:env", STORE_PASSWORD])
                    .arg(&output)
                    .arg(alias)
                    .env(STORE_PASSWORD, &passwords.store),
            )?;
            if !verdict.lines().any(|line| line.trim() == "jar verified.") {
                return Err(io::Error::other(tr_format!(
                    "自动验签失败：{verdict}",
                    "Verification after signing failed: {verdict}"
                )));
            }
        }
        PackageKind::Keystore => unreachable!("keystore is rejected above"),
    }

    let stem = input.file_stem().expect("supported package has a stem");
    let extension = input
        .extension()
        .expect("supported package has an extension");
    let mut staged = output;
    let mut index = 1;
    loop {
        let mut name = OsString::from(stem);
        name.push("-signed");
        if index > 1 {
            name.push(format!(" ({index})"));
        }
        name.push(".");
        name.push(extension);
        let destination = output_dir.join(name);
        let sidecar = idsig_path(&destination);
        if is_apk && sidecar.exists() {
            index += 1;
            continue;
        }
        let companion = if let Some(signature) = &v4_signature {
            let mut source = fs::File::open(signature)?;
            let mut file = match fs::File::create_new(&sidecar) {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    index += 1;
                    continue;
                }
                Err(error) => return Err(error),
            };
            let temporary = tempfile::TempPath::try_from_path(sidecar)?;
            let copy = io::copy(&mut source, &mut file);
            drop(file);
            copy?;
            Some(temporary)
        } else {
            None
        };
        match staged.persist_noclobber(&destination) {
            Ok(()) => {
                let idsig = companion.map(|mut path| {
                    path.disable_cleanup(true);
                    path.to_path_buf()
                });
                return Ok(SignedPackage {
                    file: destination,
                    idsig,
                });
            }
            Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {
                staged = error.path;
                index += 1;
            }
            Err(error) => return Err(error.error),
        }
    }
}
