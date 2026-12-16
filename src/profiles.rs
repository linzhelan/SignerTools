use crate::{
    signing::ApkSchemes,
    verification::{Tools, checked_output},
};
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use std::{
    fs, io,
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;
use uuid::Uuid;

const CREDENTIAL_SERVICE: &str = "SignerTools.android-signing";
pub const STORE_PASSWORD: &str = "SIGNERTOOLS_STORE_PASSWORD";
pub const KEY_PASSWORD: &str = "SIGNERTOOLS_KEY_PASSWORD";
pub const CERTIFICATE_FIELDS: [(&str, &str); 6] = [
    ("CN", "姓名或通用名称"),
    ("OU", "组织单位"),
    ("O", "组织"),
    ("L", "城市"),
    ("ST", "省份或州"),
    ("C", "国家或地区代码"),
];

#[derive(Clone, Serialize, Deserialize)]
pub struct Profile {
    pub id: Uuid,
    pub name: String,
    pub alias: String,
    pub certificate: String,
    #[serde(default)]
    pub apk_schemes: Option<ApkSchemes>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum KeystoreFormat {
    Pkcs12,
    Jks,
}

impl KeystoreFormat {
    pub fn extension(self) -> &'static str {
        match self {
            Self::Jks => "jks",
            Self::Pkcs12 => "p12",
        }
    }
}

pub struct NewKeystore {
    pub name: String,
    pub alias: String,
    pub passwords: Passwords,
    pub format: KeystoreFormat,
    pub years: u32,
    pub subject: [String; 6],
}

#[derive(Serialize, Deserialize)]
pub struct Passwords {
    pub store: String,
    pub key: String,
}

impl Passwords {
    pub fn load(id: Uuid) -> Result<Option<Self>, String> {
        let entry = credential(id)?;
        match entry.get_password() {
            Ok(secret) => serde_json::from_str(&secret)
                .map(Some)
                .map_err(|error| error.to_string()),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(error) => Err(error.to_string()),
        }
    }

    pub fn save(&self, id: Uuid) -> Result<(), String> {
        let secret = serde_json::to_string(self).map_err(|error| error.to_string())?;
        credential(id)?
            .set_password(&secret)
            .map_err(|error| error.to_string())
    }

    pub fn forget(id: Uuid) -> Result<(), String> {
        match credential(id)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(error) => Err(error.to_string()),
        }
    }
}

fn credential(id: Uuid) -> Result<keyring::Entry, String> {
    keyring::Entry::new(CREDENTIAL_SERVICE, &id.to_string()).map_err(|error| error.to_string())
}

#[derive(Clone)]
pub struct Profiles {
    root: PathBuf,
}

impl Profiles {
    pub fn open() -> io::Result<Self> {
        let data = std::env::current_exe()?.with_file_name("data");
        let legacy = ProjectDirs::from("org", "SignerTools", "SignerTools")
            .map(|project| project.data_local_dir().join("keystores"));
        Self::open_at(&data, legacy.as_deref())
    }

    fn open_at(data: &Path, legacy: Option<&Path>) -> io::Result<Self> {
        let root = data.join("keystores");
        if !root.exists()
            && let Some(legacy) = legacy.filter(|path| path.is_dir())
        {
            fs::create_dir_all(data)?;
            let staged = tempfile::tempdir_in(data)?;
            for entry in fs::read_dir(legacy)? {
                let path = entry?.path();
                if path.is_file()
                    && matches!(
                        path.extension().and_then(|ext| ext.to_str()),
                        Some("json" | "keystore")
                    )
                {
                    fs::copy(&path, staged.path().join(path.file_name().unwrap()))?;
                }
            }
            fs::rename(staged.path(), &root)
                .or_else(|error| if root.is_dir() { Ok(()) } else { Err(error) })?;
        }
        fs::create_dir_all(&root)?;
        Ok(Self { root })
    }

    pub fn load(&self) -> io::Result<Vec<Profile>> {
        let mut profiles = Vec::<Profile>::new();
        for entry in fs::read_dir(&self.root)? {
            let path = entry?.path();
            if path
                .extension()
                .is_some_and(|extension| extension == "json")
            {
                profiles.push(serde_json::from_reader(fs::File::open(path)?)?);
            }
        }
        profiles.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.cmp(&b.id)));
        Ok(profiles)
    }

    pub fn file(&self, id: Uuid) -> PathBuf {
        self.root.join(format!("{id}.keystore"))
    }

    pub fn aliases(file: &Path, password: &str) -> io::Result<Vec<String>> {
        if password.is_empty() {
            return Err(io::Error::other("请填写 storePassword。"));
        }
        let listing = list_entries(file, password, None).map_err(|error| {
            io::Error::other(format!("请检查密钥库文件和 storePassword。\n{error}"))
        })?;
        let mut aliases = Vec::new();
        let mut current = None;
        for line in listing.lines() {
            if let Some(alias) = line.strip_prefix("Alias name: ") {
                current = Some(alias);
            } else if line == "Entry type: PrivateKeyEntry"
                && let Some(alias) = current.take()
                && !alias.starts_with('-')
            {
                aliases.push(alias.to_owned());
            }
        }
        if aliases.is_empty() {
            return Err(io::Error::other("密钥库没有可用于签名的私钥条目。"));
        }
        Ok(aliases)
    }

    pub fn import(
        &self,
        source: &Path,
        name: String,
        alias: String,
        passwords: &Passwords,
    ) -> io::Result<Profile> {
        let mut staged = NamedTempFile::new_in(&self.root)?;
        io::copy(&mut fs::File::open(source)?, staged.as_file_mut())?;
        let staged = staged.into_temp_path();
        let certificate = validate_credentials(&staged, &alias, passwords)?;
        let profile = Profile {
            id: Uuid::new_v4(),
            name,
            alias,
            certificate,
            apk_schemes: None,
        };
        staged.persist_noclobber(self.file(profile.id))?;
        if let Err(error) = self.save_credentials(&profile, passwords) {
            let _ = fs::remove_file(self.file(profile.id));
            return Err(error);
        }
        if let Err(error) = self.save(&profile) {
            let _ = Passwords::forget(profile.id);
            let _ = fs::remove_file(self.file(profile.id));
            return Err(error);
        }
        Ok(profile)
    }

    pub fn create(&self, options: NewKeystore) -> io::Result<Profile> {
        let NewKeystore {
            name,
            alias,
            passwords,
            format,
            years,
            mut subject,
        } = options;
        if name.is_empty() {
            return Err(io::Error::other("请填写配置名称。"));
        }
        check_required(&alias, &passwords)?;
        if passwords.store.chars().count() < 6 || passwords.key.chars().count() < 6 {
            return Err(io::Error::other(
                "storePassword 和 keyPassword 至少需要 6 个字符。",
            ));
        }
        if format == KeystoreFormat::Pkcs12 && passwords.store != passwords.key {
            return Err(io::Error::other(
                "创建 PKCS#12 时，keyPassword 必须与 storePassword 一致。",
            ));
        }
        let days = years
            .checked_mul(365)
            .filter(|days| *days > 0 && *days <= i32::MAX as u32)
            .ok_or_else(|| io::Error::other("请输入有效的证书年限。"))?;
        if subject[0].is_empty() {
            subject[0] = name.clone();
        }
        let country = &mut subject[5];
        if !country.is_empty()
            && (country.len() != 2 || !country.bytes().all(|value| value.is_ascii_alphabetic()))
        {
            return Err(io::Error::other(
                "国家或地区代码须为两个英文字母，例如 CN。",
            ));
        }
        country.make_ascii_uppercase();
        let subject = CERTIFICATE_FIELDS
            .iter()
            .zip(subject)
            .filter(|(_, value)| !value.is_empty())
            .map(|((attribute, _), value)| {
                let value = value.replace('\\', "\\\\").replace('"', "\\\"");
                format!("{attribute}=\"{value}\"")
            })
            .collect::<Vec<_>>()
            .join(",");
        let staged = tempfile::tempdir_in(&self.root)?;
        let store_type = match format {
            KeystoreFormat::Pkcs12 => "PKCS12",
            KeystoreFormat::Jks => "JKS",
        };
        let file = staged.path().join(format!("new.{}", format.extension()));
        let tools = Tools::locate()?;
        checked_output(
            tools
                .java_tool("keytool")
                .args([
                    "-J-Duser.language=en",
                    "-J-Duser.country=US",
                    "-genkeypair",
                    "-storetype",
                    store_type,
                    "-keyalg",
                    "RSA",
                    "-keysize",
                    "2048",
                    "-validity",
                    &days.to_string(),
                ])
                .args(["-alias", &alias, "-dname", &subject])
                .arg("-keystore")
                .arg(&file)
                .args([
                    "-storepass:env",
                    STORE_PASSWORD,
                    "-keypass:env",
                    KEY_PASSWORD,
                    "-noprompt",
                ])
                .env(STORE_PASSWORD, &passwords.store)
                .env(KEY_PASSWORD, &passwords.key),
        )?;
        self.import(&file, name, alias, &passwords)
    }

    pub fn update_credentials(&self, profile: &Profile, passwords: &Passwords) -> io::Result<()> {
        validate_credentials(&self.file(profile.id), &profile.alias, passwords)?;
        self.save_credentials(profile, passwords)
    }

    fn save_credentials(&self, profile: &Profile, passwords: &Passwords) -> io::Result<()> {
        passwords.save(profile.id).map_err(|error| {
            io::Error::other(format!("无法保存 storePassword 和 keyPassword：{error}"))
        })
    }

    pub fn export(&self, id: Uuid, path: &Path) -> io::Result<()> {
        let parent = path.parent().expect("save dialog returns an absolute path");
        let mut staged = NamedTempFile::new_in(parent)?;
        io::copy(&mut fs::File::open(self.file(id))?, staged.as_file_mut())?;
        staged.as_file().sync_all()?;
        staged.persist_noclobber(path)?;
        Ok(())
    }

    pub fn save(&self, profile: &Profile) -> io::Result<()> {
        let mut record = NamedTempFile::new_in(&self.root)?;
        serde_json::to_writer(record.as_file_mut(), profile)?;
        record.as_file().sync_all()?;
        record.persist(self.record(profile.id))?;
        Ok(())
    }

    pub fn remove(&self, id: Uuid) -> io::Result<()> {
        fs::remove_file(self.record(id))
    }

    fn record(&self, id: Uuid) -> PathBuf {
        self.root.join(format!("{id}.json"))
    }
}

fn check_required(alias: &str, passwords: &Passwords) -> io::Result<()> {
    if passwords.store.is_empty() || passwords.key.is_empty() || alias.trim().is_empty() {
        return Err(io::Error::other(
            "请填写 storePassword、keyAlias 和 keyPassword。",
        ));
    }
    if alias.starts_with('-') {
        return Err(io::Error::other("keyAlias 不能以连字符开头。"));
    }
    Ok(())
}

fn validate_credentials(file: &Path, alias: &str, passwords: &Passwords) -> io::Result<String> {
    check_required(alias, passwords)?;
    let certificate = list_entries(file, &passwords.store, Some(alias)).map_err(|error| {
        io::Error::other(format!("请检查 storePassword 和 keyAlias。\n{error}"))
    })?;
    if !certificate
        .lines()
        .any(|line| line == "Entry type: PrivateKeyEntry")
    {
        return Err(io::Error::other("此 keyAlias 对应的条目没有签名私钥。"));
    }
    let staged = tempfile::tempdir()?;
    let probe = staged.path().join("probe.zip");
    // ZIP end-of-central-directory record for an empty archive. jarsigner must open the private key to sign it.
    fs::write(&probe, b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0")?;
    checked_output(
        Tools::locate()?
            .java_tool("jarsigner")
            .args(["-J-Duser.language=en", "-J-Duser.country=US", "-keystore"])
            .arg(file)
            .args([
                "-storepass:env",
                STORE_PASSWORD,
                "-keypass:env",
                KEY_PASSWORD,
                "-signedjar",
            ])
            .arg(staged.path().join("signed.zip"))
            .arg(probe)
            .arg(alias)
            .env(STORE_PASSWORD, &passwords.store)
            .env(KEY_PASSWORD, &passwords.key),
    )
    .map_err(|error| io::Error::other(format!("无法使用此 keyPassword 签名。\n{error}")))?;
    Ok(certificate)
}

fn list_entries(file: &Path, password: &str, alias: Option<&str>) -> io::Result<String> {
    let tools = Tools::locate()?;
    let mut command = tools.java_tool("keytool");
    command
        .args([
            "-J-Duser.language=en",
            "-J-Duser.country=US",
            "-list",
            "-v",
            "-keystore",
        ])
        .arg(file)
        .args(["-storepass:env", STORE_PASSWORD])
        .env(STORE_PASSWORD, password);
    if let Some(alias) = alias {
        command.args(["-alias", alias]);
    }
    checked_output(&mut command)
}
