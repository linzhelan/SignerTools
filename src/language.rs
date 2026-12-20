use std::{env, fs, io, path::PathBuf};

pub const EN: &str = "en";
pub const ZH: &str = "zh-CN";

fn path() -> io::Result<PathBuf> {
    Ok(env::current_exe()?.with_file_name("data").join("language"))
}

fn preferred(saved: &str, system: &str) -> &'static str {
    let language = system.split(['-', '_']).next().unwrap_or_default();
    match saved.trim() {
        EN => EN,
        ZH => ZH,
        _ if language.eq_ignore_ascii_case("zh") => ZH,
        _ => EN,
    }
}

pub fn init() {
    let saved = path().and_then(fs::read_to_string).unwrap_or_default();
    let system = sys_locale::get_locale().unwrap_or_default();
    gpui_component::set_locale(preferred(&saved, &system));
}

pub fn save(locale: &str) -> io::Result<()> {
    let path = path()?;
    fs::create_dir_all(path.parent().unwrap())?;
    fs::write(path, locale)
}

pub fn chinese() -> bool {
    &*gpui_component::locale() == ZH
}

pub fn tr(zh: &'static str, en: &'static str) -> &'static str {
    if chinese() { zh } else { en }
}

macro_rules! tr_format {
    ($zh:literal, $en:literal $(, $arg:expr)* $(,)?) => {
        if $crate::language::chinese() {
            format!($zh $(, $arg)*)
        } else {
            format!($en $(, $arg)*)
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saved_language_overrides_system_language() {
        assert_eq!(preferred("en", "zh-CN"), EN);
        assert_eq!(preferred("zh-CN", "en-US"), ZH);
        assert_eq!(preferred("", "zh-TW"), ZH);
        assert_eq!(preferred("", "fr-FR"), EN);
    }
}
