#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Lang {
    Ru,
    En,
}

impl Lang {
    pub fn code(self) -> &'static str {
        match self {
            Lang::Ru => "ru",
            Lang::En => "en",
        }
    }

    pub fn detect() -> Self {
        for key in ["WARPFORGE_LANG", "LC_ALL", "LANG"] {
            if let Ok(val) = std::env::var(key) {
                let v = val.to_lowercase();
                if v.starts_with("ru") {
                    return Lang::Ru;
                }
                if v.starts_with("en") {
                    return Lang::En;
                }
            }
        }
        Lang::En
    }
}

#[inline]
pub fn tr(lang: Lang, ru: &'static str, en: &'static str) -> &'static str {
    match lang {
        Lang::Ru => ru,
        Lang::En => en,
    }
}
