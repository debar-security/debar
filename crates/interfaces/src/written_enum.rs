macro_rules! written_enum {
    ($(#[$attribute:meta])* $visibility:vis enum $name:ident { $($variant:ident => $word:expr),+ $(,)? }) => {
        $(#[$attribute])*
        $visibility enum $name {
            $($variant),+
        }

        impl $name {
            pub(crate) const fn name(self) -> &'static str {
                match self {
                    $(Self::$variant => $word),+
                }
            }

            #[cfg(test)]
            pub(crate) const WRITTEN: &'static [&'static str] = &[$($word),+];
        }
    };
}

pub(crate) use written_enum;
