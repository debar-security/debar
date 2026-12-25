#[macro_export]
macro_rules! listed_enum {
    ($(#[$attribute:meta])* pub enum $name:ident { $($variant:ident),+ $(,)? }) => {
        $(#[$attribute])*
        pub enum $name {
            $($variant),+
        }

        impl $name {
            pub const ALL: [Self; [$(Self::$variant),+].len()] = [$(Self::$variant),+];
        }
    };
}
