//! Crate-internal macros.

/// Declares a field-less `#[repr(u8)]` enum whose discriminants are dense
/// indices, together with `COUNT`, `ALL`, `index` and `from_index`.
///
/// `COUNT` is derived from the variant list, so adding a variant can never
/// leave a hand-maintained constant behind.
macro_rules! flat_enum {
    (
        $(#[$meta:meta])*
        $vis:vis enum $name:ident {
            $($(#[$vmeta:meta])* $variant:ident,)+
        }
    ) => {
        $(#[$meta])*
        #[repr(u8)]
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        $vis enum $name {
            $($(#[$vmeta])* $variant,)+
        }

        impl $name {
            /// Every variant, in discriminant order.
            pub const ALL: [Self; Self::COUNT] = [$(Self::$variant,)+];

            /// Number of variants.
            pub const COUNT: usize = [$(Self::$variant,)+].len();

            /// The discriminant as an array index.
            #[must_use]
            pub const fn index(self) -> usize {
                self as usize
            }

            /// The variant with discriminant `index`, if there is one.
            #[must_use]
            pub const fn from_index(index: usize) -> Option<Self> {
                if index < Self::COUNT {
                    Some(Self::ALL[index])
                } else {
                    None
                }
            }
        }
    };
}
