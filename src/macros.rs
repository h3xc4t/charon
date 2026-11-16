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

            /// The discriminant.
            #[must_use]
            #[expect(clippy::as_conversions, reason = "fieldless repr(u8) discriminant")]
            pub const fn discriminant(self) -> u8 {
                self as u8
            }

            /// The discriminant as an array index, always below `COUNT`.
            #[must_use]
            #[expect(clippy::as_conversions, reason = "fieldless repr(u8) discriminant")]
            pub const fn index(self) -> usize {
                self as usize
            }

            /// The variant with discriminant `index`, if there is one.
            #[must_use]
            #[expect(clippy::indexing_slicing, reason = "index < COUNT is checked first")]
            pub const fn from_index(index: usize) -> Option<Self> {
                if index < Self::COUNT {
                    Some(Self::ALL[index])
                } else {
                    None
                }
            }

            /// This variant's entry in a table with one entry per variant.
            #[must_use]
            #[expect(
                clippy::indexing_slicing,
                reason = "index() < COUNT, the table's length, by construction"
            )]
            pub const fn pick<T>(self, table: &[T; Self::COUNT]) -> &T {
                &table[self.index()]
            }
        }
    };
}
