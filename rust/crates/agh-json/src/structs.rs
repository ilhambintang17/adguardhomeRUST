//! Declaration of structs.

use crate::decode::DecodeFields;
use crate::encode::EncodeFields;

pub use crate::text::eq_fold;

/// Names of the members of a struct.
pub struct Names {
    pub own: &'static [&'static str],
    /// Names of the embedded structs.
    pub embedded: &'static [&'static Names],
}

impl Names {
    /// Checks the names and returns the number of levels of embedding, with one
    /// for the struct itself.
    pub const fn levels(&self) -> usize {
        self.check(self);

        self.count_levels()
    }

    const fn count_levels(&self) -> usize {
        let mut max = 0;
        let mut i = 0;
        while i < self.embedded.len() {
            let n = self.embedded[i].count_levels();
            max = if n > max { n } else { max };
            i += 1;
        }

        max + 1
    }

    /// Panics if a name occurs in `root` twice or needs to be escaped.
    const fn check(&self, root: &Self) {
        let mut i = 0;
        while i < self.own.len() {
            let name = self.own[i].as_bytes();
            assert!(root.count(name) == 1, "two members have the same name");
            let mut j = 0;
            while j < name.len() {
                assert!(
                    name[j].is_ascii_alphanumeric() || name[j] == b'_' || name[j] == b'-',
                    "unsupported character in a name",
                );
                j += 1;
            }
            i += 1;
        }

        let mut i = 0;
        while i < self.embedded.len() {
            self.embedded[i].check(root);
            i += 1;
        }
    }

    const fn count(&self, name: &[u8]) -> usize {
        let mut n = 0;
        let mut i = 0;
        while i < self.own.len() {
            n += same(self.own[i].as_bytes(), name) as usize;
            i += 1;
        }

        let mut i = 0;
        while i < self.embedded.len() {
            n += self.embedded[i].count(name);
            i += 1;
        }

        n
    }
}

const fn same(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }

    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }

    true
}

/// Returns the names of a field that `_field` selects.
pub const fn decoded_names<S, F: DecodeFields>(_field: fn(&S) -> &F) -> &'static Names {
    &F::NAMES
}

/// Returns the names of a field that `_field` selects.
pub const fn encoded_names<S, F: EncodeFields>(_field: fn(&S) -> &F) -> &'static Names {
    &F::NAMES
}

/// Declares how a struct looks in JSON.
///
/// The types of the fields must implement the needed traits, and the struct
/// must implement [`Default`] where Go creates it by itself.  The names in the
/// header are the Go package and type, which are visible in errors.  For an
/// anonymous Go struct, give its complete type as a single literal.
///
/// ```
/// use agh_json::{GoSlice, json_struct};
///
/// #[derive(Default)]
/// struct Page {
///     limit: u16,
/// }
///
/// #[derive(Default)]
/// struct Request {
///     hosts: GoSlice<String>,
///     comment: String,
///     page: Page,
/// }
///
/// json_struct! { decode encode Page = "home"."page" { limit: "limit" } }
///
/// json_struct! {
///     decode encode Request = "home"."request" {
///         hosts: "hosts",
///         comment: "comment" omitempty,
///         embed page,
///     }
/// }
///
/// let mut req = Request::default();
/// let err = agh_json::unmarshal(br#"{"Hosts": [1], "limit": 5}"#, &mut req).unwrap_err();
/// assert_eq!(err.to_string(), "json: cannot unmarshal number into request.Hosts.0 of type string");
/// assert_eq!(req.page.limit, 5);
/// ```
///
/// `embed` stands for an embedded Go struct.  An encoded one may be an
/// [`Option`], whose fields are left out when it is absent.  A decoded one may
/// not, since Go can't set embedded pointers to unexported types.
///
/// Go drops fields of embedded structs that are hidden by other fields with the
/// same name.  Such structs do not compile here.
#[macro_export]
macro_rules! json_struct {
    (decode encode $t:ident = $pkg:literal . $name:literal $fields:tt) => {
        $crate::go_type!($t = $pkg . $name);
        $crate::json_struct!(@decode $t $fields);
        $crate::json_struct!(@encode $t $fields);
    };
    (decode $t:ident = $pkg:literal . $name:literal $fields:tt) => {
        $crate::go_type!($t = $pkg . $name);
        $crate::json_struct!(@decode $t $fields);
    };
    (encode $t:ident = $pkg:literal . $name:literal $fields:tt) => {
        $crate::go_type!($t = $pkg . $name);
        $crate::json_struct!(@encode $t $fields);
    };
    (decode encode $t:ident = $full:literal $fields:tt) => {
        $crate::go_type!($t = $full);
        $crate::json_struct!(@decode $t $fields);
        $crate::json_struct!(@encode $t $fields);
    };
    (decode $t:ident = $full:literal $fields:tt) => {
        $crate::go_type!($t = $full);
        $crate::json_struct!(@decode $t $fields);
    };
    (encode $t:ident = $full:literal $fields:tt) => {
        $crate::go_type!($t = $full);
        $crate::json_struct!(@encode $t $fields);
    };

    (@decode $t:ident { $($fields:tt)* }) => {
        impl $crate::Decode for $t {
            fn decode(&mut self, r: &mut $crate::Reader<'_>) {
                $crate::decode::decode_struct(self, r);
            }
        }

        $crate::json_struct!(@split decode $t [] [] $($fields)*);
    };
    (@encode $t:ident { $($fields:tt)* }) => {
        impl $crate::Encode for $t {
            fn encode(&self, out: &mut Vec<u8>) -> Result<(), $crate::Error> {
                let mut o = $crate::encode::Object::new(out);
                $crate::encode::EncodeFields::encode_fields(self, &mut o)?;
                o.end();

                Ok(())
            }
        }

        $crate::json_struct!(@split encode $t [] [] $($fields)*);
    };

    // Collects the named fields and all fields in their order.
    (@split $mode:ident $t:ident [$($named:tt)*] [$($all:tt)*]
        embed $f:ident $(, $($rest:tt)*)?) => {
        $crate::json_struct!(@split $mode $t
            [$($named)*]
            [$($all)* (embed $f)]
            $($($rest)*)?);
    };
    (@split $mode:ident $t:ident [$($named:tt)*] [$($all:tt)*]
        $f:ident : $key:literal $($opt:ident)? $(, $($rest:tt)*)?) => {
        $crate::json_struct!(@split $mode $t
            [$($named)* ($f $key)]
            [$($all)* (field $f $key $($opt)?)]
            $($($rest)*)?);
    };

    (@split decode $t:ident [$(($f:ident $key:literal))*] [$($all:tt)*]) => {
        impl $crate::decode::DecodeFields for $t {
            const NAMES: $crate::structs::Names = $crate::structs::Names {
                own: &[$($key),*],
                embedded: $crate::json_struct!(@embedded decoded_names $t [] $($all)*),
            };

            fn decode_field(
                &mut self,
                name: &str,
                fold: bool,
                level: usize,
                r: &mut $crate::Reader<'_>,
            ) -> bool {
                if level > 0 {
                    $($crate::json_struct!(@decode_embed self $all name fold level r);)*

                    return false;
                }

                // An unknown name is the usual case for the fold pass, so it
                // compares only then.
                let key = if fold {
                    [$($key),*]
                        .into_iter()
                        .find(|key| $crate::structs::eq_fold(name, key))
                } else {
                    Some(name)
                };
                match key {
                    $(Some($key) => $crate::Decode::decode(&mut self.$f, r),)*
                    _ => return false,
                }

                true
            }
        }
    };
    (@embedded $get:ident $t:ident [$($f:ident)*]) => {
        &[$($crate::structs::$get(|v: &$t| &v.$f)),*]
    };
    (@embedded $get:ident $t:ident [$($found:ident)*] (embed $f:ident) $($rest:tt)*) => {
        $crate::json_struct!(@embedded $get $t [$($found)* $f] $($rest)*)
    };
    (@embedded $get:ident $t:ident [$($found:ident)*] ($($field:tt)*) $($rest:tt)*) => {
        $crate::json_struct!(@embedded $get $t [$($found)*] $($rest)*)
    };
    (@decode_embed $self:ident (embed $f:ident) $name:ident $fold:ident $level:ident $r:ident) => {
        if $crate::decode::DecodeFields::decode_field(
            &mut $self.$f, $name, $fold, $level - 1, $r,
        ) {
            return true;
        }
    };
    (@decode_embed $self:ident ($($field:tt)*) $name:ident $fold:ident $level:ident $r:ident) => {};

    (@split encode $t:ident [$(($f:ident $key:literal))*] [$($all:tt)*]) => {
        impl $crate::encode::EncodeFields for $t {
            const NAMES: $crate::structs::Names = $crate::structs::Names {
                own: &[$($key),*],
                embedded: $crate::json_struct!(@embedded encoded_names $t [] $($all)*),
            };

            fn encode_fields(
                &self,
                o: &mut $crate::encode::Object<'_>,
            ) -> Result<(), $crate::Error> {
                const { <Self as $crate::encode::EncodeFields>::NAMES.levels() };
                $($crate::json_struct!(@encode_one self o $all);)*

                Ok(())
            }
        }
    };
    (@encode_one $self:ident $o:ident (embed $f:ident)) => {
        $crate::encode::EncodeFields::encode_fields(&$self.$f, $o)?;
    };
    (@encode_one $self:ident $o:ident (field $f:ident $key:literal)) => {
        $o.field(concat!("\"", $key, "\":"), &$self.$f)?;
    };
    (@encode_one $self:ident $o:ident (field $f:ident $key:literal omitempty)) => {
        if !$crate::encode::OmitEmpty::is_empty_value(&$self.$f) {
            $o.field(concat!("\"", $key, "\":"), &$self.$f)?;
        }
    };
    (@encode_one $self:ident $o:ident (field $f:ident $key:literal omitzero)) => {
        if !$crate::encode::OmitZero::is_zero_value(&$self.$f) {
            $o.field(concat!("\"", $key, "\":"), &$self.$f)?;
        }
    };
}
