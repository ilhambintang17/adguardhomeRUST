use super::*;

#[derive(Clone, Debug, Default)]
pub struct Scalars {
    pub bool: bool,
    pub int: isize,
    pub int8: i8,
    pub int16: i16,
    pub int32: i32,
    pub int64: i64,
    pub uint: usize,
    pub uint8: u8,
    pub uint16: u16,
    pub uint32: u32,
    pub uint64: u64,
    pub float64: f64,
    pub string: String,
}

json_struct! {
    decode encode Scalars = "shapes"."scalars" {
        bool: "bool",
        int: "int",
        int8: "int8",
        int16: "int16",
        int32: "int32",
        int64: "int64",
        uint: "uint",
        uint8: "uint8",
        uint16: "uint16",
        uint32: "uint32",
        uint64: "uint64",
        float64: "float64",
        string: "string",
    }
}

#[derive(Clone, Debug, Default)]
pub struct Optional {
    pub bool: bool,
    pub int: isize,
    pub float64: f64,
    pub string: String,
    pub ptr: Option<isize>,
    pub slice: GoSlice<String>,
    pub map: GoMap<String>,
    pub any: Value,
    pub inner: Inner,
    pub null: NullBool,
    pub addr: Addr,
    pub time: Time,
}

json_struct! {
    decode encode Optional = "shapes"."optional" {
        bool: "bool" omitempty,
        int: "int" omitempty,
        float64: "float64" omitempty,
        string: "string" omitempty,
        ptr: "ptr" omitempty,
        slice: "slice" omitempty,
        map: "map" omitempty,
        any: "any" omitempty,
        // The option has no effect on structs.
        inner: "inner",
        null: "null" omitempty,
        addr: "addr" omitzero,
        time: "time" omitempty,
    }
}

#[derive(Clone, Debug, Default)]
pub struct Inner {
    pub a: isize,
    pub b: String,
    pub c: Option<Inner2>,
    pub d: GoSlice<String>,
}

json_struct! {
    decode encode Inner = "shapes"."inner" {
        a: "a",
        b: "b" omitempty,
        c: "c",
        d: "d",
    }
}

#[derive(Clone, Debug, Default)]
pub struct Inner2 {
    pub x: Option<String>,
    pub y: u8,
}

json_struct! {
    decode encode Inner2 = "shapes"."inner2" {
        x: "x",
        y: "y",
    }
}

#[derive(Clone, Debug, Default)]
pub struct Containers {
    pub slice: GoSlice<Inner>,
    pub slices: GoSlice<GoSlice<isize>>,
    pub ptr_slice: Option<GoSlice<Inner>>,
    pub slice_ptr: GoSlice<Option<Inner>>,
    pub map: GoMap<Inner>,
    pub map_slice: GoMap<GoSlice<isize>>,
    pub map_ptr: GoMap<Option<Inner2>>,
    pub slice_map: GoSlice<GoMap<bool>>,
    pub any: Value,
    pub anys: GoSlice<Value>,
    pub map_any: GoMap<Value>,
    pub ptr_ptr: Option<Option<isize>>,
    pub anonymous: Anonymous,
}

json_struct! {
    decode encode Containers = "shapes"."containers" {
        slice: "slice",
        slices: "slices",
        ptr_slice: "ptr_slice",
        slice_ptr: "slice_ptr",
        map: "map",
        map_slice: "map_slice",
        map_ptr: "map_ptr",
        slice_map: "slice_map",
        any: "any",
        anys: "anys",
        map_any: "map_any",
        ptr_ptr: "ptr_ptr",
        anonymous: "anonymous",
    }
}

#[derive(Clone, Debug, Default)]
pub struct Base {
    pub name: String,
    pub value: isize,
    pub upper: isize,
}

json_struct! {
    decode encode Base = "shapes"."base" {
        name: "name",
        value: "value",
        upper: "UPPER",
    }
}

#[derive(Clone, Debug, Default)]
pub struct Middle {
    pub base: Base,
    pub middle: isize,
    pub fold: isize,
}

json_struct! {
    decode encode Middle = "shapes"."middle" {
        embed base,
        middle: "middle",
        fold: "NAME",
    }
}

#[derive(Clone, Debug, Default)]
pub struct Other {
    pub lower: isize,
    pub kelvin: String,
}

json_struct! {
    decode encode Other = "shapes"."other" {
        lower: "upper",
        kelvin: "kelvins",
    }
}

#[derive(Clone, Debug, Default)]
pub struct Embedding {
    pub middle: Middle,
    pub own: isize,
    pub other: Other,
    pub last: isize,
}

json_struct! {
    decode encode Embedding = "shapes"."embedding" {
        embed middle,
        own: "own",
        embed other,
        last: "last-one",
    }
}

#[derive(Clone, Debug, Default)]
pub struct Custom {
    pub null: NullBool,
    pub addr: Addr,
    pub addr_ptr: Option<Addr>,
    pub addr_port: AddrPort,
    pub prefix: Prefix,
    pub addrs: GoSlice<Addr>,
    pub theme: Theme,
    pub duration: Duration,
    pub json_duration: JsonDuration,
    pub json_time: JsonTime,
    pub time: Time,
    pub time_ptr: Option<Time>,
    pub weekly: Option<Weekly>,
    pub weekly_value: Weekly,
    pub addr_map: GoMap<Addr>,
}

json_struct! {
    decode encode Custom = "shapes"."custom" {
        null: "null",
        addr: "addr",
        addr_ptr: "addr_ptr",
        addr_port: "addr_port",
        prefix: "prefix",
        addrs: "addrs",
        theme: "theme",
        duration: "duration",
        json_duration: "json_duration",
        json_time: "json_time",
        time: "time",
        time_ptr: "time_ptr",
        weekly: "weekly",
        weekly_value: "weekly_value",
        addr_map: "addr_map",
    }
}

#[derive(Clone, Debug, Default)]
pub struct Anonymous {
    pub port: u16,
}

json_struct! {
    decode encode Anonymous = r#"struct { Port uint16 "json:\"port\"" }"# {
        port: "port",
    }
}
