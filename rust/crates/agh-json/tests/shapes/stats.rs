use super::*;

#[derive(Clone, Debug, Default)]
pub struct GetConfigResp {
    pub ignored: GoSlice<String>,
    pub interval: f64,
    pub enabled: NullBool,
    pub ignored_enabled: NullBool,
}

json_struct! {
    decode encode GetConfigResp = "stats"."getConfigResp" {
        ignored: "ignored",
        interval: "interval",
        enabled: "enabled",
        ignored_enabled: "ignored_enabled",
    }
}
