use super::*;

#[derive(Clone, Debug, Default)]
pub struct FilterAddJson {
    pub name: String,
    pub url: String,
    pub whitelist: bool,
}

json_struct! {
    decode encode FilterAddJson = "filtering"."filterAddJSON" {
        name: "name",
        url: "url",
        whitelist: "whitelist",
    }
}

#[derive(Clone, Debug, Default)]
pub struct FilterUrlReqData {
    pub name: String,
    pub url: String,
    pub enabled: bool,
}

json_struct! {
    decode encode FilterUrlReqData = "filtering"."filterURLReqData" {
        name: "name",
        url: "url",
        enabled: "enabled",
    }
}

#[derive(Clone, Debug, Default)]
pub struct FilterUrlReq {
    pub data: Option<FilterUrlReqData>,
    pub url: String,
    pub whitelist: bool,
}

json_struct! {
    decode encode FilterUrlReq = "filtering"."filterURLReq" {
        data: "data",
        url: "url",
        whitelist: "whitelist",
    }
}

#[derive(Clone, Debug, Default)]
pub struct FilteringRulesReq {
    pub rules: GoSlice<String>,
}

json_struct! {
    decode encode FilteringRulesReq = "filtering"."filteringRulesReq" {
        rules: "rules",
    }
}

#[derive(Clone, Debug, Default)]
pub struct FilterJson {
    pub url: String,
    pub name: String,
    pub last_updated: String,
    pub id: ApiId,
    pub rules_count: u64,
    pub enabled: bool,
}

json_struct! {
    decode encode FilterJson = "filtering"."filterJSON" {
        url: "url",
        name: "name",
        last_updated: "last_updated" omitempty,
        id: "id",
        rules_count: "rules_count",
        enabled: "enabled",
    }
}

#[derive(Clone, Debug, Default)]
pub struct FilteringConfig {
    pub filters: GoSlice<FilterJson>,
    pub whitelist_filters: GoSlice<FilterJson>,
    pub user_rules: GoSlice<String>,
    pub interval: u32,
    pub enabled: bool,
}

json_struct! {
    decode encode FilteringConfig = "filtering"."filteringConfig" {
        filters: "filters",
        whitelist_filters: "whitelist_filters",
        user_rules: "user_rules",
        interval: "interval",
        enabled: "enabled",
    }
}

#[derive(Clone, Debug, Default)]
pub struct RewriteEntryJson {
    pub domain: String,
    pub answer: String,
    pub enabled: NullBool,
}

json_struct! {
    decode encode RewriteEntryJson = "filtering"."rewriteEntryJSON" {
        domain: "domain",
        answer: "answer",
        enabled: "enabled",
    }
}

#[derive(Clone, Debug, Default)]
pub struct RewriteUpdateJson {
    pub target: RewriteEntryJson,
    pub update: RewriteEntryJson,
}

json_struct! {
    decode encode RewriteUpdateJson = "filtering"."rewriteUpdateJSON" {
        target: "target",
        update: "update",
    }
}

#[derive(Clone, Debug, Default)]
pub struct RewriteSettings {
    pub enabled: bool,
}

json_struct! {
    decode encode RewriteSettings = "filtering"."rewriteSettings" {
        enabled: "enabled",
    }
}

#[derive(Clone, Debug, Default)]
pub struct SafeSearchConfig {
    pub enabled: bool,
    pub bing: bool,
    pub duck_duck_go: bool,
    pub ecosia: bool,
    pub google: bool,
    pub pixabay: bool,
    pub yandex: bool,
    pub you_tube: bool,
}

json_struct! {
    decode encode SafeSearchConfig = "filtering"."SafeSearchConfig" {
        enabled: "enabled",
        bing: "bing",
        duck_duck_go: "duckduckgo",
        ecosia: "ecosia",
        google: "google",
        pixabay: "pixabay",
        yandex: "yandex",
        you_tube: "youtube",
    }
}

#[derive(Clone, Debug, Default)]
pub struct BlockedServices {
    pub schedule: Option<Weekly>,
    pub ids: GoSlice<String>,
}

json_struct! {
    decode encode BlockedServices = "filtering"."BlockedServices" {
        schedule: "schedule",
        ids: "ids",
    }
}

#[derive(Clone, Debug, Default)]
pub struct Request {
    pub url: String,
    pub whitelist: bool,
}

json_struct! {
    decode encode Request = "filtering"."request" {
        url: "url",
        whitelist: "whitelist",
    }
}

#[derive(Clone, Debug, Default)]
pub struct Req {
    pub white: bool,
}

json_struct! {
    decode encode Req = "filtering"."Req" {
        white: "whitelist",
    }
}

#[derive(Clone, Debug, Default)]
pub struct Settings {
    pub enabled: NullBool,
}

json_struct! {
    decode encode Settings = r#"struct { Enabled aghalg.NullBool "json:\"enabled\"" }"# {
        enabled: "enabled",
    }
}

/// `filtering.Result` in the query log.
#[derive(Clone, Debug, Default)]
pub struct QueryResult {
    pub dns_rewrite_result: Option<DnsRewriteResult>,
    pub canon_name: String,
    pub service_name: String,
    pub ip_list: GoSlice<Addr>,
    pub rules: GoSlice<Option<ResultRule>>,
    pub reason: u8,
    pub is_filtered: bool,
}

json_struct! {
    encode QueryResult = "filtering"."Result" {
        dns_rewrite_result: "DNSRewriteResult" omitempty,
        canon_name: "CanonName" omitempty,
        service_name: "ServiceName" omitempty,
        ip_list: "IPList" omitempty,
        rules: "Rules" omitempty,
        reason: "Reason" omitempty,
        is_filtered: "IsFiltered" omitempty,
    }
}

#[derive(Clone, Debug, Default)]
pub struct ResultRule {
    pub text: String,
    pub ip: Addr,
    pub filter_list_id: ApiId,
}

json_struct! {
    encode ResultRule = "filtering"."ResultRule" {
        text: "Text" omitempty,
        ip: "IP" omitzero,
        filter_list_id: "FilterListID" omitempty,
    }
}

#[derive(Clone, Debug, Default)]
pub struct DnsRewriteResult {
    /// Go sorts the types of the records as text.
    pub response: BTreeMap<String, GoSlice<Value>>,
    pub rcode: isize,
}

json_struct! {
    encode DnsRewriteResult = "filtering"."DNSRewriteResult" {
        response: "Response" omitempty,
        rcode: "RCode" omitempty,
    }
}
