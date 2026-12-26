use super::*;

#[derive(Clone, Debug, Default)]
pub struct GetConfigResp {
    pub ignored: GoSlice<String>,
    pub interval: f64,
    pub enabled: NullBool,
    pub ignored_enabled: NullBool,
    pub anonymize_client_ip: NullBool,
}

json_struct! {
    decode encode GetConfigResp = "querylog"."getConfigResp" {
        ignored: "ignored",
        interval: "interval",
        enabled: "enabled",
        ignored_enabled: "ignored_enabled",
        anonymize_client_ip: "anonymize_client_ip",
    }
}

#[derive(Clone, Debug, Default)]
pub struct LogEntry {
    pub time: Time,
    pub q_host: String,
    pub q_type: String,
    pub q_class: String,
    pub req_ecs: String,
    pub client_id: String,
    pub client_proto: ClientProto,
    pub upstream: String,
    pub answer: Base64<Vec<u8>>,
    pub orig_answer: Base64<Vec<u8>>,
    pub ip: String,
    pub result: filtering::QueryResult,
    pub elapsed: Duration,
    pub cached: bool,
    pub authenticated_data: bool,
}

json_struct! {
    encode LogEntry = "querylog"."logEntry" {
        time: "T",
        q_host: "QH",
        q_type: "QT",
        q_class: "QC",
        req_ecs: "ECS" omitempty,
        client_id: "CID" omitempty,
        client_proto: "CP",
        upstream: "Upstream" omitempty,
        answer: "Answer" omitempty,
        orig_answer: "OrigAnswer" omitempty,
        ip: "IP",
        result: "Result",
        elapsed: "Elapsed",
        cached: "Cached" omitempty,
        authenticated_data: "AD" omitempty,
    }
}
