# Go test audit: urlfilter v0.23.4

Source audited: `github.com/AdguardTeam/urlfilter@v0.23.4`, package directories
`urlfilter`, `rules`, and `filterlist`. The inventory below contains every
top-level `Test*` and `Fuzz*` functions in those directories: 29 in `urlfilter`,
58 in `rules`, and 9 in `filterlist` (96 total). Benchmark functions are not
tests and are outside this map; the required per-rule memory/performance work
belongs to the coordinator's solo benchmark slot.

## Rust evidence keys

- **O** — `rust/crates/agh-urlfilter/tests/oracle.rs::differential_urlfilter`.
  `fixed()` exercises `Input::Rule`, `Input::Match`, and `Input::Regexp`; the
  same test then runs the deterministic `Rng::input()` differential generator.
  Its fixed groups include rule parsing and modifiers, hosts records, client
  and GeoIP restrictions, badfilter, DNS types, public-suffix wildcards,
  rewrite parsing/selection/exceptions, regex syntax and Unicode, invalid
  bytes, and list IDs. The final recorded run is 5,866 fixed inputs plus
  3,752,928 generated inputs, seed `2026122601`, 0 differences in 600 s.
- **M** — `rust/crates/agh-urlfilter/tests/matches.rs::hostname_rules_and_hosts_families`.
- **A** — `rust/crates/agh-urlfilter/tests/matches.rs::network_allow_overrides_hosts`.
- **W** — `rust/crates/agh-urlfilter/tests/matches.rs::shortcut_collisions_change_rewrite_order`.

`O` names are test functions and fixed-input groups, not claims that Rust
reimplements Go-only package APIs. `partial` means the DNS-relevant assertions
map, with the remaining Go-only context/API or missing exact regression input
called out in the row. Entries marked not applicable state their scope reason.

## Package `urlfilter`

| Go test | Status | Rust counterpart or exclusion |
|---|---|---|
| `TestEngine_MatchRequest` | not applicable | Tests the general web engine result fields (document, CSP, cookie, stealth, replace); this crate exposes only the DNS engine. DNS basic-rule selection is covered by O and A. |
| `FuzzNewEngine` | not applicable | Fuzzes construction of the general engine including cosmetic rules; no general engine or cosmetic parser exists in this crate. DNS list parsing is covered by O's generated rules and lists. |
| `TestDNSResult_DNSRewrites` | mapped | O's fixed `rewrite_rules` group covers rewrite selection, exceptions, allow/important precedence, CNAME, all-disable, and exception ordering; W covers shortcut-collision ordering. |
| `TestDNSEngine_MatchRequest_dnsRewrite` | mapped | O's `rewrite_type_rules` group covers shorthand and full A/AAAA/CNAME/TXT/MX/SRV/PTR/SVCB/HTTPS records, filtering and exceptions. |
| `TestDNSResult_DNSRewrites_exceptionShift` | mapped | O's `excluded.example` fixed rules reproduce both exceptions removing earlier rewrite entries. |
| `TestDNSEnginePriority` | mapped | A verifies allowlist precedence over hosts; O's multi-list and priority fixed groups cover basic-rule selection. |
| `TestDNSEngineMatchHostname` | mapped | M covers network and hosts-file matches, v4/v6 multiplicity and misses; O adds case, slash, host-line, and byte-input cases. |
| `TestHostLevelNetworkRuleWithProtocol` | mapped | O fixed `Input::Rule`/`Input::Match` cases include `://example.org`. |
| `TestRegexp` | mapped | O's `Input::Regexp` corpus covers translated Go RE2 syntax, inline flags, Unicode, invalid syntax, and match results. |
| `TestMultipleIPPerHost` | mapped | M covers multiple v4/v6 records; O checks host-rule text, list ID, address family and ordering. |
| `TestClientTags` | mapped | O's ctag fixed groups cover allow/deny tags and badfilter interactions. |
| `TestClient` | mapped | O's client groups cover IDs, IPv4/IPv6 addresses and prefixes, exclusions, and escaped values. |
| `TestRespGeo_country` | mapped | O's response-country fixed group checks positive and negative country restrictions and answer gating. |
| `TestRespGeo_asn` | mapped | O checks ASN allow/deny values and answer gating. |
| `TestBadfilterRules` | mapped | O's fixed badfilter matrices exercise matching, nonmatching and multiple exclusions. |
| `TestDNSEngine_MatchRequest_dnsType` | mapped | O's DNS-type fixed group checks positive, negative, multiple and invalid types. |
| `TestSlash` | mapped | O includes `/*` normalization and slash/anchor pattern cases. |
| `FuzzDNSEngine_Match` | mapped | O's deterministic generated `Input::Rule` and `Input::Match` batches mutate rule bytes and query hostnames and compare Go with Rust. |
| `TestCosmeticEngine_Match_elementHiding` | not applicable | Cosmetic element-hiding engine and CSS results are outside the DNS crate. |
| `TestCosmeticEngine_Match_elementHidingNoDisabled` | not applicable | Cosmetic engine option/result behavior is outside the DNS crate. |
| `TestCosmeticEngine_Match_elementHidingNoGeneric` | not applicable | Generic cosmetic-rule selection is outside the DNS crate. |
| `TestCosmeticEngine_Match_elementHidingNoCSS` | not applicable | CSS cosmetic output is outside the DNS crate. |
| `FuzzCosmeticEngine_Match` | not applicable | Fuzzes the omitted cosmetic engine and CSS rules. |
| `TestEmptyNetworkEngine` | mapped | O includes an exact empty-list `DnsEngine` construction and `example.org` query, which asserts no match; the separate generic `NetworkEngine` API remains out of scope. |
| `TestMatchWhitelistRule` | mapped | O includes the exact `||example.org^$script` and `@@http://example.org^` list and `example.org` DNS query; it checks the DNS-engine allow result. Generic `TypeScript` request handling remains outside this crate. |
| `TestMatchImportantRule` | mapped | O includes the exact three rules and all three hosts from this test; it checks allow selection for the first two queries and important-rule selection for `test2.example.org`. The generic `NetworkEngine` API remains out of scope. |
| `TestMatchSourceRule` | not applicable | Requires web source hostname/URL context; `DnsRequest` intentionally has no source request fields. |
| `TestMatchSimplePattern` | not applicable | Matches a web URL path/query and source URL (`_prebid_`); this crate only matches DNS hostnames. |
| `FuzzNetworkEngine_Match` | partial | O fuzzes DNS hostname/rule/list paths; generic web URL and source-request behavior in `NetworkEngine` is outside this crate. |

## Package `rules`

| Go test | Status | Rust counterpart or exclusion |
|---|---|---|
| `TestNewCosmeticRule` | not applicable | Parses cosmetic rules, which the DNS crate ignores. |
| `TestCosmeticRule_Match` | not applicable | Cosmetic matching is outside this crate. |
| `TestCosmeticRule_Match_wildcardTLD` | not applicable | Cosmetic wildcard matching is outside this crate; DNS wildcard restrictions are covered by O. |
| `FuzzCosmeticRule_Match` | not applicable | Fuzzes the omitted cosmetic matcher. |
| `TestSplitWithEscapeCharacter` | mapped | O's escaped `$client`/modifier cases exercise escaped separators through the DNS rule parser. |
| `TestPatternToRegexp` | mapped | O `Input::Regexp` compares compile validity and match behavior for fixed Go regexp patterns; O rule cases cover wildcard-to-regexp behavior. |
| `TestNetworkRule_options` | partial | The Go test calls exported `IsOptionEnabled`/`IsOptionDisabled` bitset introspection methods; Rust has no option-bitset API. O checks DNS-visible parse and matching behavior for option modifiers. |
| `TestNetworkRuleOption_Count` | partial | Go exports `NetworkRuleOption.Count`, but Rust does not expose the internal option bitset. O compares observable rule priority, including option-specificity cases. |
| `TestNetworkRule_disabledOptions` | partial | The Go test calls exported option-bitset introspection methods; Rust exposes DNS match results only. O checks the `document,~extension` combination through matching. |
| `TestNetworkRule_Match_simpleBasicRules` | partial | O includes exact DNS equivalents for `||host.example^`, `||host.example/*`, and `/host\.example/`, plus the GitHub false-positive boundary hosts. The arbitrary web URL/path branches are outside this crate. |
| `TestNetworkRule_invalidModifiers` | mapped | O `Input::Rule` fixed cases compare parser errors for invalid DNS-relevant modifiers. |
| `TestNetworkRule_Match_case` | mapped | O checks `match-case`, mixed-case hostnames, Unicode fold cases and generated mutations. |
| `TestNetworkRule_Match_thirdParty` | partial | O covers the DNS first-party context and parsed flags; non-DNS third-party request contexts are not represented by `DnsRequest`. |
| `TestNetworkRule_Match_contentType` | partial | The DNS document request branch is covered by O; web resource request types are outside this crate. |
| `TestNetworkRule_Match_domainRestrictions` | partial | DNS source-domain-empty behavior and parse outcomes are covered by O; web `SourceHostname` matching is outside this crate. |
| `TestNetworkRule_Match_respgeoCountry` | mapped | O's response-country fixed cases cover matching, exclusions and answer state. |
| `TestNetworkRule_Match_respgeoASN` | mapped | O's response-ASN fixed cases cover matching and exclusions. |
| `TestNetworkRule_Match_respgeoOther` | mapped | O covers unknown/empty country and ASN sentinel values (`--`, `AS--`). |
| `TestNetworkRule_Match_denyallow` | mapped | O's `denyallow` fixed cases include exact, wildcard, excluded and IP-hostname cases. |
| `TestNetworkRule_Match_wildcardTLDRestrictions` | mapped | O's host matrix and wildcard `domain`/`denyallow` cases exercise the pinned public-suffix behavior. |
| `TestNetworkRule_invalidDomainRestrictions` | mapped | O `Input::Rule` cases cover malformed and empty domain restrictions. |
| `TestNetworkRule_Match_client` | mapped | O's client cases compare identifiers, addresses, prefixes and negative clients. |
| `TestNetworkRule_IsHigherPriority` | mapped | O compares selected basic rules for important, allow, redirect and modifier-specificity cases. |
| `TestNetworkRule_Match_source` | not applicable | Tests source URL/hostname and web request context not present in the DNS API. |
| `TestNetworkRule_invalidRule` | mapped | O `Input::Rule` compares malformed, wide, host and network rule parse outcomes. |
| `TestNetworkRule_IsHostLevelNetworkRule` | mapped | O `Input::Rule` returns and compares the host-level classification for fixed modifier cases. |
| `TestNetworkRule_Match_ip` | mapped | O has the exact `://104.154.` rule and both `104.154.1.1`/`1.104.154.1` hostname inputs; matching results are compared with Go. |
| `TestNetworkRule_agh1950` | mapped | O has the exact `/sub.` rule and all four hosts from this regression; matching results are compared with Go. |
| `TestNetworkRule_Match_dnsType` | mapped | O checks DNS type match, negative types, multi-type values and parse errors. |
| `FuzzNetworkRule_Match` | mapped | O's generated `Input::Rule` queries compare rule matching; generation includes hostname and invalid-byte mutations. |
| `FuzzNewNetworkRule` | mapped | O's generated rule parser inputs compare errors and parsed rule metadata; fixed inputs include malformed modifiers. |
| `TestParseRuleText` | mapped | O `Input::Rule` fixed and generated inputs compare parsing errors and normalized rule metadata. |
| `TestNetworkRule_requestTypeModifiers` | partial | The DNS document request branch is covered by O; the rest of Go's web request-type bitset is outside this crate. |
| `TestFindShortcut` | mapped | O `Input::Rule` returns the computed shortcut and compares it with Go for fixed and generated patterns. |
| `TestFindRegexShortcut` | mapped | O `Input::Rule` returns regex shortcuts; the regex fixed corpus includes complex and no-shortcut patterns. |
| `TestParseCTags` | partial | O compares the exact `phone|pc|~printer`, `device_pc0123`, and invalid `pc|~phone|bad.` forms using parser results and DNS match outcomes. The Go test's internal sorted-set contents are not exposed by the Rust API. |
| `TestNetworkRule_cTagRules` | mapped | O's ctag fixed groups cover selection, exclusion and badfilter interactions. |
| `TestParseClients` | partial | O covers all eight exact Go inputs (single/multiple IPs, allow plus restriction, quoted Frank/Mary IDs, and mixed Kids/Mom/Dad IDs) through DNS match outcomes. Internal Go client-set contents have no Rust API counterpart. |
| `TestParseClients_invalid` | mapped | O `Input::Rule` includes all four exact invalid inputs: empty, `''`, `~''`, and `~`; the Go and Rust parse errors are compared. |
| `TestNetworkRule_negatesBadfilter` | mapped | O has 16 DNS-visible counterparts for the direct Go pairs and compares all matched rules and selected basic rules. DNS type restrictions stand in for web-only `image`, and negative domains stand in for positive source-domain restrictions because DNS requests have no source domain; ctag/client equality, order, and subnet normalization cases retain their distinctions. |
| `TestCompareFold` | partial | The Go helper test covers ASCII fold/equality/order/length cases; the helper itself is not a Rust API. O compares observable ASCII and Unicode hostname/regex matching. |
| `TestNewMatchingResult` | partial | DNS basic/badfilter selection is covered by O; document/source result fields are outside the DNS-only result type. |
| `TestMatchingResult_GetCosmeticOption` | not applicable | Cosmetic result-option bit logic is outside this crate. |
| `TestGetDNSBasicRule` | mapped | O and A cover empty/basic/allow/important/stealth/badfilter DNS basic-rule selection. |
| `TestRemoveDNSRewriteRules` | mapped | O's `dns_rewrites_all` and effective-rewrite results compare the DNS rewrite filtering behavior. |
| `TestNewHostRule` | mapped | M and O cover address-plus-hostname rules, aliases, comments, one-name rules and invalid/non-host lines. |
| `TestHostRule_Match` | mapped | M and O compare exact hostname lookup, host text, address and list ID. |
| `FuzzHostRule_Match` | mapped | O's generated host-line and query batches compare hosts parsing and lookup, including invalid bytes. |
| `TestNewRequest` | not applicable | Constructs the general web request type and URL metadata; Rust exposes `DnsRequest` only. |
| `TestRequestType_Count` | not applicable | Counts the general web request-type bitset; no equivalent Rust public type exists. |
| `TestFillRequestForHostname` | partial | O asks the Go oracle to construct `NewRequestForHostname` and compares DNS hostname matching with Rust's `DnsRequest`, including document type and PSL-sensitive behavior. General URL and source fields/helper API are outside the Rust DNS API. |
| `TestNetworkRule_Match_dnsRewrite` | mapped | O's DNS rewrite type fixed group compares successful/invalid rewrite rules and their exposed values. |
| `TestNetworkRule_Match_dnsRewriteReverse` | mapped | O checks PTR rewrite parsing and trailing-dot normalization. |
| `TestNewNetworkRule_dnsRewriteParseErrors` | mapped | O `Input::Rule` has invalid address, type, field-count, parameter and hostname rewrite values. |
| `TestNewNetworkRule_dnsRewriteRCode` | mapped | O compares supported and unsupported shorthand/full-form response codes. |
| `TestEffectiveTLDPlusOne` | partial | O checks public-suffix data through DNS wildcard-domain/denyallow behavior; the direct Go helper result is not exposed by the Rust API. |
| `TestNewRule` | partial | O compares DNS network/host parsing and list behavior for comments; generic rule-kind classification and cosmetic parsing/errors are outside this crate. |
| `FuzzNewRule` | partial | O generates DNS network, hosts, comments and cosmetic-looking list lines and compares their DNS list behavior; generic rule-kind classification and cosmetic parsing are outside this crate. |

## Package `filterlist`

| Go test | Status | Rust counterpart or exclusion |
|---|---|---|
| `TestString_RuleListScanner` | partial | `RuleList::new` and O cover in-memory bytes/newline parsing; Go scanner lifecycle/config API is not implemented. |
| `TestRuleStorageScanner` | partial | O checks rule order, text and list IDs across input lists; Go storage scanner and retrieval-ID lifecycle are not implemented. |
| `TestRuleScanner_stringReader` | not applicable | Tests Go `io.Reader` scanner behavior and reader errors; the Rust crate accepts an already-owned byte buffer. |
| `TestRuleScanner_fileReader` | not applicable | Tests file-reader I/O and error handling; file loading is owned by callers, outside this crate. |
| `TestStorageID_UnmarshalBinary` | not applicable | Go's encoded storage-ID format and decoder are not part of the Rust DNS engine API. |
| `TestFile_RuleListScanner` | not applicable | Tests Go file-backed list configuration/scanner APIs; Rust takes bytes and has no file-backed list type. |
| `TestBytes_RuleListScanner` | partial | Byte list content and line splitting are exercised by O; Go `Bytes` scanner/config behavior is not a Rust API. |
| `TestRuleStorage` | partial | O verifies multi-list rule text and list IDs, but Go's storage IDs, scanner, retrieval and `Close` lifecycle are not implemented. |
| `TestRuleStorage_invalid` | mapped | O includes duplicate list IDs and compares the `DnsEngine::new` validation error. |

## Executed reference tests

Command (from the worktree root):

```text
rtk proxy env TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s2-urlfilter/rust/target/urlfilter-partial-map-tmp go test -count=1 github.com/AdguardTeam/urlfilter github.com/AdguardTeam/urlfilter/rules github.com/AdguardTeam/urlfilter/filterlist
```

Output:

```text
ok  	github.com/AdguardTeam/urlfilter           0.007s
ok  	github.com/AdguardTeam/urlfilter/rules     0.009s
ok  	github.com/AdguardTeam/urlfilter/filterlist 0.047s
```

```text
rtk proxy env TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s2-urlfilter/rust/target/urlfilter-partial-map-tmp go vet github.com/AdguardTeam/urlfilter github.com/AdguardTeam/urlfilter/rules github.com/AdguardTeam/urlfilter/filterlist
exit status: 0; no diagnostics
```

The temporary directory was removed after the run. This command runs the Go
test suites once; Go fuzz targets run their seed corpus in ordinary `go test`,
not a time-based fuzz campaign. The Rust differential campaign is documented in
the crate HANDOFF. The Go full workspace test and Rust memory/per-rule benchmark
are separate project gates.
