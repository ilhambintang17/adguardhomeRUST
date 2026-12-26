# Public suffix table

`text`, `nodes` and `children` are the generated data in
`golang.org/x/net/publicsuffix` v0.65.0. The Public Suffix List snapshot is
`d6c92f1bbb7433e5db7b8405c25d4035fb8ff376` (2026-02-06), published under
[MPL 2.0](https://publicsuffix.org/list/). The Go embedding and table format
are covered by `LICENSE-Go`.

The DNS engine uses this pinned snapshot for wildcard TLDs in rule modifiers.
Updates require matching the Go module version and its table layout.
