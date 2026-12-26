# Upstream Go test map: dnscrypt v0.0.3

Source: cached module
`github.com/AdguardTeam/dnscrypt@v0.0.3` at
`/home/atomic/go/pkg/mod/github.com/!adguard!team/dnscrypt@v0.0.3`.
This maps each upstream top-level test to committed Rust evidence. “Mapped”
means its asserted behavior has Rust evidence; “partial” names the remaining
subcase or difference; “not applicable” is a Go internal lifecycle behavior
with no equivalent public Rust operation.

## Test map

| Upstream Go test | Rust evidence | Status |
|---|---|---|
| `certificate_internal_test.go::TestCert_MarshalBinary` | `certificate_wire_and_signature_match_go_layout`: sign, verify, encode/decode, fixed wire length, and date validation. | Mapped |
| `certificate_internal_test.go::TestCert_UnmarshalBinary` | `parsers_same_as_go` compares certificate decoding and re-encoding against Go for generated valid and malformed certificates. | Partial: the exact `testdata/dnscrypt-cert.opendns.txt` fixture and its fixed serial/date assertions are not included. |
| `construction_test.go::TestCryptoConstruction_String` | `resolver_config_generates_keys_certificate_and_stamp` asserts the XChaCha display string; integration runs both constructions. | Partial: no direct XSalsa display-string assertion. Go's `42 -> "Unknown"` case cannot be represented by Rust's closed `Construction` enum. |
| `client_internal_test.go::TestClient_FetchCert` | `certificate_selection_matches_go_priority_and_rejects_invalid_candidates` covers higher serial in either ordering, same-serial stronger construction, expiry, bad signature, wrong provider key, malformed TXT, and non-TXT records. `client_and_server_interoperate` exercises certificate fetch across UDP/TCP and both constructions. | Mapped |
| `client_internal_test.go::TestClient_FetchCert_fail` | The certificate-selection test rejects malformed TXT, non-TXT, expired, invalid-signature, and wrong-key candidates. | Partial: the `rcode_refused` response path is not directly tested. |
| `client_internal_test.go::TestClient_ExchangeContext_validateNonce` | `packet_rejects_bad_magic_and_nonce` asserts the unexpected response nonce is rejected. | Partial: the Rust test checks packet decryption directly, not a full client exchange with a faulty server. |
| `client_test.go::TestClient_DialContext` | `client_and_server_interoperate` covers UDP/TCP certificate handshakes; `connect_rejects_non_dnscrypt_stamp_before_network_io` covers an invalid protocol; `parsers_same_as_go` covers malformed stamp strings. | Partial: Go's `dns.Client.ExchangeContext` dials once, then performs the exchange; Rust `exchange_plain_any` retries after any exchange error, including one after a connection succeeds. Current fallback case only checks a refused first dial. |
| `client_test.go::TestClient_ExchangeContext` | `client_and_server_interoperate` compares Go and Rust encrypted exchanges for UDP/TCP, both constructions, normal, large, EDNS, and handler-error responses. | Mapped |
| `encryption_internal_test.go::TestPad` | `padding_rounds_up_and_roundtrips`. | Mapped |
| `encryption_internal_test.go::TestUnpad` | `padding_rejects_missing_or_malformed_delimiter`. | Mapped |
| `encryptedquery_internal_test.go::TestDNSCryptQueryEncryptDecryptXSalsa20Poly1305` | `query_response_roundtrip_both_constructions` includes XSalsa query encryption/decryption. | Mapped |
| `encryptedquery_internal_test.go::TestDNSCryptQueryEncryptDecryptXChacha20Poly1305` | `query_response_roundtrip_both_constructions` includes XChaCha query encryption/decryption. | Mapped |
| `encryptedresp_internal_test.go::TestDNSCryptResponseEncryptDecryptXSalsa20Poly1305` | `query_response_roundtrip_both_constructions` includes XSalsa response encryption/decryption; `packet_rejects_bad_magic_and_nonce` covers invalid response packets. | Mapped |
| `encryptedresp_internal_test.go::TestDNSCryptResponseEncryptDecryptXChacha20Poly1305` | `query_response_roundtrip_both_constructions` includes XChaCha response encryption/decryption; Go/Rust interoperability covers both constructions. | Partial: Rust's direct malformed response/tamper cases use XSalsa only; there is no XChaCha response tamper assertion. |
| `generate_test.go::TestHexEncodeKey` | `resolver_config_generates_keys_certificate_and_stamp` checks `01020304`. | Mapped |
| `generate_test.go::TestHexDecodeKey` | `resolver_config_generates_keys_certificate_and_stamp` checks colon-separated `01:02:03:04`. | Mapped |
| `generate_test.go::TestGenerateResolverConfig` | `resolver_config_generates_keys_certificate_and_stamp` checks provider prefix, key encodings, generated certificate, dates, and signature. | Mapped |
| `generate_test.go::TestResolverConfig_CreateStamp` | `resolver_config_generates_keys_certificate_and_stamp` checks the generated stamp provider. | Partial: this test does not assert stamp address, public key, or DNSCrypt protocol fields. |
| `server_internal_test.go::TestServer_ServeError` | Rust tests exercise UDP/TCP serving and `ServerHandle::shutdown`; the Go test directly closes private listener fields and expects `net.ErrClosed`. | Not applicable: Rust does not expose the underlying listener or Go's private `serveUDP`/`serveTCP` methods. |
| `server_test.go::TestServer_UDPServeCert` | `client_and_server_interoperate` verifies Go-client-to-Rust-server and Rust-client-to-Go-server certificate handshakes over UDP. | Mapped |
| `server_test.go::TestServer_TCPServeCert` | `client_and_server_interoperate` verifies both client/server directions over TCP. | Mapped |
| `server_test.go::TestServer_UDPRespondMessages` | `client_and_server_interoperate` compares encrypted UDP response bytes and semantics against Go, including repeated request categories. | Mapped |
| `server_test.go::TestServer_TCPRespondMessages` | `client_and_server_interoperate` compares encrypted TCP responses against Go for both constructions. | Mapped |
| `server_test.go::TestServer_UDPTruncateMessage` | `response_normalization_truncates_large_udp_answers` and UDP `many.example.test.` interop assert TC with no answers when the advertised size is insufficient. | Mapped |
| `server_test.go::TestServer_UDPEDNS0_NoTruncate` | `client_and_server_interoperate` sends an EDNS UDP-size case and compares the Go/Rust response; response normalization preserves the larger answer. | Mapped |
| `string_internal_test.go::TestUnpackTxtString` | `txt_string_unescaping_matches_go` checks literal, decimal, named escapes, malformed escapes, and trailing backslash; the 334-byte certificate case is also covered by `txt_string_escaping_matches_334_byte_go_certificate_case`. | Mapped |
| `internal/xsecretbox/xsecretbox_test.go::TestSecretbox` | Packet roundtrips and Go/Rust interoperability exercise both NaCl-compatible constructions; `query_rejects_short_bad_magic_and_corrupt_ciphertext` checks tamper rejection. | Mapped |

Counts: **19 mapped, 7 partial, 1 not applicable** (27 top-level tests).
`BenchmarkServeUDP` and `BenchmarkServeTCP` are benchmarks, not tests; they are
not included in this test-coverage count.

## Remaining parity cases

- `client_internal_test.go::TestClient_FetchCert_fail`: add a local resolver
  returning `REFUSED` to assert the client certificate-fetch error path.
- `client_internal_test.go::TestClient_ExchangeContext_validateNonce`: add a
  local faulty-server exchange case if the client API can exercise that path
  without exposing private packet internals.
- `certificate_internal_test.go::TestCert_UnmarshalBinary`: the original DNS
  fixture is not present in this worktree; no fixture or oracle input was
  copied or modified for this audit.
- `generate_test.go::TestResolverConfig_CreateStamp`: assert generated address,
  provider key, and protocol fields alongside provider name.
- `construction_test.go::TestCryptoConstruction_String`: assert the XSalsa
  display string. The Go unknown-value branch has no direct Rust equivalent.
- `client_test.go::TestClient_DialContext`: restrict candidate fallback to dial
  failures. Go `dnscrypt@v0.0.3/client.go` calls `miekg/dns@v1.1.74`'s
  `Client.ExchangeContext`, which calls `DialContext` once and then exchanges
  over that connection. Rust `exchange_plain_any` currently retries a second
  address after any error from `exchange_plain`, including a post-connect
  exchange error. Add a local first-candidate-accepts-then-fails / second-
  candidate-answers case to prove Go's failure behavior and Rust parity.
- `encryptedresp_internal_test.go::TestDNSCryptResponseEncryptDecryptXChacha20Poly1305`:
  add malformed and tampered XChaCha response rejection assertions.

## Go verification

From the cached upstream module directory:

- `go test ./...`: PASS, 56 tests across 7 packages.
- `go vet ./...`: PASS, exit 0 with no output.

No Cargo test or fuzz command was run for this audit.
