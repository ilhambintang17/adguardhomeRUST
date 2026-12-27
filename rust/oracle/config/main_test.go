package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/configmigrate"
	"github.com/stretchr/testify/require"
	yaml "go.yaml.in/yaml/v4"
	"golang.org/x/crypto/bcrypt"
)

// TestMain lets the test binary serve as the home_config child process.
func TestMain(m *testing.M) {
	if runHomeChild() {
		return
	}

	os.Exit(m.Run())
}

// requireDefaultCost asserts that hash uses the cost Go migrations write.
func requireDefaultCost(t *testing.T, hash string) {
	t.Helper()

	cost, err := bcrypt.Cost([]byte(hash))
	require.NoError(t, err)
	require.Equal(t, bcrypt.DefaultCost, cost)
}

func ask[T any](t *testing.T, req request) (res answer[T]) {
	t.Helper()

	var in, out bytes.Buffer
	require.NoError(t, json.NewEncoder(&in).Encode(req))
	require.NoError(t, run(t.Context(), &in, &out))
	require.NoError(t, json.Unmarshal(out.Bytes(), &res))

	return res
}

func TestMigrations(t *testing.T) {
	const dataDir = "TestMigrateConfig_Migrate/v29/data"
	for target := uint(1); target <= configmigrate.LastSchemaVersion; target++ {
		t.Run(fmt.Sprint(target), func(t *testing.T) {
			root := fmt.Sprintf("../../../internal/configmigrate/testdata/TestMigrateConfig_Migrate/v%d", target)
			in, err := os.ReadFile(filepath.Join(root, "input.yml"))
			require.NoError(t, err)
			want, err := os.ReadFile(filepath.Join(root, "output.yml"))
			require.NoError(t, err)

			if target == 29 {
				in = bytes.ReplaceAll(in, []byte("FILEPATH"), []byte("/path/to/file.txt"))
				want = bytes.ReplaceAll(want, []byte("FILEPATH"), []byte("/path/to/file.txt"))
				want = bytes.ReplaceAll(want, []byte("USERFILTERSPATH"), []byte(dataDir+"/userfilters/*"))
			}

			res := ask[result](t, request{
				Body:             in,
				Target:           target,
				DataDir:          dataDir,
				LegacyNoEtcHosts: true,
				LegacyFiles:      true,
			})
			require.Empty(t, res.Err)
			require.NotNil(t, res.OK)
			require.True(t, res.OK.Upgraded)

			if target == 5 {
				gotTree, wantTree := map[string]any{}, map[string]any{}
				require.NoError(t, yaml.Unmarshal(res.OK.Body, &gotTree))
				require.NoError(t, yaml.Unmarshal(want, &wantTree))
				gotUser := gotTree["users"].([]any)[0].(map[string]any)
				wantUser := wantTree["users"].([]any)[0].(map[string]any)
				requireDefaultCost(t, gotUser["password"].(string))
				require.NoError(t, bcrypt.CompareHashAndPassword(
					[]byte(gotUser["password"].(string)),
					[]byte(wantUser["password"].(string)),
				))
				delete(gotUser, "password")
				delete(wantUser, "password")
				require.Equal(t, wantTree, gotTree)
			} else {
				require.YAMLEq(t, string(want), string(res.OK.Body))
			}

			switch target {
			case 1:
				require.Equal(t, []string{"Corefile"}, res.OK.RemainingLegacyFiles)
			case 2:
				require.Equal(t, []string{"dnsfilter.txt"}, res.OK.RemainingLegacyFiles)
			default:
				require.Equal(t, legacyFiles[:], res.OK.RemainingLegacyFiles)
			}
		})
	}
}

func TestSchema5To6ClientCasesOracle(t *testing.T) {
	testCases := []struct {
		name    string
		clients []any
		want    []any
	}{
		{name: "no_clients", clients: []any{}, want: []any{}},
		{
			name:    "client_ip",
			clients: []any{map[string]any{"ip": "127.0.0.1"}},
			want:    []any{map[string]any{"ids": []any{"127.0.0.1"}, "ip": "127.0.0.1"}},
		},
		{
			name:    "client_mac",
			clients: []any{map[string]any{"mac": "mac"}},
			want:    []any{map[string]any{"ids": []any{"mac"}, "mac": "mac"}},
		},
		{
			name:    "client_ip_mac",
			clients: []any{map[string]any{"ip": "127.0.0.1", "mac": "mac"}},
			want: []any{map[string]any{
				"ids": []any{"127.0.0.1", "mac"}, "ip": "127.0.0.1", "mac": "mac",
			}},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			body, err := yaml.Marshal(map[string]any{
				"schema_version": 5,
				"clients":        tc.clients,
			})
			require.NoError(t, err)

			res := ask[result](t, request{Body: body, Target: 6})
			require.Empty(t, res.Err)
			require.NotNil(t, res.OK)
			require.True(t, res.OK.Upgraded)

			var got map[string]any
			require.NoError(t, yaml.Unmarshal(res.OK.Body, &got))
			require.EqualValues(t, 6, got["schema_version"])
			require.Equal(t, tc.want, got["clients"])
		})
	}
}

func TestSchema8To9TLDOracle(t *testing.T) {
	const tld = "foo"
	testCases := []struct {
		name      string
		dns       map[string]any
		wantTLD   string
		wantField bool
	}{
		{name: "with_autohost_tld", dns: map[string]any{"autohost_tld": tld}, wantTLD: tld, wantField: true},
		{name: "without_autohost_tld", dns: map[string]any{}, wantField: false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			body, err := yaml.Marshal(map[string]any{
				"dns":            tc.dns,
				"schema_version": 8,
			})
			require.NoError(t, err)

			res := ask[result](t, request{Body: body, Target: 9})
			require.Empty(t, res.Err)
			require.NotNil(t, res.OK)
			require.True(t, res.OK.Upgraded)

			var got map[string]any
			require.NoError(t, yaml.Unmarshal(res.OK.Body, &got))
			require.EqualValues(t, 9, got["schema_version"])
			gotDNS, ok := got["dns"].(map[string]any)
			require.True(t, ok)
			if tc.wantField {
				require.Equal(t, tc.wantTLD, gotDNS["local_domain_name"])
			} else {
				require.NotContains(t, gotDNS, "local_domain_name")
			}
		})
	}
}

func TestAddQUICPortOracle(t *testing.T) {
	testCases := []struct {
		name string
		ups  string
		want string
	}{
		{name: "simple_ip", ups: "8.8.8.8", want: "8.8.8.8"},
		{name: "url_ipv4", ups: "quic://8.8.8.8", want: "quic://8.8.8.8:784"},
		{name: "url_ipv4_with_port", ups: "quic://8.8.8.8:25565", want: "quic://8.8.8.8:25565"},
		{name: "url_ipv6", ups: "quic://[::1]", want: "quic://[::1]:784"},
		{name: "url_ipv6_invalid", ups: "quic://::1", want: "quic://::1"},
		{name: "url_ipv6_with_port", ups: "quic://[::1]:25565", want: "quic://[::1]:25565"},
		{name: "url_hostname", ups: "quic://example.com", want: "quic://example.com:784"},
		{name: "url_hostname_with_port", ups: "quic://example.com:25565", want: "quic://example.com:25565"},
		{name: "url_hostname_with_endpoint", ups: "quic://example.com/some-endpoint", want: "quic://example.com:784/some-endpoint"},
		{name: "url_hostname_with_port_endpoint", ups: "quic://example.com:25565/some-endpoint", want: "quic://example.com:25565/some-endpoint"},
		{name: "non-quic_proto", ups: "tls://example.com", want: "tls://example.com"},
		{name: "comment", ups: "# comment", want: "# comment"},
		{name: "blank", ups: "", want: ""},
		{name: "with_domain_ip", ups: "[/example.domain/]8.8.8.8", want: "[/example.domain/]8.8.8.8"},
		{name: "with_domain_url", ups: "[/example.domain/]quic://example.com", want: "[/example.domain/]quic://example.com:784"},
		{name: "invalid_domain", ups: "[/exmaple.domain]quic://example.com", want: "[/exmaple.domain]quic://example.com"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			body, err := yaml.Marshal(map[string]any{
				"dns":            map[string]any{"upstream_dns": []string{tc.ups}},
				"schema_version": 9,
			})
			require.NoError(t, err)

			res := ask[result](t, request{Body: body, Target: 10})
			require.Empty(t, res.Err)
			require.NotNil(t, res.OK)
			require.True(t, res.OK.Upgraded)

			var got map[string]any
			require.NoError(t, yaml.Unmarshal(res.OK.Body, &got))
			gotDNS, ok := got["dns"].(map[string]any)
			require.True(t, ok)
			require.Equal(t, []any{tc.want}, gotDNS["upstream_dns"])
		})
	}
}

func TestUnchangedBody(t *testing.T) {
	in := []byte("# comment\nschema_version: 35\ndns: {port: 5353}\n")
	res := ask[result](t, request{Target: 35, Body: in})
	require.Empty(t, res.Err)
	require.NotNil(t, res.OK)
	require.Equal(t, in, res.OK.Body)
	require.False(t, res.OK.Upgraded)
}

func TestSchema35WithoutLegacyNoEtcHosts(t *testing.T) {
	body, err := os.ReadFile("../../../internal/configmigrate/testdata/TestMigrateConfig_Migrate/v35/input.yml")
	require.NoError(t, err)
	want := bytes.Replace(body, []byte("schema_version: 34"), []byte("schema_version: 35"), 1)

	res := ask[result](t, request{
		Body:             body,
		Target:           configmigrate.LastSchemaVersion,
		DataDir:          "TestMigrateConfig_Migrate/v35/data",
		LegacyNoEtcHosts: false,
	})
	require.Empty(t, res.Err)
	require.NotNil(t, res.OK)
	require.True(t, res.OK.Upgraded)
	require.YAMLEq(t, string(want), string(res.OK.Body))
}

func TestRejectedMigration(t *testing.T) {
	res := ask[result](t, request{Target: 35, Body: []byte("schema_version: 36\n")})
	require.Nil(t, res.OK)
	require.Equal(t, "unknown current schema version 36", res.Err)
}

func TestConfigHelpers(t *testing.T) {
	cases := []struct {
		req  request
		want any
	}{
		{request{Op: "addr_port", Body: []byte("https://[::1]:5454/dns-query"), DefaultPort: 5353}, "[::1]:5454"},
		{request{Op: "addr_port", Body: []byte("::1"), DefaultPort: 5353}, "[::1]:5353"},
		{request{Op: "subnet", Body: []byte("192.0.2.44/24")}, "192.0.2.44/24"},
		{request{Op: "ignore", Enabled: true, Values: []string{"||EXAMPLE.ORG^"}, Hosts: []string{"sub.example.org", "example.net"}}, []any{true, false}},
		{request{Op: "ciphers", Values: []string{"TLS_AES_128_GCM_SHA256"}}, []any{float64(0x1301)}},
		{request{Op: "ciphers"}, nil},
		{request{Op: "ciphers", Values: []string{}}, []any{}},
		{request{Op: "login", Body: []byte("synthetic-user")}, "synthetic-user"},
		{request{Op: "validate", Section: "statistics", Body: []byte("enabled: true\n")}, true},
	}
	for i, tc := range cases {
		t.Run(fmt.Sprintf("%s/%d", tc.req.Op, i), func(t *testing.T) {
			res := ask[json.RawMessage](t, tc.req)
			require.Empty(t, res.Err)
			if tc.want == nil {
				require.Nil(t, res.OK)
			} else {
				require.NotNil(t, res.OK)
				var parsed any
				require.NoError(t, json.Unmarshal(*res.OK, &parsed))
				require.Equal(t, tc.want, parsed)
			}
		})
	}

	res := ask[json.RawMessage](t, request{Op: "validate", Section: "dns", Body: []byte("port: wrong")})
	require.Nil(t, res.OK)
	require.Equal(t, "yaml: construct errors: line 1: cannot construct !!str `wrong` into uint16", res.Err)

	res = ask[json.RawMessage](t, request{Op: "addr_port", Body: []byte("https://[::1]/dns-query"), DefaultPort: 5353})
	require.Nil(t, res.OK)
	require.Equal(t, "missing ]\nParseAddr(\"[::1]\"): each colon-separated field must have at least one digit (at \"[::1]\")", res.Err)

	severalCiphers := ask[[]uint16](t, request{
		Op:     "ciphers",
		Values: []string{"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"},
	})
	require.Empty(t, severalCiphers.Err)
	require.Equal(t, &[]uint16{0x1301, 0x1302}, severalCiphers.OK)

	badCipher := ask[[]uint16](t, request{Op: "ciphers", Values: []string{"bad_cipher"}})
	require.Nil(t, badCipher.OK)
	require.Equal(t, `unknown cipher "bad_cipher"`, badCipher.Err)

	badLogin := ask[string](t, request{Op: "login", Body: []byte("")})
	require.Nil(t, badLogin.OK)
	require.Equal(t, "empty value", badLogin.Err)
}

func TestMigrationErrorCases(t *testing.T) {
	t.Run("schema_5_to_6_bad_mac_type", func(t *testing.T) {
		res := ask[result](t, request{
			Body:   []byte("schema_version: 5\nclients:\n- ip: 127.0.0.1\n  mac: 7\n"),
			Target: 6,
		})
		require.Nil(t, res.OK)
		require.Equal(t, `migrating schema 5 to 6: client at index 0: unexpected type of "mac": int`, res.Err)
	})

	t.Run("schema_5_to_6_bad_ip_type", func(t *testing.T) {
		res := ask[result](t, request{
			Body:   []byte("schema_version: 5\nclients:\n- ip: 7\n  mac: AA:AA:AA:AA:AA:AA\n"),
			Target: 6,
		})
		require.Nil(t, res.OK)
		require.Equal(t, `migrating schema 5 to 6: client at index 0: unexpected type of "ip": int`, res.Err)
	})

	t.Run("unknown_target", func(t *testing.T) {
		res := ask[result](t, request{Body: []byte("schema_version: 5\n"), Target: 36})
		require.Nil(t, res.OK)
		require.Equal(t, "unknown target schema version 36", res.Err)
	})

	t.Run("target_lower_than_current", func(t *testing.T) {
		res := ask[result](t, request{Body: []byte("schema_version: 5\n"), Target: 4})
		require.Nil(t, res.OK)
		require.Equal(t, "unknown current schema version 5", res.Err)
	})

	t.Run("malformed_yaml", func(t *testing.T) {
		body := []byte("schema_version: [\n")
		res := ask[result](t, request{Body: body, Target: 35})
		require.Nil(t, res.OK)
		require.Contains(t, res.Err, "parsing config file for upgrade:")

		m := configmigrate.New(&configmigrate.Config{Logger: slog.New(slog.DiscardHandler)})
		got, upgraded, err := m.Migrate(t.Context(), body, 35)
		require.Error(t, err)
		require.False(t, upgraded)
		require.Equal(t, body, got)
	})
}

func TestDoHRouteValidationOracle(t *testing.T) {
	testCases := []struct {
		name        string
		routes      []string
		wantMessage string
	}{
		{
			name: "valid",
			routes: []string{
				"GET /dns-query",
				"POST /dns-query",
				"GET /dns-query/{ClientID}",
				"POST /dns-query/{ClientID}",
				"GET /dns-query/",
				"GET /doh/{a}/{b}",
				"/dns-query",
			},
		},
		{name: "empty", routes: []string{""}, wantMessage: `routes: route at index 0: "": http: invalid pattern`},
		{name: "bad_wildcard", routes: []string{"GET /dns-query/{ClientID"}, wantMessage: `route at index 0: "GET /dns-query/{ClientID": parsing`},
		{name: "duplicate", routes: []string{"GET /dns-query", "GET /dns-query"}, wantMessage: `route at index 1: "GET /dns-query": pattern "GET /dns-query"`},
		{name: "conflict", routes: []string{"GET /dns-query/{ClientID}", "GET /dns-query/{Other}"}, wantMessage: `route at index 1: "GET /dns-query/{Other}": pattern`},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			body, err := yaml.Marshal(map[string]any{"routes": tc.routes})
			require.NoError(t, err)
			res := ask[json.RawMessage](t, request{Op: "validate", Section: "doh", Body: body})
			if tc.wantMessage == "" {
				require.Empty(t, res.Err)
				require.NotNil(t, res.OK)
				return
			}

			require.Nil(t, res.OK)
			require.Contains(t, res.Err, tc.wantMessage)
		})
	}
}

func makeSelfSignedEC(t *testing.T, serial int64, ips []net.IP) (certPEM, keyPEM []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"dns.example.org"},
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	require.NoError(t, err)
	keyDER, err := x509.MarshalECPrivateKey(priv)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func TestDirectMigrationsTo35(t *testing.T) {
	const dataDir = "TestMigrateConfig_Migrate/v29/data"
	for fixtureVersion := uint(1); fixtureVersion <= configmigrate.LastSchemaVersion; fixtureVersion++ {
		t.Run(fmt.Sprintf("fixture_v%d_to_v35", fixtureVersion), func(t *testing.T) {
			root := fmt.Sprintf("../../../internal/configmigrate/testdata/TestMigrateConfig_Migrate/v%d", fixtureVersion)
			in, err := os.ReadFile(filepath.Join(root, "input.yml"))
			require.NoError(t, err)
			if fixtureVersion == 29 {
				in = bytes.ReplaceAll(in, []byte("FILEPATH"), []byte("/path/to/file.txt"))
			}
			res := ask[result](t, request{
				Body:             in,
				Target:           configmigrate.LastSchemaVersion,
				DataDir:          dataDir,
				LegacyNoEtcHosts: true,
				LegacyFiles:      true,
			})
			require.Empty(t, res.Err)
			require.NotNil(t, res.OK)
			require.True(t, res.OK.Upgraded)

			tree := map[string]any{}
			require.NoError(t, yaml.Unmarshal(res.OK.Body, &tree))
			require.EqualValues(t, configmigrate.LastSchemaVersion, tree["schema_version"])

			steppedBody, steppedLegacyFiles := migrateStepwiseTo35(
				t,
				in,
				fixtureVersion-1,
				dataDir,
			)
			assertMigrationBodiesEqual(t, res.OK.Body, steppedBody, fixtureVersion <= 5)
			require.Equal(t, res.OK.RemainingLegacyFiles, steppedLegacyFiles)
		})
	}
}

func migrateStepwiseTo35(
	t *testing.T,
	body []byte,
	current uint,
	dataDir string,
) (resultBody []byte, remaining []string) {
	t.Helper()
	remaining = []string{}

	workDir := t.TempDir()
	for _, name := range legacyFiles {
		require.NoError(t, os.WriteFile(filepath.Join(workDir, name), []byte("legacy test file\n"), 0o600))
	}
	conf := &configmigrate.Config{
		Logger:           slog.New(slog.DiscardHandler),
		WorkingDir:       workDir,
		DataDir:          dataDir,
		LegacyNoEtcHosts: true,
	}

	resultBody = body
	for target := current + 1; target <= configmigrate.LastSchemaVersion; target++ {
		m := configmigrate.New(conf)
		var upgraded bool
		var err error
		resultBody, upgraded, err = m.Migrate(t.Context(), resultBody, target)
		require.NoError(t, err)
		require.True(t, upgraded)
	}

	for _, name := range legacyFiles {
		_, err := os.Stat(filepath.Join(workDir, name))
		if err == nil {
			remaining = append(remaining, name)
		} else {
			require.ErrorIs(t, err, os.ErrNotExist)
		}
	}

	return resultBody, remaining
}

func assertMigrationBodiesEqual(t *testing.T, direct, stepped []byte, generatedPassword bool) {
	t.Helper()

	var directTree, steppedTree map[string]any
	require.NoError(t, yaml.Unmarshal(direct, &directTree))
	require.NoError(t, yaml.Unmarshal(stepped, &steppedTree))
	if generatedPassword {
		for _, tree := range []map[string]any{directTree, steppedTree} {
			users, ok := tree["users"].([]any)
			require.True(t, ok)
			require.NotEmpty(t, users)
			user, ok := users[0].(map[string]any)
			require.True(t, ok)
			password, ok := user["password"].(string)
			require.True(t, ok)
			require.NoError(t, bcrypt.CompareHashAndPassword([]byte(password), []byte("testpassword")))
			requireDefaultCost(t, password)
			user["password"] = "<valid bcrypt hash for fixture password>"
		}
	}
	require.Equal(t, steppedTree, directTree)
}

func TestBootstrapSessionsAndTLSReload(t *testing.T) {
	boot := ask[[]string](t, request{Op: "bootstrap", Values: []string{"127.0.0.1:5353", "[::1]:5353"}})
	require.Empty(t, boot.Err)
	require.Equal(t, &[]string{"127.0.0.1:5353", "[::1]:5353"}, boot.OK)

	badBoot := ask[[]string](t, request{Op: "bootstrap", Values: []string{"not a valid host:///"}})
	require.Nil(t, badBoot.OK)
	require.NotEmpty(t, badBoot.Err)

	sess1 := ask[map[string]any](t, request{
		Op: "sessions",
		SessionSteps: []sessionStep{
			{Op: "new", Login: "admin"},
			{Op: "find"},
		},
	})
	require.Empty(t, sess1.Err)
	steps1 := (*sess1.OK)["steps"].([]any)
	require.Equal(t, true, steps1[1].(map[string]any)["found"])
	tok := steps1[0].(map[string]any)["token"].(string)
	dbB64, _ := json.Marshal((*sess1.OK)["db_file"])
	var dbRaw []byte
	require.NoError(t, json.Unmarshal(dbB64, &dbRaw))

	// Reopen DB and test finding, deleting, and reloading.
	sess2 := ask[map[string]any](t, request{
		Op:     "sessions",
		Values: []string{"admin"},
		DBFile: dbRaw,
		SessionSteps: []sessionStep{
			{Op: "find", Token: tok},
			{Op: "delete", Token: tok},
			{Op: "find", Token: tok},
		},
	})
	require.Empty(t, sess2.Err)
	steps2 := (*sess2.OK)["steps"].([]any)
	require.Equal(t, true, steps2[0].(map[string]any)["found"])
	require.Equal(t, "admin", steps2[0].(map[string]any)["login"])
	require.Equal(t, false, steps2[2].(map[string]any)["found"])

	expired := ask[map[string]any](t, request{
		Op: "sessions",
		SessionSteps: []sessionStep{
			{Op: "new", Login: "admin"},
			{Op: "find", Advance: 3601},
		},
	})
	require.Empty(t, expired.Err)
	expiredSteps := (*expired.OK)["steps"].([]any)
	require.Equal(t, false, expiredSteps[1].(map[string]any)["found"])

	c1, k1 := makeSelfSignedEC(t, 0x11, nil)
	c2, k2 := makeSelfSignedEC(t, 0x22, []net.IP{net.ParseIP("127.0.0.1")})
	tlsRes := ask[map[string]any](t, request{
		Op: "tls_reload",
		TLSReload: &tlsReloadIn{
			Cert1: c1,
			Key1:  k1,
			Cert2: c2,
			Key2:  k2,
		},
	})
	require.Empty(t, tlsRes.Err)
	require.Equal(t, "11", (*tlsRes.OK)["before_serial"])
	require.Equal(t, false, (*tlsRes.OK)["before_has_ip"])
	require.Equal(t, "22", (*tlsRes.OK)["after_serial"])
	require.Equal(t, true, (*tlsRes.OK)["after_has_ip"])

	withIPCert, withIPKey := makeSelfSignedEC(t, 0x33, []net.IP{net.ParseIP("127.0.0.1")})
	withoutIPCert, withoutIPKey := makeSelfSignedEC(t, 0x44, nil)
	tlsRes = ask[map[string]any](t, request{
		Op: "tls_reload",
		TLSReload: &tlsReloadIn{
			Cert1: withIPCert,
			Key1:  withIPKey,
			Cert2: withoutIPCert,
			Key2:  withoutIPKey,
		},
	})
	require.Empty(t, tlsRes.Err)
	require.Equal(t, "33", (*tlsRes.OK)["before_serial"])
	require.Equal(t, true, (*tlsRes.OK)["before_has_ip"])
	require.Equal(t, "44", (*tlsRes.OK)["after_serial"])
	require.Equal(t, false, (*tlsRes.OK)["after_has_ip"])
}

func TestAghnetLocalOracle(t *testing.T) {
	res := ask[map[string]any](t, request{Op: "aghnet_local"})
	require.Empty(t, res.Err)
	require.NotNil(t, res.OK)

	got := *res.OK
	require.Equal(t, map[string]any{
		"success_v4": "1.2.3.4",
		"success_v6": "::ffff",
		"bad_output": "invalid IP",
		"err_runcmd": "invalid IP",
		"bad_code":   "invalid IP",
	}, got["gateway"])
	require.Equal(t, []any{
		"255.255.255.255",
		"192.168.15.255",
		"102:304:506:708:90a:b0c:d0e:f10",
		"192.168.0.1",
		"255.255.255.255",
		"invalid IP",
	}, got["broadcast"])
	require.Equal(t, map[string]any{
		"tcp_bound":   "listen",
		"udp_bound":   "listen",
		"bad_network": "",
		"can_bind":    "",
	}, got["check_port"])
	require.Equal(t, map[string]any{
		"invalid_panics": true,
		"valid": []any{
			"127-0-0-1",
			"fe00-0000-0000-0000-0000-0000-0000-0001",
			"1-2-3-4",
		},
	}, got["hostname"])
	require.Equal(t, map[string]any{
		"no_mutation":   []any{"127.0.0.1", "192.168.0.1", "8.8.8.8"},
		"zero_mutation": []any{"0.0.0.0", "0.0.0.0", "0.0.0.0"},
	}, got["ip_mut"])
	require.Equal(t, map[string]any{
		"ipv4_success":           map[string]any{"error": "", "ips": []any{"1.2.3.4"}},
		"ipv4_success_with_ipv6": map[string]any{"error": "", "ips": []any{"1.2.3.4"}},
		"ipv4_error":             map[string]any{"error": "test error", "ips": nil},
		"ipv6_success":           map[string]any{"error": "", "ips": []any{"102:304:506:708:900:102:304:506"}},
		"ipv6_success_with_ipv4": map[string]any{"error": "", "ips": []any{"102:304:506:708:900:102:304:506"}},
		"ipv6_error":             map[string]any{"error": "test error", "ips": nil},
		"bad_proto":              map[string]any{"error": "invalid ip version 10", "ips": nil},
		"ipaddr_v4":              map[string]any{"error": "", "ips": []any{"1.2.3.4"}},
		"ipaddr_v6":              map[string]any{"error": "", "ips": []any{"102:304:506:708:900:102:304:506"}},
		"non_ipv4":               map[string]any{"error": "", "ips": nil},
	}, got["iface_ip_addrs"])
	require.Equal(t, map[string]any{
		"ipv4_success":           map[string]any{"error": "", "ips": []any{"1.2.3.4", "1.2.3.4"}},
		"ipv4_success_with_ipv6": map[string]any{"error": "", "ips": []any{"1.2.3.4", "1.2.3.4"}},
		"ipv4_error":             map[string]any{"error": "getting ip addrs: test error", "ips": nil},
		"ipv4_wait":              map[string]any{"error": "", "ips": []any{"1.2.3.4", "1.2.3.4"}},
		"ipv6_success":           map[string]any{"error": "", "ips": []any{"102:304:506:708:900:102:304:506", "102:304:506:708:900:102:304:506"}},
		"ipv6_success_with_ipv4": map[string]any{"error": "", "ips": []any{"102:304:506:708:900:102:304:506", "102:304:506:708:900:102:304:506"}},
		"ipv6_error":             map[string]any{"error": "getting ip addrs: test error", "ips": nil},
		"ipv6_wait":              map[string]any{"error": "", "ips": []any{"102:304:506:708:900:102:304:506", "102:304:506:708:900:102:304:506"}},
		"empty":                  map[string]any{"error": "", "ips": nil},
		"many":                   map[string]any{"error": "", "ips": []any{"1.2.3.4", "1.2.3.4"}},
	}, got["iface_dns_ip_addrs"])
	require.Equal(t, "{\"hardware_address\":\"aa:bb:cc:dd:ee:ff\",\"flags\":\"up|multicast\",\"ip_addresses\":[\"1.2.3.4\",\"aaaa::1\"],\"name\":\"iface0\",\"mtu\":1500}\n", got["net_interface_json"])
	require.Equal(t, map[string]any{"addr_in_use": true, "another": false}, got["is_addr_in_use"])
	require.Equal(t, []any{true, true, false}, got["is_comment_or_empty"])
}

func TestHostsLocalOracle(t *testing.T) {
	res := ask[map[string]any](t, request{Op: "hosts_local"})
	require.Empty(t, res.Err)
	require.NotNil(t, res.OK)

	got := *res.OK
	newContainer := got["new_container"].(map[string]any)
	oneFile := newContainer["one_file"].(map[string]any)
	require.Empty(t, oneFile["error"])
	require.Equal(t, true, oneFile["has_update"])
	require.Equal(t, []any{"/dir/file1"}, oneFile["watched"])
	require.Equal(t, []any{"127.0.0.1"}, oneFile["snapshot"].(map[string]any)["by_name"].(map[string]any)["localhost"])

	for _, name := range []string{"no_files", "non_existent_file"} {
		errText := newContainer[name].(map[string]any)["error"].(string)
		require.Contains(t, errText, "no valid paths to hosts files provided")
	}
	require.Contains(t, newContainer["err_watcher"].(map[string]any)["error"], "adding path: error")
	require.Equal(t, []any{"/dir/file1"}, newContainer["err_watcher"].(map[string]any)["watched"])
	require.Equal(t, []any{"/dir"}, newContainer["whole_dir"].(map[string]any)["watched"])
	require.Equal(t, []any{"/dir/file2", "/dir/file1"}, newContainer["partly_missing"].(map[string]any)["watched"])
	require.Equal(t, []any{}, newContainer["no_files"].(map[string]any)["watched"])
	require.Equal(t, true, newContainer["nil_fs_panics"])
	require.Equal(t, true, newContainer["nil_watcher_panics"])

	order := got["order"].(map[string]any)
	require.Empty(t, order["error"])
	require.Equal(t, []any{"/dir/b", "/dir/a", "/dir"}, order["watched"])
	require.Equal(t, map[string]any{
		"by_addr": map[string]any{
			"192.0.2.1":   []any{"zulu.test", "ALPHA.test"},
			"192.0.2.5":   []any{"zulu.test"},
			"192.0.2.9":   []any{"bravo.test", "Zulu.test", "alpha.test", "mike.test"},
			"2001:db8::2": []any{"zulu.test"},
		},
		"by_name": map[string]any{
			"alpha.test": []any{"192.0.2.9", "192.0.2.1"},
			"bravo.test": []any{"192.0.2.9"},
			"mike.test":  []any{"192.0.2.9"},
			"zulu.test":  []any{"192.0.2.5", "192.0.2.9", "2001:db8::2", "192.0.2.1"},
		},
	}, order["snapshot"])

	pathPatterns := got["path_patterns"].(map[string]any)
	require.Contains(t, pathPatterns["no_paths"].(map[string]any)["error"], "no valid paths to hosts files provided")
	require.Contains(t, pathPatterns["non_existing"].(map[string]any)["error"], "no valid paths to hosts files provided")
	require.Contains(t, pathPatterns["bad_file"].(map[string]any)["error"], "path at index 0: bad file")
	for _, name := range []string{"single_file", "several_files", "whole_dir", "file_and_dir"} {
		result := pathPatterns[name].(map[string]any)
		require.Empty(t, result["error"])
		require.Equal(t, true, result["has_update"])
		byName := result["snapshot"].(map[string]any)["by_name"].(map[string]any)
		want := map[string][]string{
			"single_file":   {"file1.test"},
			"several_files": {"file1.test", "file2.test"},
			"whole_dir":     {"file1.test", "file2.test"},
			"file_and_dir":  {"file1.test", "file3.test"},
		}[name]
		for _, host := range []string{"file1.test", "file2.test", "file3.test"} {
			if slices.Contains(want, host) {
				require.NotEmpty(t, byName[host])
			} else {
				require.Empty(t, byName[host])
			}
		}
	}

	refresh := got["refresh"].([]any)
	require.Len(t, refresh, 4)
	first := refresh[0].(map[string]any)
	require.Equal(t, []any{"127.0.0.1"}, first["by_name"].(map[string]any)["hostname"])
	second := refresh[1].(map[string]any)
	require.Equal(t, []any{"1.2.3.4"}, second["by_name"].(map[string]any)["alias"])
	third := refresh[2].(map[string]any)
	require.Equal(t, []any{"127.0.0.1", "1.2.3.4"}, third["by_name"].(map[string]any)["alias"])
	fourth := refresh[3].(map[string]any)
	require.Equal(t, []any{"127.0.0.1"}, fourth["by_name"].(map[string]any)["hostname"])
}

func TestUserDBOracle(t *testing.T) {
	res := ask[map[string]any](t, request{Op: "user_db"})
	require.Empty(t, res.Err)
	require.Equal(t, map[string]any{
		"all":                   []any{"user_second", "user_with_id"},
		"auth_correct":          true,
		"auth_incorrect":        false,
		"by_login":              "user_second",
		"by_uuid":               "user_with_id",
		"duplicate_login_error": "login: duplicated value",
	}, *res.OK)
}

func TestTLSValidationOracle(t *testing.T) {
	cert, err := os.ReadFile("../../../internal/aghtls/testdata/cert.pem")
	require.NoError(t, err)
	key, err := os.ReadFile("../../../internal/aghtls/testdata/key.pem")
	require.NoError(t, err)
	ordinary := ask[map[string]any](t, request{
		Op: "tls_validate",
		TLSValidate: &tlsValidateIn{
			Certificate: cert,
			PrivateKey:  key,
		},
	})
	require.Empty(t, ordinary.Err)
	require.NotNil(t, ordinary.OK)
	ordinaryStatus := (*ordinary.OK)["status"].(map[string]any)
	require.Equal(t, "RSA", ordinaryStatus["key_type"])
	require.Equal(t, "CN=AdGuard Home,O=AdGuard Ltd", ordinaryStatus["subject"])
	require.Equal(t, "CN=AdGuard Home,O=AdGuard Ltd", ordinaryStatus["issuer"])
	require.Equal(t, "2019-02-27T09:24:23Z", ordinaryStatus["not_before"])
	require.Equal(t, "2046-07-14T09:24:23Z", ordinaryStatus["not_after"])
	require.Equal(t, true, ordinaryStatus["valid_cert"])
	require.Equal(t, false, ordinaryStatus["valid_chain"])
	require.Equal(t, true, ordinaryStatus["valid_key"])
	require.Equal(t, true, ordinaryStatus["valid_pair"])
	require.Contains(t, ordinaryStatus["warning"], "x509: certificate signed by unknown authority")

	badCert := ask[map[string]any](t, request{
		Op: "tls_validate",
		TLSValidate: &tlsValidateIn{
			Certificate: []byte("bad cert"),
		},
	})
	require.Empty(t, badCert.Err)
	require.Equal(t, "validating certificate pair: empty certificate", (*badCert.OK)["error"])
	badStatus := (*badCert.OK)["status"].(map[string]any)
	require.Equal(t, false, badStatus["valid_cert"])

	badKey := ask[map[string]any](t, request{
		Op: "tls_validate",
		TLSValidate: &tlsValidateIn{
			PrivateKey: []byte("bad priv key"),
		},
	})
	require.Empty(t, badKey.Err)
	require.Equal(t, "validating certificate pair: no valid keys were found", (*badKey.OK)["error"])
	require.Equal(t, false, (*badKey.OK)["status"].(map[string]any)["valid_key"])

	cert, key, root := makeNoIPCertChain(t)
	noIP := ask[map[string]any](t, request{
		Op: "tls_validate",
		TLSValidate: &tlsValidateIn{
			Certificate: cert,
			PrivateKey:  key,
			Root:        root,
		},
	})
	require.Empty(t, noIP.Err)
	require.Empty(t, (*noIP.OK)["error"])
	status := (*noIP.OK)["status"].(map[string]any)
	require.Equal(t, true, status["valid_cert"])
	require.Equal(t, true, status["valid_chain"])
	require.Equal(t, true, status["valid_key"])
	require.Equal(t, true, status["valid_pair"])
	require.Equal(t, "validating certificate pair: certificates has no IP addresses; DNS-over-TLS won't be advertised via DDR", status["warning"])
}

func makeNoIPCertChain(t *testing.T) (leafPEM, keyPEM, rootPEM []byte) {
	t.Helper()

	now := time.Now().UTC()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	rootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		Subject:               pkix.Name{CommonName: "oracle root"},
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	require.NoError(t, err)
	rootCert, err := x509.ParseCertificate(rootDER)
	require.NoError(t, err)

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(101),
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"dns.example.org"},
		Subject:      pkix.Name{CommonName: "dns.example.org"},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, rootCert, &leafKey.PublicKey, rootKey)
	require.NoError(t, err)
	leafKeyDER, err := x509.MarshalECPrivateKey(leafKey)
	require.NoError(t, err)

	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: leafKeyDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})
}
