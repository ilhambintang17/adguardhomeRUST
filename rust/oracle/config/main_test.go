package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/configmigrate"
	"github.com/stretchr/testify/require"
	yaml "go.yaml.in/yaml/v4"
	"golang.org/x/crypto/bcrypt"
)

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

func TestUnchangedBody(t *testing.T) {
	in := []byte("# comment\nschema_version: 35\ndns: {port: 5353}\n")
	res := ask[result](t, request{Target: 35, Body: in})
	require.Empty(t, res.Err)
	require.NotNil(t, res.OK)
	require.Equal(t, in, res.OK.Body)
	require.False(t, res.OK.Upgraded)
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
	for start := uint(1); start < configmigrate.LastSchemaVersion; start++ {
		t.Run(fmt.Sprintf("v%d_to_v35", start), func(t *testing.T) {
			root := fmt.Sprintf("../../../internal/configmigrate/testdata/TestMigrateConfig_Migrate/v%d", start)
			in, err := os.ReadFile(filepath.Join(root, "input.yml"))
			require.NoError(t, err)
			if start == 29 {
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
		})
	}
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
}
