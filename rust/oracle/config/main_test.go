package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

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
