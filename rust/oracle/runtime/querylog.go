package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/agh"
	"github.com/AdguardTeam/AdGuardHome/internal/aghhttp"
	"github.com/AdguardTeam/AdGuardHome/internal/aghnet"
	"github.com/AdguardTeam/AdGuardHome/internal/filtering"
	"github.com/AdguardTeam/AdGuardHome/internal/filtering/rulelist"
	"github.com/AdguardTeam/AdGuardHome/internal/querylog"
	"github.com/AdguardTeam/urlfilter/rules"
	"github.com/miekg/dns"
)

type httpRouteKey struct {
	method string
	path   string
}

type mockRegistrar map[httpRouteKey]http.HandlerFunc

func (m mockRegistrar) Register(method, path string, h http.HandlerFunc) {
	m[httpRouteKey{method: method, path: path}] = h
}

var _ aghhttp.Registrar = (mockRegistrar)(nil)

type queryLogStep struct {
	Op         string   `json:"op"`
	Host       string   `json:"host,omitempty"`
	QType      uint16   `json:"qtype,omitempty"`
	QClass     uint16   `json:"qclass,omitempty"`
	ClientIP   string   `json:"client_ip,omitempty"`
	ClientID   string   `json:"client_id,omitempty"`
	Proto      string   `json:"proto,omitempty"`
	Upstream   string   `json:"upstream,omitempty"`
	Cached     bool     `json:"cached,omitempty"`
	AD         bool     `json:"ad,omitempty"`
	AnswerIP   string   `json:"answer_ip,omitempty"`
	OrigIP     string   `json:"orig_ip,omitempty"`
	Filtered   bool     `json:"filtered,omitempty"`
	Reason     int      `json:"reason,omitempty"`
	Rule       string   `json:"rule,omitempty"`
	FilterID   int64    `json:"filter_id,omitempty"`
	Service    string   `json:"service,omitempty"`
	ElapsedMs  int64    `json:"elapsed_ms,omitempty"`
	IDs        []string `json:"ids,omitempty"`
	Query      string   `json:"query,omitempty"`
	IgnoreHost bool     `json:"ignore_host,omitempty"`
}

type queryLogReq struct {
	RotationHours uint32         `json:"rotation_hours"`
	MemSize       uint           `json:"mem_size"`
	Enabled       bool           `json:"enabled"`
	FileEnabled   bool           `json:"file_enabled"`
	Anonymize     bool           `json:"anonymize"`
	Ignored       []string       `json:"ignored,omitempty"`
	IgnoreIDs     []string       `json:"ignore_ids,omitempty"`
	FileJSON      []byte         `json:"file_json,omitempty"`
	FileJSON1     []byte         `json:"file_json_1,omitempty"`
	Steps         []queryLogStep `json:"steps"`
}

type queryLogOut struct {
	Steps     []answer `json:"steps"`
	FileJSON  []byte   `json:"file_json,omitempty"`
	FileJSON1 []byte   `json:"file_json_1,omitempty"`
}

func makeMsg(host string, qtype, qclass uint16) (m *dns.Msg) {
	if qtype == 0 {
		qtype = dns.TypeA
	}
	if qclass == 0 {
		qclass = dns.ClassINET
	}
	m = new(dns.Msg)
	m.SetQuestion(dns.Fqdn(host), qtype)
	// The packed message goes into the query log, so its ID must not be random.
	m.Id = 42
	m.Question[0].Qclass = qclass

	return m
}

func makeResp(req *dns.Msg, ipStr string) (resp *dns.Msg) {
	if ipStr == "" {
		return nil
	}
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return nil
	}
	resp = new(dns.Msg)
	resp.SetReply(req)
	q := req.Question[0]
	if ip4 := ip.To4(); ip4 != nil {
		resp.Answer = append(resp.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   ip4,
		})
	} else {
		resp.Answer = append(resp.Answer, &dns.AAAA{
			Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60},
			AAAA: ip,
		})
	}

	return resp
}

func runQueryLogScript(ctx context.Context, req queryLogReq) (out queryLogOut, err error) {
	dir, err := os.MkdirTemp("", "agh-runtime-qlog-")
	if err != nil {
		return out, err
	}
	defer func() {
		if rmErr := os.RemoveAll(dir); err == nil {
			err = rmErr
		}
	}()

	if req.FileJSON != nil {
		if err = os.WriteFile(filepath.Join(dir, "querylog.json"), req.FileJSON, 0o600); err != nil {
			return out, err
		}
	}
	if req.FileJSON1 != nil {
		if err = os.WriteFile(filepath.Join(dir, "querylog.json.1"), req.FileJSON1, 0o600); err != nil {
			return out, err
		}
	}

	ign, err := aghnet.NewIgnoreEngine(req.Ignored, len(req.Ignored) > 0)
	if err != nil {
		return out, err
	}
	var anon *aghnet.IPMut
	if req.Anonymize {
		anon = aghnet.NewIPMut(querylog.AnonymizeIP)
	} else {
		anon = aghnet.NewIPMut(nil)
	}

	ignoreSet := make(map[string]struct{}, len(req.IgnoreIDs))
	for _, id := range req.IgnoreIDs {
		ignoreSet[strings.ToLower(id)] = struct{}{}
	}

	routes := make(mockRegistrar)
	rotHours := req.RotationHours
	if rotHours == 0 {
		rotHours = 24
	}
	ql, err := querylog.New(querylog.Config{
		Logger:            discardLogger,
		Ignored:           ign,
		Anonymizer:        anon,
		ConfigModifier:    agh.EmptyConfigModifier{},
		HTTPReg:           routes,
		BaseDir:           dir,
		RotationIvl:       time.Duration(rotHours) * time.Hour,
		MemSize:           req.MemSize,
		Enabled:           req.Enabled,
		FileEnabled:       req.FileEnabled,
		AnonymizeClientIP: req.Anonymize,
		FindClient: func(ids []string) (*querylog.Client, error) {
			for _, id := range ids {
				if _, hit := ignoreSet[strings.ToLower(id)]; hit {
					return &querylog.Client{Name: id, IgnoreQueryLog: true}, nil
				}
			}
			if len(ids) > 0 {
				return &querylog.Client{Name: "client-" + ids[0]}, nil
			}
			return nil, nil
		},
	})
	if err != nil {
		return out, err
	}

	start := time.Now()
	qCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	if err = ql.Start(qCtx); err != nil {
		return out, err
	}
	closed := false
	defer func() {
		if !closed {
			_ = ql.Shutdown(ctx)
		}
	}()

	for _, st := range req.Steps {
		out.Steps = append(out.Steps, execQueryLogStep(ctx, ql, routes, st, &closed))
	}

	if b, rErr := os.ReadFile(filepath.Join(dir, "querylog.json")); rErr == nil {
		out.FileJSON = b
	}
	if b, rErr := os.ReadFile(filepath.Join(dir, "querylog.json.1")); rErr == nil {
		out.FileJSON1 = b
	}

	return out, normalizeQueryLog(start, &out)
}

// normalizeQueryLog replaces the timestamps the query log took from the wall
// clock in search results and in both files.
func normalizeQueryLog(start time.Time, out *queryLogOut) (err error) {
	blobs := []*[]byte{&out.FileJSON, &out.FileJSON1}
	steps := make([][]byte, len(out.Steps))
	for i, st := range out.Steps {
		if st.OK == nil {
			continue
		}
		if steps[i], err = json.Marshal(*st.OK); err != nil {
			return err
		}
		blobs = append(blobs, &steps[i])
	}

	normalizeTimes(start, blobs...)

	for i, b := range steps {
		if b != nil {
			*out.Steps[i].OK = json.RawMessage(b)
		}
	}

	return nil
}

func execQueryLogStep(
	ctx context.Context,
	ql querylog.QueryLog,
	routes mockRegistrar,
	st queryLogStep,
	closed *bool,
) answer {
	switch st.Op {
	case "add":
		qMsg := makeMsg(st.Host, st.QType, st.QClass)
		proto, pErr := querylog.NewClientProto(st.Proto)
		if pErr != nil {
			return answer{Err: pErr.Error()}
		}
		var fres *filtering.Result
		if st.Reason != 0 || st.Rule != "" || st.Service != "" || st.Filtered {
			var resRules []*filtering.ResultRule
			if st.Rule != "" {
				resRules = []*filtering.ResultRule{{FilterListID: rulelist.APIID(st.FilterID), Text: st.Rule}}
			}
			fres = &filtering.Result{
				Reason:      filtering.Reason(st.Reason),
				IsFiltered:  st.Filtered,
				ServiceName: st.Service,
				Rules:       resRules,
			}
		}
		ql.Add(&querylog.AddParams{
			Question:          qMsg,
			Answer:            makeResp(qMsg, st.AnswerIP),
			OrigAnswer:        makeResp(qMsg, st.OrigIP),
			Result:            fres,
			ClientID:          st.ClientID,
			Upstream:          st.Upstream,
			ClientProto:       proto,
			ClientIP:          net.ParseIP(st.ClientIP),
			Elapsed:           time.Duration(st.ElapsedMs) * time.Millisecond,
			Cached:            st.Cached,
			AuthenticatedData: st.AD,
		})
		return outcome(true, nil)
	case "should_log":
		qt := st.QType
		if qt == 0 {
			qt = uint16(rules.RRType(dns.TypeA))
		}
		qc := st.QClass
		if qc == 0 {
			qc = dns.ClassINET
		}
		return outcome(ql.ShouldLog(st.Host, qt, qc, st.IDs), nil)
	case "anonymize":
		ip := net.ParseIP(st.ClientIP)
		querylog.AnonymizeIP(ip)
		return outcome(ip.String(), nil)
	case "search":
		h := routes[httpRouteKey{method: http.MethodGet, path: "/control/querylog"}]
		if h == nil {
			return answer{Err: "querylog route not registered"}
		}
		u := "/control/querylog"
		if st.Query != "" {
			if !strings.HasPrefix(st.Query, "?") {
				// Validate query parsing before sending.
				_, _ = url.ParseQuery(st.Query)
				u += "?" + st.Query
			} else {
				u += st.Query
			}
		}
		req := httptest.NewRequest(http.MethodGet, u, nil)
		rec := httptest.NewRecorder()
		h(rec, req)
		body, _ := io.ReadAll(rec.Result().Body)
		if rec.Code != http.StatusOK {
			return answer{Err: fmt.Sprintf("status %d: %s", rec.Code, strings.TrimSpace(string(body)))}
		}
		var payload any
		if err := json.NewDecoder(bytes.NewReader(body)).Decode(&payload); err != nil {
			return answer{Err: err.Error()}
		}
		return outcome(payload, nil)
	case "clear":
		h := routes[httpRouteKey{method: http.MethodPost, path: "/control/querylog_clear"}]
		if h == nil {
			return answer{Err: "clear route not registered"}
		}
		rec := httptest.NewRecorder()
		h(rec, httptest.NewRequest(http.MethodPost, "/control/querylog_clear", nil))
		return outcome(rec.Code, nil)
	case "shutdown":
		*closed = true
		return outcome(true, ql.Shutdown(ctx))
	default:
		return answer{Err: fmt.Sprintf("unknown querylog step %q", st.Op)}
	}
}
