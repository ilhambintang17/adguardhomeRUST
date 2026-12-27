package querylogoracle_test

import (
	"encoding/json"
	"testing"

	"github.com/AdguardTeam/AdGuardHome/rust/oracle/runtime/golden"
)

type resultEnvelope struct {
	Err string `json:"err"`
	OK  struct {
		Steps []struct {
			Err string          `json:"err"`
			OK  json.RawMessage `json:"ok"`
		} `json:"steps"`
	} `json:"ok"`
}

type queryLogPayload struct {
	Question struct {
		Name string `json:"name"`
	} `json:"question"`
	ClientInfo struct {
		Name string `json:"name"`
	} `json:"client_info"`
	Reason       string `json:"reason"`
	ElapsedMS    string `json:"elapsedMs"`
	Client       string `json:"client"`
	ClientProto  string `json:"client_proto"`
	Cached       bool   `json:"cached"`
	Upstream     string `json:"upstream"`
	ClientID     string `json:"client_id"`
	ServiceName  string `json:"service_name"`
	AnswerDNSSEC bool   `json:"answer_dnssec"`
	Status       string `json:"status"`
	Answer       []struct {
		Type  string `json:"type"`
		Value string `json:"value"`
		TTL   uint32 `json:"ttl"`
	} `json:"answer"`
	OriginalAnswer []struct {
		Value string `json:"value"`
	} `json:"original_answer"`
	Rules []struct {
		FilterListID int64  `json:"filter_list_id"`
		Text         string `json:"text"`
	} `json:"rules"`
}

type searchResult struct {
	Data []queryLogPayload `json:"data"`
}

func runQueryLogCases(t *testing.T) (rows []resultEnvelope) {
	t.Helper()

	for _, row := range golden.Run(t) {
		r := resultEnvelope{}
		if err := json.Unmarshal(row.OK, &r.OK); err != nil {
			t.Fatalf("decoding oracle result: %v", err)
		}
		rows = append(rows, r)
	}

	return rows
}

func decodeSearch(t *testing.T, raw json.RawMessage) (res searchResult) {
	t.Helper()
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatalf("decoding querylog search result: %v", err)
	}
	return res
}

func TestQueryLogRuntimeCases(t *testing.T) {
	rows := runQueryLogCases(t)
	if len(rows) != 8 {
		t.Fatalf("got %d querylog cases, want 8", len(rows))
	}

	page := decodeSearch(t, rows[0].OK.Steps[3].OK)
	if len(page.Data) != 2 || page.Data[0].Question.Name != "second.example" {
		t.Fatalf("limit/offset page = %+v", page.Data)
	}
	clientSearch := decodeSearch(t, rows[0].OK.Steps[4].OK)
	if len(clientSearch.Data) != 2 || clientSearch.Data[0].Question.Name != "third.example" || clientSearch.Data[1].Question.Name != "first.example" || clientSearch.Data[0].ClientInfo.Name != "client-client-1" {
		t.Fatalf("client search = %+v", clientSearch.Data)
	}

	disabled := decodeSearch(t, rows[1].OK.Steps[2].OK)
	if len(disabled.Data) != 0 {
		t.Fatalf("disabled querylog returned %d entries", len(disabled.Data))
	}

	legacy := decodeSearch(t, rows[2].OK.Steps[0].OK)
	if len(legacy.Data) != 1 || legacy.Data[0].Question.Name != "legacy.example" || legacy.Data[0].Reason != "RewriteEtcHosts" {
		t.Fatalf("backward-compatible decode = %+v", legacy.Data)
	}

	wantLog := []bool{true, false, false, false, false, false}
	for i, want := range wantLog {
		var got bool
		if err := json.Unmarshal(rows[3].OK.Steps[i].OK, &got); err != nil {
			t.Fatalf("decoding should_log result %d: %v", i, err)
		}
		if got != want {
			t.Fatalf("should_log result %d = %t, want %t", i, got, want)
		}
	}

	reasonSearch := decodeSearch(t, rows[4].OK.Steps[2].OK)
	if len(reasonSearch.Data) != 1 || reasonSearch.Data[0].Question.Name != "blocked.example" || reasonSearch.Data[0].Reason != "FilteredBlackList" {
		t.Fatalf("filtering reason search = %+v", reasonSearch.Data)
	}

	fileDisabled := decodeSearch(t, rows[5].OK.Steps[3].OK)
	if len(fileDisabled.Data) != 2 || fileDisabled.Data[0].Question.Name != "third.example" || fileDisabled.Data[1].Question.Name != "second.example" {
		t.Fatalf("file-disabled in-memory search = %+v", fileDisabled.Data)
	}

	const matrix = 6
	byName := decodeSearch(t, rows[matrix].OK.Steps[6].OK)
	if len(byName.Data) != 1 || byName.Data[0].Question.Name != "payload.example" || byName.Data[0].ClientInfo.Name != "client-device-main" {
		t.Fatalf("resolved client-name search = %+v", byName.Data)
	}

	blocked := decodeSearch(t, rows[matrix].OK.Steps[7].OK)
	if got := queryNames(blocked); !equalStrings(got, []string{"service.example", "blocked.example"}) {
		t.Fatalf("blocked response status must honor Result.IsFiltered: %+v", blocked.Data)
	}

	filtered := decodeSearch(t, rows[matrix].OK.Steps[8].OK)
	if got := queryNames(filtered); !equalStrings(got, []string{"service.example", "blocked.example", "allowlisted.example", "filtered-not-found.example"}) {
		t.Fatalf("filtered response status = %v", got)
	}
	whitelisted := decodeSearch(t, rows[matrix].OK.Steps[9].OK)
	if got := queryNames(whitelisted); !equalStrings(got, []string{"allowlisted.example"}) {
		t.Fatalf("whitelisted response status = %v", got)
	}
	processed := decodeSearch(t, rows[matrix].OK.Steps[10].OK)
	if got := queryNames(processed); !equalStrings(got, []string{"payload.example", "filtered-not-found.example"}) {
		t.Fatalf("processed response status = %v", got)
	}
	all := decodeSearch(t, rows[matrix].OK.Steps[11].OK)
	if len(all.Data) != 6 {
		t.Fatalf("full HTTP querylog response has %d records, want 6", len(all.Data))
	}
	var payload queryLogPayload
	for _, row := range all.Data {
		if row.Question.Name != "payload.example" {
			continue
		}
		payload = row
	}
	if payload.Reason != "NotFilteredNotFound" || payload.ElapsedMS != "12" || payload.Client != "192.0.2.6" || payload.ClientProto != "doh" || !payload.Cached || payload.Upstream != "127.0.0.1:53" || payload.ClientID != "device-main" || !payload.AnswerDNSSEC || payload.Status != "NOERROR" || len(payload.Answer) != 1 || payload.Answer[0].Type != "A" || payload.Answer[0].Value != "203.0.113.1" || payload.Answer[0].TTL != 60 || len(payload.OriginalAnswer) != 1 || payload.OriginalAnswer[0].Value != "203.0.113.2" {
		t.Fatalf("full HTTP querylog payload = %+v", payload)
	}
	var blockedPayload queryLogPayload
	var servicePayload queryLogPayload
	for _, row := range all.Data {
		switch row.Question.Name {
		case "blocked.example":
			blockedPayload = row
		case "service.example":
			servicePayload = row
		}
	}
	if len(blockedPayload.Rules) != 1 || blockedPayload.Rules[0].FilterListID != 4 || blockedPayload.Rules[0].Text != "||blocked.example^" {
		t.Fatalf("HTTP filtering rule payload = %+v", blockedPayload.Rules)
	}
	if servicePayload.ServiceName != "games" {
		t.Fatalf("HTTP blocked service payload = %+v", servicePayload)
	}

	rotated := decodeSearch(t, rows[7].OK.Steps[0].OK)
	if got := queryNames(rotated); !equalStrings(got, []string{"rotated-two.example", "rotated-one.example"}) {
		t.Fatalf("rotated file older_than search = %v", got)
	}
	strictBoundary := decodeSearch(t, rows[7].OK.Steps[1].OK)
	if got := queryNames(strictBoundary); !equalStrings(got, []string{"rotated-one.example"}) {
		t.Fatalf("older_than exact rotated record = %v", got)
	}
	nonexistentBoundary := decodeSearch(t, rows[7].OK.Steps[2].OK)
	if got := queryNames(nonexistentBoundary); !equalStrings(got, []string{"rotated-two.example", "rotated-one.example"}) {
		t.Fatalf("older_than between rotated records = %v", got)
	}
}

func queryNames(result searchResult) (names []string) {
	for _, entry := range result.Data {
		names = append(names, entry.Question.Name)
	}
	return names
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
