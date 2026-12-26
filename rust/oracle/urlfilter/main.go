// Command urlfilter is the Go reference for DNS rule parsing and matching.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"

	"github.com/AdguardTeam/golibs/container"
	"github.com/AdguardTeam/urlfilter"
	"github.com/AdguardTeam/urlfilter/filterlist"
	"github.com/AdguardTeam/urlfilter/rules"
)

type input struct {
	Op      string  `json:"op"`
	Lists   []list  `json:"lists"`
	Queries []query `json:"queries"`
	Text    []byte  `json:"text"`
	Target  []byte  `json:"target"`
}

type list struct {
	ID   uint64 `json:"id"`
	Text []byte `json:"text"`
}

type query struct {
	Host    []byte     `json:"host"`
	IP      netip.Addr `json:"ip"`
	Country string     `json:"country"`
	ASN     uint32     `json:"asn"`
	Type    uint16     `json:"rrtype"`
	Tags    []string   `json:"tags"`
	Clients []string   `json:"clients"`
	Answer  bool       `json:"answer"`
}

func (q query) request() (req *urlfilter.DNSRequest) {
	return &urlfilter.DNSRequest{
		Hostname:          string(q.Host),
		ClientIP:          q.IP,
		ResponseCountry:   q.Country,
		ResponseASN:       q.ASN,
		DNSType:           q.Type,
		ClientTags:        container.NewSortedSliceSet(q.Tags...),
		ClientIdentifiers: container.NewSortedSliceSet(q.Clients...),
		Answer:            q.Answer,
	}
}

type result struct {
	Text    []byte            `json:"text"`
	List    rules.ListID      `json:"list"`
	IP      string            `json:"ip,omitempty"`
	Allow   bool              `json:"allow,omitempty"`
	Rewrite *rules.DNSRewrite `json:"rewrite,omitempty"`
}

func networkResult(n *rules.NetworkRule) (r *result) {
	if n == nil {
		return nil
	}

	return &result{
		Text:    []byte(n.Text()),
		List:    n.GetFilterListID(),
		Allow:   n.Whitelist,
		Rewrite: n.DNSRewrite,
	}
}

func hosts(rr []*rules.HostRule) (res []result) {
	res = make([]result, 0, len(rr))
	for _, r := range rr {
		res = append(res, result{
			Text: []byte(r.Text()),
			List: r.GetFilterListID(),
			IP:   r.IP.String(),
		})
	}

	return res
}

func network(rr []*rules.NetworkRule) (res []*result) {
	res = make([]*result, 0, len(rr))
	for _, r := range rr {
		res = append(res, networkResult(r))
	}

	return res
}

type match struct {
	Matched    bool      `json:"matched"`
	Basic      *result   `json:"basic"`
	V4         []result  `json:"v4"`
	V6         []result  `json:"v6"`
	Network    []*result `json:"network"`
	Rewrite    []*result `json:"rewrite"`
	RewriteAll []*result `json:"rewrite_all"`
}

type matchResult struct {
	Count   uint64  `json:"count"`
	Matches []match `json:"matches"`
}

func matchLists(lists []list, queries []query) (res *matchResult, err error) {
	fl := make([]filterlist.Interface, 0, len(lists))
	for _, l := range lists {
		fl = append(fl, filterlist.NewBytes(&filterlist.BytesConfig{
			ID:             rules.ListID(l.ID),
			RulesText:      l.Text,
			IgnoreCosmetic: true,
		}))
	}

	storage, err := filterlist.NewRuleStorage(fl)
	if err != nil {
		return nil, err
	}
	defer func() { _ = storage.Close() }()

	eng := urlfilter.NewDNSEngine(storage)
	res = &matchResult{Count: eng.RulesCount(), Matches: make([]match, 0, len(queries))}
	for _, q := range queries {
		r, matched := eng.MatchRequest(q.request())
		res.Matches = append(res.Matches, match{
			Matched:    matched,
			Basic:      networkResult(r.NetworkRule),
			V4:         hosts(r.HostRulesV4),
			V6:         hosts(r.HostRulesV6),
			Network:    network(r.NetworkRules),
			Rewrite:    network(r.DNSRewrites()),
			RewriteAll: network(r.DNSRewritesAll()),
		})
	}

	return res, nil
}

type ruleResult struct {
	Rule     *result `json:"rule"`
	Host     bool    `json:"host"`
	Shortcut string  `json:"shortcut"`
	Matches  []bool  `json:"matches"`
}

func parseNetwork(text []byte, queries []query) (res *ruleResult, err error) {
	n, err := rules.NewNetworkRule(string(text), 0)
	if err != nil {
		return nil, err
	}

	res = &ruleResult{
		Rule:     networkResult(n),
		Host:     n.IsHostLevelNetworkRule(),
		Shortcut: n.Shortcut,
		Matches:  make([]bool, 0, len(queries)),
	}
	for _, q := range queries {
		req := q.request()
		r := rules.NewRequestForHostname(req.Hostname)
		r.ClientIP = req.ClientIP
		r.ClientTags = req.ClientTags
		r.ClientIdentifiers = req.ClientIdentifiers
		r.DNSType = req.DNSType
		r.ResponseASN = req.ResponseASN
		r.ResponseCountry = req.ResponseCountry
		r.IsAnswer = req.Answer

		res.Matches = append(res.Matches, n.Match(r))
	}

	return res, nil
}

func (i input) run() (res any, err error) {
	switch i.Op {
	case "match":
		return matchLists(i.Lists, i.Queries)
	case "rule":
		return parseNetwork(i.Text, i.Queries)
	case "regexp":
		re, err := regexp.Compile(string(i.Text))
		if err != nil {
			return map[string]bool{"valid": false, "match": false}, nil
		}

		return map[string]bool{"valid": true, "match": re.Match(i.Target)}, nil
	default:
		return nil, fmt.Errorf("unknown operation %q", i.Op)
	}
}

func main() {
	count := flag.Int("bench-rules", 0, "measure indexing and matching count synthetic rules")
	unicodeProperties := flag.Bool("go-unicode-properties", false, "print normalized Go regexp property names")
	flag.Parse()
	if *unicodeProperties {
		printProperties()

		return
	}
	if *count > 0 {
		benchRules(*count)

		return
	}

	dec := json.NewDecoder(bufio.NewReader(os.Stdin))
	enc := json.NewEncoder(os.Stdout)
	for {
		var i input
		err := dec.Decode(&i)
		if err == io.EOF {
			return
		} else if err != nil {
			panic(err)
		}

		val, err := i.run()
		var row map[string]any
		if err != nil {
			row = map[string]any{"err": err.Error()}
		} else {
			row = map[string]any{"ok": val}
		}

		if err = enc.Encode(row); err != nil {
			panic(err)
		}
	}
}
