package main

import (
	"fmt"
	"net/url"
	"strconv"

	"github.com/AdguardTeam/golibs/netutil/urlutil"
)

func quoteShow(s string, err error) string {
	if err != nil {
		return "E:" + strconv.Quote(err.Error())
	}

	return "OK:" + strconv.Quote(s)
}

func quoteErr(err error) string {
	if err == nil {
		return "<nil>"
	}

	return strconv.Quote(err.Error())
}

func describeURL(u *url.URL) string {
	userStr := "none"
	if u.User != nil {
		p, hasPass := u.User.Password()
		if hasPass {
			userStr = "pass:" + strconv.Quote(u.User.Username()) + ":" + strconv.Quote(p)
		} else {
			userStr = "user:" + strconv.Quote(u.User.Username())
		}
	}

	return join(
		strconv.Quote(u.Scheme),
		strconv.Quote(u.Opaque),
		userStr,
		strconv.Quote(u.Host),
		strconv.Quote(u.Path),
		strconv.Quote(u.RawPath),
		strconv.Quote(u.RawQuery),
		strconv.Quote(u.Fragment),
		strconv.Quote(u.RawFragment),
		u.ForceQuery,
		u.OmitHost,
		strconv.Quote(u.EscapedPath()),
		strconv.Quote(u.EscapedFragment()),
		strconv.Quote(u.String()),
		strconv.Quote(u.Redacted()),
		strconv.Quote(u.Hostname()),
		strconv.Quote(u.Port()),
		u.IsAbs(),
		strconv.Quote(u.RequestURI()),
		strconv.Quote(u.Query().Encode()),
	)
}

func buildURL(a args) *url.URL {
	var user *url.Userinfo
	switch a.str(2) {
	case "user":
		user = url.User(a.str(3))
	case "pass":
		user = url.UserPassword(a.str(3), a.str(4))
	}

	return &url.URL{
		Scheme:      a.str(0),
		Opaque:      a.str(1),
		User:        user,
		Host:        a.str(5),
		Path:        a.str(6),
		RawPath:     a.str(7),
		RawQuery:    a.str(8),
		Fragment:    a.str(9),
		RawFragment: a.str(10),
		ForceQuery:  a.str(11) == "1",
		OmitHost:    a.str(12) == "1",
	}
}

func init() {
	register(map[string]func(a args) (res string, err error){
		"url_escape": func(a args) (string, error) {
			s := a.str(0)

			return join(url.QueryEscape(s), url.PathEscape(s)), nil
		},
		"url_unescape": func(a args) (string, error) {
			s := a.str(0)
			qs, qerr := url.QueryUnescape(s)
			ps, perr := url.PathUnescape(s)

			return join(quoteShow(qs, qerr), quoteShow(ps, perr)), nil
		},
		"url_parse": func(a args) (string, error) {
			u, err := url.Parse(a.str(0))
			if err != nil {
				return "", err
			}

			return describeURL(u), nil
		},
		"url_parse_not_empty": func(a args) (string, error) {
			u, err := urlutil.Parse(a.str(0))
			if err != nil {
				return "", err
			}

			return describeURL(&u.URL), nil
		},
		"url_parse_request_uri": func(a args) (string, error) {
			u, err := url.ParseRequestURI(a.str(0))
			if err != nil {
				return "", err
			}

			return describeURL(u), nil
		},
		"url_resolve": func(a args) (string, error) {
			base, err := url.Parse(a.str(0))
			if err != nil {
				return "", fmt.Errorf("base: %w", err)
			}
			rel, err := url.Parse(a.str(1))
			if err != nil {
				return "", fmt.Errorf("rel: %w", err)
			}

			return describeURL(base.ResolveReference(rel)), nil
		},
		"url_build": func(a args) (string, error) {
			u := buildURL(a)

			return join(describeURL(u), quoteErr(urlutil.ValidateHTTPURL(u))), nil
		},
		"url_values": func(a args) (string, error) {
			v, err := url.ParseQuery(a.str(0))

			return join(strconv.Quote(v.Encode()), quoteErr(err)), nil
		},
		"url_validate_http": func(a args) (string, error) {
			var u *url.URL
			if a.str(0) != "__nil__" {
				u = &url.URL{
					Scheme: a.str(0),
					Host:   a.str(1),
					Path:   a.str(2),
				}
			}

			return quoteErr(urlutil.ValidateHTTPURL(u)), nil
		},
	})
}
