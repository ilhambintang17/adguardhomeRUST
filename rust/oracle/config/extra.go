package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/aghos"
	"github.com/AdguardTeam/AdGuardHome/internal/aghtls"
	"github.com/AdguardTeam/AdGuardHome/internal/aghuser"
	"github.com/AdguardTeam/golibs/testutil/faketime"
	"go.etcd.io/bbolt"
	"golang.org/x/crypto/bcrypt"
)

type sessionStep struct {
	Op      string `json:"op"`
	Login   string `json:"login,omitempty"`
	Token   string `json:"token,omitempty"`
	Advance int64  `json:"advance_sec,omitempty"`
}

// dbRecord is a raw entry of the sessions bucket.
type dbRecord struct {
	Key   []byte `json:"key"`
	Value []byte `json:"value"`
}

// sessionBucket is the bucket name used by [aghuser.DefaultSessionStorage].
var sessionBucket = []byte("sessions-2")

// defaultNow is the session clock used when the request doesn't set now_unix.
var defaultNow = time.Date(2025, 1, 1, 12, 0, 0, 0, time.UTC)

func putRecords(dbPath string, records []dbRecord) (err error) {
	db, err := bbolt.Open(dbPath, 0o600, &bbolt.Options{Timeout: time.Second})
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, db.Close()) }()

	return db.Update(func(tx *bbolt.Tx) (err error) {
		bkt, err := tx.CreateBucketIfNotExists(sessionBucket)
		if err != nil {
			return err
		}
		for _, r := range records {
			if err = bkt.Put(r.Key, r.Value); err != nil {
				return err
			}
		}

		return nil
	})
}

// dumpRecords returns the sessions bucket in key order.
func dumpRecords(dbPath string) (records []dbRecord, err error) {
	db, err := bbolt.Open(dbPath, 0o600, &bbolt.Options{Timeout: time.Second, ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, db.Close()) }()

	records = []dbRecord{}
	err = db.View(func(tx *bbolt.Tx) (err error) {
		bkt := tx.Bucket(sessionBucket)
		if bkt == nil {
			return nil
		}

		return bkt.ForEach(func(k, v []byte) (err error) {
			records = append(records, dbRecord{Key: bytes.Clone(k), Value: bytes.Clone(v)})

			return nil
		})
	})

	return records, err
}

func runSessions(req request) (any, error) {
	dir, err := os.MkdirTemp("", "agh-config-sess-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()

	dbPath := filepath.Join(dir, "sessions.db")
	if len(req.DBFile) > 0 {
		if err = os.WriteFile(dbPath, req.DBFile, 0o600); err != nil {
			return nil, err
		}
	}

	ctx := context.Background()
	now := defaultNow
	if req.Now != 0 {
		now = time.Unix(req.Now, 0).UTC()
	}
	if len(req.RawRecords) > 0 {
		if err = putRecords(dbPath, req.RawRecords); err != nil {
			return nil, err
		}
	}
	clock := &faketime.Clock{OnNow: func() time.Time { return now }}
	udb := aghuser.NewDefaultDB()
	for _, login := range req.Values {
		if existing, lookupErr := udb.ByLogin(ctx, aghuser.Login(login)); lookupErr != nil || existing == nil {
			_ = udb.Create(ctx, &aghuser.User{ID: aghuser.NewUserID(), Login: aghuser.Login(login)})
		}
	}
	for _, st := range req.SessionSteps {
		if st.Login != "" {
			if existing, lookupErr := udb.ByLogin(ctx, aghuser.Login(st.Login)); lookupErr != nil || existing == nil {
				_ = udb.Create(ctx, &aghuser.User{ID: aghuser.NewUserID(), Login: aghuser.Login(st.Login)})
			}
		}
	}

	ds, err := aghuser.NewDefaultSessionStorage(ctx, &aghuser.DefaultSessionStorageConfig{
		Logger:     discardLogger,
		Clock:      clock,
		UserDB:     udb,
		DBPath:     dbPath,
		SessionTTL: time.Hour,
	})
	if err != nil {
		return nil, err
	}

	var steps []any
	var lastTok aghuser.SessionToken
	for _, st := range req.SessionSteps {
		if st.Advance > 0 {
			now = now.Add(time.Duration(st.Advance) * time.Second)
		}
		switch st.Op {
		case "new":
			u, uErr := udb.ByLogin(ctx, aghuser.Login(st.Login))
			if uErr != nil || u == nil {
				steps = append(steps, map[string]any{"err": "user not found"})
				continue
			}
			s, sErr := ds.New(ctx, u)
			if sErr != nil {
				steps = append(steps, map[string]any{"err": sErr.Error()})
				continue
			}
			lastTok = s.Token
			steps = append(steps, map[string]any{
				"token":  hex.EncodeToString(s.Token[:]),
				"login":  string(s.UserLogin),
				"expire": s.Expire.Unix(),
			})
		case "find":
			tok := lastTok
			if st.Token != "" {
				b, dErr := hex.DecodeString(st.Token)
				if dErr != nil || len(b) != aghuser.SessionTokenLength {
					steps = append(steps, map[string]any{"err": "invalid token"})
					continue
				}
				copy(tok[:], b)
			}
			s, fErr := ds.FindByToken(ctx, tok)
			if fErr != nil {
				steps = append(steps, map[string]any{"err": fErr.Error()})
				continue
			}
			if s == nil {
				steps = append(steps, map[string]any{"found": false})
				continue
			}
			steps = append(steps, map[string]any{
				"found":  true,
				"login":  string(s.UserLogin),
				"expire": s.Expire.Unix(),
			})
		case "delete":
			tok := lastTok
			if st.Token != "" {
				b, dErr := hex.DecodeString(st.Token)
				if dErr == nil && len(b) == aghuser.SessionTokenLength {
					copy(tok[:], b)
				}
			}
			dErr := ds.DeleteByToken(ctx, tok)
			if dErr != nil {
				steps = append(steps, map[string]any{"err": dErr.Error()})
				continue
			}
			steps = append(steps, map[string]any{"deleted": true})
		}
	}
	if err = ds.Close(); err != nil {
		return nil, err
	}
	rawDB, err := os.ReadFile(dbPath)
	if err != nil {
		return nil, err
	}
	records, err := dumpRecords(dbPath)
	if err != nil {
		return nil, err
	}

	return map[string]any{"steps": steps, "db_file": rawDB, "records": records}, nil
}

type stubFSWatcher struct {
	ch chan aghos.Event
}

func (w *stubFSWatcher) Start(context.Context) error    { return nil }
func (w *stubFSWatcher) Shutdown(context.Context) error { close(w.ch); return nil }
func (w *stubFSWatcher) Events() <-chan aghos.Event     { return w.ch }
func (w *stubFSWatcher) Add(string) error               { return nil }
func (w *stubFSWatcher) Remove(string) error            { return nil }

func leafSerialHex(certPEM []byte) string {
	b, _ := pem.Decode(certPEM)
	if b == nil {
		return ""
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return ""
	}
	return hex.EncodeToString(c.SerialNumber.Bytes())
}

func runTLSReload(in tlsReloadIn) (any, error) {
	dir, err := os.MkdirTemp("", "agh-config-tls-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()

	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err = os.WriteFile(certPath, in.Cert1, 0o600); err != nil {
		return nil, err
	}
	if err = os.WriteFile(keyPath, in.Key1, 0o600); err != nil {
		return nil, err
	}
	t0 := time.Now().Add(-10 * time.Second)
	_ = os.Chtimes(certPath, t0, t0)

	w := &stubFSWatcher{ch: make(chan aghos.Event, 4)}
	ctx := context.Background()
	mgr, err := aghtls.NewDefaultManager(ctx, &aghtls.DefaultManagerConfig{
		Logger:  discardLogger,
		Watcher: w,
		ExtendedTLSConfig: &aghtls.ExtendedTLSConfig{
			Enabled:         true,
			CertificatePath: certPath,
			PrivateKeyPath:  keyPath,
		},
	})
	if err != nil {
		return nil, err
	}
	if err = mgr.Start(ctx); err != nil {
		return nil, err
	}
	defer func() { _ = mgr.Shutdown(ctx) }()

	beforeHasIP := mgr.HasIPAddrs()
	beforeSerial := leafSerialHex(mgr.ExtendedTLSConfig().CertificateChainData)

	if err = os.WriteFile(certPath, in.Cert2, 0o600); err != nil {
		return nil, err
	}
	if err = os.WriteFile(keyPath, in.Key2, 0o600); err != nil {
		return nil, err
	}
	t1 := time.Now()
	_ = os.Chtimes(certPath, t1, t1)

	w.ch <- struct{}{}
	afterSerial := beforeSerial
	for range 50 {
		cur := leafSerialHex(mgr.ExtendedTLSConfig().CertificateChainData)
		if cur != beforeSerial {
			afterSerial = cur
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	return map[string]any{
		"before_serial": beforeSerial,
		"before_has_ip": beforeHasIP,
		"after_serial":  afterSerial,
		"after_has_ip":  mgr.HasIPAddrs(),
		"want_serial":   leafSerialHex(in.Cert2),
	}, nil
}

type rootCertManager struct {
	aghtls.EmptyManager
	rootCAs *x509.CertPool
}

func (m rootCertManager) RootCAs() (root *x509.CertPool) { return m.rootCAs }

func runTLSValidation(in tlsValidateIn) (any, error) {
	rootCAs := x509.NewCertPool()
	if len(in.Root) > 0 && !rootCAs.AppendCertsFromPEM(in.Root) {
		return nil, fmt.Errorf("no certificates found in root PEM")
	}

	conf := &aghtls.ExtendedTLSConfig{
		CertificateChain: string(in.Certificate),
		PrivateKey:       string(in.PrivateKey),
		ServerName:       in.ServerName,
	}
	status := &aghtls.TLSConfigStatus{}
	err := aghtls.LoadTLSConfig(
		context.Background(),
		discardLogger,
		rootCertManager{rootCAs: rootCAs},
		conf,
		status,
	)
	errText := ""
	if err != nil {
		errText = err.Error()
	}

	return map[string]any{
		"error": errText,
		"status": map[string]any{
			"dns_names":   status.DNSNames,
			"issuer":      status.Issuer,
			"key_type":    status.KeyType,
			"not_after":   status.NotAfter,
			"not_before":  status.NotBefore,
			"subject":     status.Subject,
			"valid_cert":  status.ValidCert,
			"valid_chain": status.ValidChain,
			"valid_key":   status.ValidKey,
			"valid_pair":  status.ValidPair,
			"warning":     status.WarningValidation,
		},
	}, nil
}

func runUserDB() (any, error) {
	ctx := context.Background()
	db := aghuser.NewDefaultDB()
	makeUser := func(login, password string) (*aghuser.User, error) {
		hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
		if err != nil {
			return nil, err
		}

		return &aghuser.User{
			ID:       aghuser.NewUserID(),
			Login:    aghuser.Login(login),
			Password: aghuser.NewDefaultPassword(string(hash)),
		}, nil
	}

	first, err := makeUser("user_with_id", "user_with_id_password")
	if err != nil {
		return nil, err
	}
	second, err := makeUser("user_second", "user_second_password")
	if err != nil {
		return nil, err
	}
	if err = db.Create(ctx, first); err != nil {
		return nil, err
	}
	if err = db.Create(ctx, second); err != nil {
		return nil, err
	}

	duplicate, err := makeUser(string(first.Login), "user_with_id_password")
	if err != nil {
		return nil, err
	}
	duplicateErr := db.Create(ctx, duplicate)

	byID, err := db.ByUUID(ctx, first.ID)
	if err != nil {
		return nil, err
	}
	byLogin, err := db.ByLogin(ctx, second.Login)
	if err != nil {
		return nil, err
	}
	users, err := db.All(ctx)
	if err != nil {
		return nil, err
	}

	allLogins := make([]string, len(users))
	for i, user := range users {
		allLogins[i] = string(user.Login)
	}
	duplicateErrText := ""
	if duplicateErr != nil {
		duplicateErrText = duplicateErr.Error()
	}

	return map[string]any{
		"all":                   allLogins,
		"auth_correct":          first.Password.Authenticate(ctx, "user_with_id_password"),
		"auth_incorrect":        first.Password.Authenticate(ctx, "wrong_password"),
		"by_login":              string(byLogin.Login),
		"by_uuid":               string(byID.Login),
		"duplicate_login_error": duplicateErrText,
	}, nil
}
