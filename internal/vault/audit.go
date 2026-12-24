package vault

import (
	"context"
	"time"
)

// Entry is one proxied request. Path never includes the query string.
type Entry struct {
	ID       int64     `json:"id"`
	At       time.Time `json:"at"`
	Session  string    `json:"session"`
	Agent    string    `json:"agent"`
	Method   string    `json:"method"`
	Scheme   string    `json:"scheme"`
	Host     string    `json:"host"`
	Path     string    `json:"path"`
	Decision string    `json:"decision"`
	Reason   string    `json:"reason,omitempty"`
	Rule     string    `json:"rule,omitempty"`
	Secret   string    `json:"secret,omitempty"`
	Status   int       `json:"status,omitempty"`
}

// Record writes a decision and returns its row id.
func (v *Vault) Record(ctx context.Context, e Entry) (int64, error) {
	res, err := v.db.ExecContext(ctx, `INSERT INTO audit
		(at, session, agent, method, scheme, host, path, decision, reason, rule, secret, status)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		time.Now().UnixMilli(), e.Session, e.Agent, e.Method, e.Scheme, e.Host, e.Path,
		e.Decision, e.Reason, e.Rule, e.Secret, e.Status)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// Finish adds the upstream status to a recorded request.
func (v *Vault) Finish(ctx context.Context, id int64, status int) error {
	_, err := v.db.ExecContext(ctx, `UPDATE audit SET status = ? WHERE id = ?`, status, id)
	return err
}

// Audit returns the newest entries, newest first.
func (v *Vault) Audit(ctx context.Context, limit int) ([]Entry, error) {
	rows, err := v.db.QueryContext(ctx, `SELECT id, at, session, agent, method, scheme, host, path,
		decision, reason, rule, secret, status FROM audit ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []Entry{}
	for rows.Next() {
		var e Entry
		var ms int64
		if err := rows.Scan(&e.ID, &ms, &e.Session, &e.Agent, &e.Method, &e.Scheme, &e.Host, &e.Path,
			&e.Decision, &e.Reason, &e.Rule, &e.Secret, &e.Status); err != nil {
			return nil, err
		}
		e.At = time.UnixMilli(ms).UTC()
		list = append(list, e)
	}
	return list, rows.Err()
}
