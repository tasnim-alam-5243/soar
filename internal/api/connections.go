package api

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/yourorg/soar/internal/domain"
	"github.com/yourorg/soar/internal/security"
	"github.com/yourorg/soar/internal/store"
)

var secretNameRe = regexp.MustCompile(`^(env:[A-Za-z_][A-Za-z0-9_]{0,99}|[A-Za-z0-9_.-]{1,100})$`)

type connectionIn struct {
	ConnectorID string         `json:"connector_id"`
	Name        string         `json:"name"`
	AuthType    string         `json:"auth_type"`
	SecretRefs  map[string]any `json:"secret_refs"`
	Config      map[string]any `json:"config"`
}

// createConnection stores how to reach an external system. Credentials are never
// part of the request: secret_refs only names secrets (managed in Step 9).
func (s *Server) createConnection(w http.ResponseWriter, r *http.Request) error {
	return createResource(s, w, r, s.st.Connections, "/connections", func() (domain.Connection, string, error) {
		var in connectionIn
		if err := decode(r, &in); err != nil {
			return domain.Connection{}, "", err
		}
		var v verr
		v.required("connector_id", in.ConnectorID)
		v.maxLen("connector_id", in.ConnectorID, 100)
		checkConnection(&v, in.Name, in.AuthType, in.SecretRefs)
		if err := v.err(); err != nil {
			return domain.Connection{}, "", err
		}
		doc := domain.Connection{
			Meta: domain.NewMeta("con"), ConnectorID: in.ConnectorID, Name: in.Name,
			AuthType: in.AuthType, SecretRefs: in.SecretRefs, Config: in.Config,
		}
		return doc, doc.ID, nil
	})
}

// checkConnection validates the fields a create and a patch share.
func checkConnection(v *verr, name, authType string, refs map[string]any) {
	v.required("name", name)
	v.maxLen("name", name, 200)
	v.oneOf("auth_type", authType, "none", "api_key", "basic", "bearer", "oauth2_client_credentials")
	for k, val := range refs {
		ref, ok := val.(string)
		switch {
		case !ok || !secretNameRe.MatchString(ref):
			v.add("secret_refs."+k, "must be the name of a secret (letters, digits, . _ -), never the secret itself")
		case strings.HasPrefix(ref, "env:") && !security.EnvRefAllowed(strings.TrimPrefix(ref, "env:"), security.UseConnection):
			// the process environment also holds the platform's own keys
			v.add("secret_refs."+k, "%s", security.EnvRefRule(security.UseConnection))
		}
	}
}

// connectionPatch replaces the fields it names. connector_id is fixed: a connection for
// another product is a new connection.
type connectionPatch struct {
	Name       *string         `json:"name"`
	AuthType   *string         `json:"auth_type"`
	SecretRefs *map[string]any `json:"secret_refs"`
	Config     *map[string]any `json:"config"`
}

// patchConnection changes a connection. Workers and pollers read connections on every use
// (pollers rebuild when updated_at changes), so the change applies to the next action.
func (s *Server) patchConnection(w http.ResponseWriter, r *http.Request) error {
	var p connectionPatch
	if err := decode(r, &p); err != nil {
		return err
	}
	doc, ver, err := mutate(r, s.st.Connections, r.PathValue("id"), func(d *domain.Connection) error {
		// A secret scoped to connection:<id> trusts this connection's endpoint as it was when
		// the secret was scoped. Changing where or how it connects would hand the secret to
		// the new endpoint, so it is refused while such secrets exist; re-scoping a secret
		// means storing its value again, which only someone who knows it can do.
		// Only settings known to leave the endpoint alone (security.ConnectionReachChanged)
		// may change; anything else might redirect the connection.
		if p.Config != nil && security.ConnectionReachChanged(d.Config, *p.Config) {
			bound, err := s.secretsScopedTo(r.Context(), "connection:"+d.ID)
			if err != nil {
				return err
			}
			if len(bound) > 0 {
				// name the secrets only to callers who may list secret names
				which := fmt.Sprintf("%d secrets", len(bound))
				if principalFrom(r).Can("secrets:read_metadata") {
					which = "secrets " + strings.Join(bound, ", ")
				}
				return conflict("connection-secrets-bound", fmt.Sprintf(
					"%s are scoped to this connection (connection:%s), so only settings that cannot move it to another "+
						"endpoint (names, limits, blocklist policy) may change while they exist; endpoint, path, tenant, TLS, "+
						"CA and proxy settings would hand them to the new endpoint. Delete those secrets (or store them again "+
						"under another scope), change the connection, then store them again",
					which, d.ID))
			}
		}
		if p.Name != nil {
			d.Name = *p.Name
		}
		if p.AuthType != nil {
			d.AuthType = *p.AuthType
		}
		if p.SecretRefs != nil {
			d.SecretRefs = *p.SecretRefs
		}
		if p.Config != nil {
			d.Config = *p.Config
		}
		var v verr
		checkConnection(&v, d.Name, d.AuthType, d.SecretRefs)
		return v.err()
	})
	if err != nil {
		return err
	}
	// re-read: the store stamps updated_at on its own copy
	if stored, sv, gerr := s.st.Connections.Get(r.Context(), doc.ID); gerr == nil {
		doc, ver = stored, sv
	}
	return writeResource(w, http.StatusOK, doc, ver)
}

// secretsScopedTo names the stored secrets whose scope lists entry (compared the way
// security.ScopeAllows compares it).
func (s *Server) secretsScopedTo(ctx context.Context, entry string) ([]string, error) {
	var names []string
	q := store.ListQuery{Sort: "name", Limit: 200}
	for {
		page, err := s.st.Secrets.List(ctx, q)
		if err != nil {
			return nil, err
		}
		for _, sec := range page.Items {
			if strings.TrimSpace(sec.Scope) != "" && security.ScopeAllows(sec.Scope, entry) {
				names = append(names, sec.Name)
			}
		}
		if page.NextCursor == "" || len(page.Items) == 0 {
			return names, nil
		}
		q.After = page.NextCursor
	}
}

func (s *Server) listConnections(w http.ResponseWriter, r *http.Request) error {
	q, v, err := listQuery(r, sortSpec{
		fields:      map[string]string{"created_at": "created_at", "name": "name"},
		defaultName: "created_at", defaultDesc: true,
	}, "connector_id")
	if err != nil {
		return err
	}
	term(&q, v, "connector_id", "connector_id")
	page, err := s.st.Connections.List(r.Context(), q)
	if err != nil {
		return err
	}
	return writePage(w, page)
}

func (s *Server) getConnection(w http.ResponseWriter, r *http.Request) error {
	return getOne(w, r, s.st.Connections)
}

func (s *Server) deleteConnection(w http.ResponseWriter, r *http.Request) error {
	if err := s.st.Connections.Delete(r.Context(), r.PathValue("id")); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}
