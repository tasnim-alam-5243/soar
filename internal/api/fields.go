package api

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/yourorg/soar/internal/domain"
	"github.com/yourorg/soar/internal/ingest/mapping"
	"github.com/yourorg/soar/internal/store"
)

var customFieldNameRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

type customFieldIn struct {
	Name        string `json:"name"`
	Type        string `json:"type"`
	Label       string `json:"label"`
	Description string `json:"description"`
}

// createCustomField registers alert.fields.<name> so mappings may set it.
func (s *Server) createCustomField(w http.ResponseWriter, r *http.Request) error {
	return createResource(s, w, r, s.st.CustomFields, "/custom-fields", func() (domain.CustomField, string, error) {
		var in customFieldIn
		if err := decode(r, &in); err != nil {
			return domain.CustomField{}, "", err
		}
		var v verr
		if !customFieldNameRe.MatchString(in.Name) {
			v.add("name", "lower case letters, digits and _, starting with a letter (max 63)")
		}
		v.oneOf("type", in.Type, domain.CustomFieldTypes...)
		v.maxLen("label", in.Label, 100)
		v.maxLen("description", in.Description, 1000)
		if err := v.err(); err != nil {
			return domain.CustomField{}, "", err
		}
		doc := domain.CustomField{Meta: domain.NewMeta("cfd"), Name: in.Name, Type: in.Type, Label: in.Label,
			Description: in.Description, CreatedBy: s.actor(r)}
		doc.ID = domain.DeterministicID("cfd", in.Name) // one definition per name
		return doc, doc.ID, nil
	})
}

func (s *Server) listCustomFields(w http.ResponseWriter, r *http.Request) error {
	q, _, err := listQuery(r, sortSpec{fields: map[string]string{"name": "name", "created_at": "created_at"}, defaultName: "name"})
	if err != nil {
		return err
	}
	page, err := s.st.CustomFields.List(r.Context(), q)
	if err != nil {
		return err
	}
	return writePage(w, page)
}

func (s *Server) deleteCustomField(w http.ResponseWriter, r *http.Request) error {
	if err := s.st.CustomFields.Delete(r.Context(), domain.DeterministicID("cfd", r.PathValue("name"))); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// customFieldNames lists the registered custom fields.
func (s *Server) customFieldNames(ctx context.Context) ([]string, error) {
	var names []string
	q := store.ListQuery{Sort: "name", Limit: 200}
	for {
		page, err := s.st.CustomFields.List(ctx, q)
		if err != nil {
			return nil, err
		}
		for _, f := range page.Items {
			names = append(names, f.Name)
		}
		if page.NextCursor == "" || len(page.Items) == 0 {
			return names, nil
		}
		q.After = page.NextCursor
	}
}

// checkCustomFields refuses a mapping that sets a custom field nobody registered, so a
// typo cannot silently create a new field.
func (s *Server) checkCustomFields(ctx context.Context, c *mapping.Compiled) error {
	used := c.CustomFields()
	if len(used) == 0 {
		return nil
	}
	have, err := s.customFieldNames(ctx)
	if err != nil {
		return err
	}
	var missing []string
	for _, u := range used {
		if !slices.Contains(have, u) {
			missing = append(missing, u)
		}
	}
	if len(missing) > 0 {
		return unprocessable([]FieldError{{Path: "definition", Message: fmt.Sprintf(
			"custom fields %s are not registered: create them first (POST /custom-fields)", strings.Join(missing, ", "))}})
	}
	return nil
}

type modelOut struct {
	Paths     []mapping.ModelPath  `json:"paths"`
	Classes   []ocsfClassOut       `json:"classes"`
	Statuses  []string             `json:"statuses"`
	Roles     []string             `json:"roles"`
	Custom    []domain.CustomField `json:"custom_fields"`
	Helpers   []string             `json:"helpers"`
	Variables []string             `json:"variables"`
	ObsTypes  []string             `json:"observable_types"`
}

type ocsfClassOut struct {
	UID          int    `json:"uid"`
	Name         string `json:"name"`
	CategoryUID  int    `json:"category_uid"`
	CategoryName string `json:"category_name"`
}

// mappingModel describes what a mapping can set: model paths, OCSF classes, custom fields.
func (s *Server) mappingModel(w http.ResponseWriter, r *http.Request) error {
	out := modelOut{
		Paths:    mapping.ModelPaths(),
		Statuses: []string{"Success", "Failure", "Unknown", "Other"},
		Roles:    []string{"source", "target", "device", ""},
		Helpers: []string{"coalesce", "get_path", "severity_map", "level_map", "parse_time", "lower", "regex_extract",
			"extract_ips", "extract_urls", "extract_emails", "extract_domains", "extract_hashes", "is_empty_hash",
			"clean_ip", "kv", "split", "join", "to_int", "first", "lookup", "as_list", "parse_json", "in_list"},
		Variables: mapping.Vars,
		ObsTypes:  []string{"ip", "domain", "url", "hash", "email", "host", "user", "file_path"},
	}
	for _, c := range domain.OCSFClasses {
		out.Classes = append(out.Classes, ocsfClassOut{c.UID, c.Name, c.CategoryUID, c.CategoryName})
	}
	page, err := s.st.CustomFields.List(r.Context(), store.ListQuery{Sort: "name", Limit: 200})
	if err != nil {
		return err
	}
	out.Custom = page.Items
	return writeJSON(w, http.StatusOK, out)
}
