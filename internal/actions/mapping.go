package actions

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/yourorg/soar/internal/domain"
	"github.com/yourorg/soar/internal/expr"
	"github.com/yourorg/soar/internal/ingest/mapping"
	"github.com/yourorg/soar/internal/store"
)

// mappingRender renders an outbound mapping (kind: outbound) against an object, usually
// the alert: a workflow builds a connector's payload (IRIS, ticketing, SIEM write-back)
// from the normalized model instead of from vendor fields.
func mappingRender(st *store.Store) Action {
	var cache sync.Map // name@version -> *mapping.Compiled (versions are immutable)
	compiled := func(ctx context.Context, ref string) (*mapping.Compiled, error) {
		if c, ok := cache.Load(ref); ok {
			return c.(*mapping.Compiled), nil
		}
		i := strings.LastIndex(ref, "@")
		var ver int
		if i <= 0 {
			return nil, Errf("invalid_params", false, "mapping must be name@version")
		}
		if _, err := fmt.Sscanf(ref[i+1:], "%d", &ver); err != nil || ver < 1 {
			return nil, Errf("invalid_params", false, "mapping must be name@version")
		}
		get := func(name string, v int) (domain.Mapping, error) {
			m, _, err := st.Mappings.Get(ctx, domain.DeterministicID("map", name, v))
			return m, err
		}
		md, err := get(ref[:i], ver)
		if errors.Is(err, store.ErrNotFound) {
			return nil, Errf("not_found", false, "mapping %s does not exist", ref)
		} else if err != nil {
			return nil, Errf("internal", true, "load mapping %s: %v", ref, err)
		}
		eng, err := expr.New(nil, mapping.Vars...)
		if err != nil {
			return nil, err
		}
		c, err := mapping.Compile(eng, md.Name, md.Version, md.Definition)
		if err == nil {
			err = c.Resolve(get)
		}
		if err != nil {
			return nil, Errf("invalid_mapping", false, "%v", err)
		}
		if c.Kind != "outbound" {
			return nil, Errf("invalid_params", false, "mapping %s is kind %s; mapping.render needs kind outbound", ref, c.Kind)
		}
		cache.Store(ref, c)
		return c, nil
	}
	return Func{
		M: Manifest{
			ID: "mapping.render", Version: 1, Title: "Render outbound mapping",
			Description: "Render an outbound mapping (kind: outbound) against an object, usually the alert, to build another system's payload from the normalized model.",
			SideEffect:  "read", Risk: "low", SupportsDryRun: true, Class: ClassBuiltin,
			ParamsSchema: obj(map[string]any{"mapping": strMax(200), "input": map[string]any{"type": "object"}}, "mapping", "input"),
			OutputSchema: obj(map[string]any{"rendered": map[string]any{}}),
		},
		Fn: func(ctx context.Context, in Input) (any, error) {
			ref, _ := in.Params["mapping"].(string)
			input, _ := in.Params["input"].(map[string]any)
			c, err := compiled(ctx, ref)
			if err != nil {
				return nil, err
			}
			out, err := c.Render(input)
			if err != nil {
				return nil, Errf("render_failed", false, "%v", err)
			}
			return map[string]any{"rendered": out}, nil
		},
	}
}
