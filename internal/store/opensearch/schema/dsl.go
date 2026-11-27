// Package schema defines every OpenSearch index: mappings, settings, retention
// policies. It is the single source of truth that `soar migrate` applies.
package schema

// Props is a set of OpenSearch mapping properties.
type Props map[string]any

func kw() Props      { return Props{"type": "keyword"} }
func text() Props    { return Props{"type": "text"} }
func date() Props    { return Props{"type": "date"} }
func boolean() Props { return Props{"type": "boolean"} }
func integer() Props { return Props{"type": "integer"} }
func long() Props    { return Props{"type": "long"} }
func double() Props  { return Props{"type": "double"} }
func ipAddr() Props  { return Props{"type": "ip"} }
func binary() Props  { return Props{"type": "binary"} }

// textKW is searchable text plus an exact-match keyword sub-field.
func textKW() Props {
	return Props{"type": "text", "fields": Props{"raw": Props{"type": "keyword", "ignore_above": 512}}}
}

// stored is a string kept in _source but never indexed (long CEL, URLs, cursors).
func stored() Props { return Props{"type": "keyword", "index": false, "doc_values": false} }

// blob is an arbitrary JSON object kept in _source and not indexed. Used for
// workflow definitions, execution context and similar documents that are always
// fetched by ID, never searched by inner field.
func blob() Props { return Props{"type": "object", "enabled": false} }

// flat is an arbitrary JSON object whose leaf values are searchable as keywords
// (OpenSearch flat_object, 2.7+). Used for vendor-specific "ext" fields.
func flat() Props { return Props{"type": "flat_object"} }

// obj is a strict inner object.
func obj(p Props) Props { return Props{"type": "object", "dynamic": "strict", "properties": p} }

// nested is a strict nested array of objects (needed when several conditions
// must match the same array element, for example outbox published=false AND age).
func nested(p Props) Props { return Props{"type": "nested", "dynamic": "strict", "properties": p} }

func merge(a, b Props) Props {
	out := Props{}
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}

// common are the fields every document carries (spec section 5).
func common() Props {
	return Props{"id": kw(), "created_at": date(), "updated_at": date(), "schema_version": integer()}
}

// ocsfModelProps are the alert's normalized OCSF objects (domain.Model). Addresses use the
// ip type: the mapping engine only stores valid addresses there.
func ocsfModelProps() Props {
	location := obj(Props{"country": kw(), "region": kw(), "city": kw()})
	endpoint := obj(Props{"ip": ipAddr(), "port": integer(), "hostname": kw(), "mac": kw(), "domain": kw(),
		"name": kw(), "uid": kw(), "location": location})
	user := func() Props {
		return obj(Props{"name": kw(), "uid": kw(), "domain": kw(), "email_addr": kw(), "type": kw()})
	}
	file := func() Props {
		return obj(Props{"name": kw(), "path": kw(), "size": long(),
			"hashes": obj(Props{"algorithm": kw(), "value": kw()})})
	}
	process := obj(Props{"name": kw(), "pid": integer(), "cmd_line": textKW(), "file": file(), "user": user(),
		"parent_process": obj(Props{"name": kw(), "pid": integer(), "cmd_line": textKW(), "file": file()})})
	return Props{
		"activity": obj(Props{"class_uid": integer(), "class_name": kw(), "category_uid": integer(),
			"category_name": kw(), "activity_name": kw(), "status": kw(), "status_id": integer(),
			"status_code": kw(), "status_detail": text(), "logon_type": kw()}),
		"metadata": obj(Props{"product": obj(Props{"name": kw(), "vendor_name": kw(), "version": kw()}),
			"event_code": kw(), "log_name": kw(), "uid": kw(), "original_time": kw()}),
		"finding_info": obj(Props{"uid": kw(), "title": textKW(), "desc": text(), "types": kw(),
			"analytic": obj(Props{"uid": kw(), "name": kw(), "type": kw()}), "src_url": stored()}),
		"src_endpoint": endpoint,
		"dst_endpoint": endpoint,
		"actor":        obj(Props{"user": user(), "process": process, "session": obj(Props{"uid": kw()})}),
		"user":         user(),
		"device": obj(Props{"hostname": kw(), "ip": ipAddr(), "uid": kw(), "name": kw(),
			"os": obj(Props{"name": kw(), "version": kw()}), "type": kw()}),
		"process":         process,
		"file":            file(),
		"url":             obj(Props{"url_string": kw(), "hostname": kw(), "path": kw(), "scheme": kw(), "port": integer()}),
		"email":           obj(Props{"from": kw(), "to": kw(), "cc": kw(), "subject": textKW(), "uid": kw()}),
		"connection_info": obj(Props{"protocol_name": kw(), "direction": kw()}),
		"traffic":         obj(Props{"bytes_in": long(), "bytes_out": long(), "packets_in": long(), "packets_out": long()}),
		"cloud":           obj(Props{"provider": kw(), "region": kw(), "account": obj(Props{"uid": kw(), "name": kw()})}),
		"risk_score":      integer(),
		"risk_level":      kw(),
		"fields":          flat(),
	}
}
