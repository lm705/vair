package validate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
)

type object = map[string]interface{}

// maxDepth bounds the nesting: decode follows it on the stack, and a message
// of nothing but opening brackets would run the service out of it.
const maxDepth = 64

// plainKey is how sing-box spells every field of its own.
var plainKey = regexp.MustCompile(`^[a-z0-9_]+$`)

// nameMaps are the objects whose keys are not fields but names out of the
// user's settings: HTTP headers and the hosts file of the DNS block. Their
// values are plain strings, so no field can hide in one.
var nameMaps = set("headers", "predefined")

// decode reads a configuration so that it means one thing only.
//
// sing-box matches a field's name in any letter case, folded as Unicode does
// ("Output" and "output" are one field, and so are "rule_set" and the same with
// a long s), and of two equal ones takes the last or merges them. A check that
// looked for "output" in a map saw neither. So a field must be spelled the
// plain way and appear once; anything else is refused rather than understood.
func decode(raw []byte) (object, error) {
	if !json.Valid(raw) {
		return nil, errors.New("config is not a JSON object: invalid JSON")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber() // numbers stay exactly as written
	v, err := decodeValue(d, "", 0)
	if err != nil {
		return nil, err
	}
	doc, ok := v.(object)
	if !ok {
		return nil, errors.New("config is not a JSON object")
	}
	return doc, nil
}

func decodeValue(d *json.Decoder, key string, depth int) (interface{}, error) {
	if depth > maxDepth {
		return nil, fmt.Errorf("config is nested deeper than %d levels", maxDepth)
	}
	t, err := d.Token()
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	switch t {
	case json.Delim('['):
		list := []interface{}{}
		for d.More() {
			v, err := decodeValue(d, key, depth+1)
			if err != nil {
				return nil, err
			}
			list = append(list, v)
		}
		_, err := d.Token()
		return list, err
	case json.Delim('{'):
		names := nameMaps[key]
		o := object{}
		for d.More() {
			t, err := d.Token()
			if err != nil {
				return nil, fmt.Errorf("config: %w", err)
			}
			k, _ := t.(string)
			if !names && !plainKey.MatchString(k) {
				return nil, fmt.Errorf("config: %q is not how a field is spelled", k)
			}
			if _, twice := o[k]; twice {
				return nil, fmt.Errorf("config: %q appears twice in one object", k)
			}
			v, err := decodeValue(d, k, depth+1)
			if err != nil {
				return nil, err
			}
			if names && !plainStrings(v) {
				return nil, fmt.Errorf("config: %s.%s is not a string or a list of them", key, k)
			}
			o[k] = v
		}
		_, err := d.Token()
		return o, err
	}
	return t, nil
}

func plainStrings(v interface{}) bool {
	if l, ok := v.([]interface{}); ok {
		for _, e := range l {
			if _, ok := e.(string); !ok {
				return false
			}
		}
		return true
	}
	_, ok := v.(string)
	return ok
}
