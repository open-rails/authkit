package httpapi

import (
	"encoding"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"time"
)

// The wire model: how a Go type the handlers marshal appears in JSON. The
// contract generator renders it as OpenAPI and TypeScript.

const module = "github.com/open-rails/authkit"

// WireKind is a Go type's JSON form.
type WireKind int

const (
	WireString WireKind = iota
	WireInteger
	WireNumber
	WireBoolean
	WireTime  // RFC 3339 in UTC
	WireBytes // base64
	WireAny   // arbitrary JSON
	WireOpaque
	WireArray
	WireMap
	WireNullable
	WireObject // a named AuthKit struct
	WirePage   // iam.ListPage[T]
)

var (
	timeType          = reflect.TypeFor[time.Time]()
	rawMessageType    = reflect.TypeFor[json.RawMessage]()
	textMarshalerType = reflect.TypeFor[encoding.TextMarshaler]()
)

// KindOf is t's JSON form. External structs are opaque.
func KindOf(t reflect.Type) WireKind {
	switch {
	case t == timeType:
		return WireTime
	case t == rawMessageType:
		return WireAny
	case IsPage(t):
		return WirePage
	case t.Kind() == reflect.Pointer:
		return WireNullable
	case t.Implements(textMarshalerType):
		return WireString
	}
	switch t.Kind() {
	case reflect.String:
		return WireString
	case reflect.Bool:
		return WireBoolean
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return WireInteger
	case reflect.Float32, reflect.Float64:
		return WireNumber
	case reflect.Slice, reflect.Array:
		if t.Elem().Kind() == reflect.Uint8 {
			return WireBytes
		}
		return WireArray
	case reflect.Map:
		return WireMap
	case reflect.Interface:
		return WireAny
	case reflect.Struct:
		if !strings.HasPrefix(t.PkgPath(), module) {
			return WireOpaque
		}
		return WireObject
	}
	panic(fmt.Sprintf("httpapi: no wire form for %s", t))
}

// IsPage reports whether t is iam.ListPage[T].
func IsPage(t reflect.Type) bool {
	return t.Kind() == reflect.Struct && t.PkgPath() == module+"/iam" && strings.HasPrefix(t.Name(), "ListPage[")
}

// PageItem is T of iam.ListPage[T].
func PageItem(t reflect.Type) reflect.Type { return t.Field(0).Type.Elem() }

// WireField is one JSON member of an object.
type WireField struct {
	Name string
	Type reflect.Type
	// Optional marks an omitempty member, absent when zero: only protocol
	// documents (JWKS) have them.
	Optional bool
	// Tag is the field's full json tag.
	Tag string
}

// Fields lists t's JSON members; embedded structs contribute theirs.
func Fields(t reflect.Type) []WireField {
	var out []WireField
	for i := range t.NumField() {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		tag := f.Tag.Get("json")
		name, opts, _ := strings.Cut(tag, ",")
		if name == "-" {
			continue
		}
		if f.Anonymous && name == "" && f.Type.Kind() == reflect.Struct {
			out = append(out, Fields(f.Type)...)
			continue
		}
		if name == "" {
			name = f.Name
		}
		out = append(out, WireField{Name: name, Type: f.Type, Tag: tag, Optional: strings.Contains(","+opts+",", ",omitempty,")})
	}
	return out
}
