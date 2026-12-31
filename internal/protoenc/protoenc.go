// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

// Package protoenc serializes rows into the protobuf wire format the Storage
// Write API expects.
//
// The descriptor is derived from the BigQuery table schema rather than
// generated ahead of time, so the exporter writes against the shape the table
// actually has. That is also what makes schema-mismatch detection possible at
// startup instead of at the first append.
package protoenc // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/protoenc"

import (
	"fmt"
	"math"
	"reflect"

	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"cloud.google.com/go/bigquery/storage/managedwriter/adapt"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"
)

type fieldIndex struct {
	byName  map[string]fieldSpec
	byLower map[string]fieldSpec
}

type fieldSpec struct {
	name   string
	fd     protoreflect.FieldDescriptor
	nested *fieldIndex
}

// Encoder serializes rows against one table schema.
type Encoder struct {
	md             protoreflect.MessageDescriptor
	normalized     *descriptorpb.DescriptorProto
	fields         *fieldIndex
	plan           *wireMsgPlan
	kind           canonicalTableKind
	hasIsTruncated bool
}

// New builds an encoder for the given table schema.
func New(ts *storagepb.TableSchema) (*Encoder, error) {
	md, err := adapt.StorageSchemaToProto2Descriptor(ts, "root")
	if err != nil {
		return nil, fmt.Errorf("deriving proto descriptor from table schema: %w", err)
	}
	msgDesc, ok := md.(protoreflect.MessageDescriptor)
	if !ok {
		return nil, fmt.Errorf("derived descriptor is %T, not a message descriptor", md)
	}

	// The stream needs a self-contained descriptor: nested types must be
	// inlined rather than referenced, since the service has no access to our
	// file registry.
	normalized, err := adapt.NormalizeDescriptor(msgDesc)
	if err != nil {
		return nil, fmt.Errorf("normalizing proto descriptor: %w", err)
	}

	fields, err := indexFields(msgDesc)
	if err != nil {
		return nil, err
	}

	kind, hasIsTruncated := detectCanonicalTableKind(ts)
	return &Encoder{
		md:             msgDesc,
		normalized:     normalized,
		fields:         fields,
		plan:           compileWirePlan(msgDesc),
		kind:           kind,
		hasIsTruncated: hasIsTruncated,
	}, nil
}

// asciiLower returns s with ASCII letters A-Z lower-cased and every other byte
// unchanged. BigQuery column matching is ASCII case-insensitive; Unicode
// case folding (strings.ToLower for U+212A Kelvin sign -> "k", or
// strings.EqualFold for U+017F long s -> "s") would fold non-ASCII letters
// onto distinct ASCII column names.
func asciiLower(s string) string {
	for i := 0; i < len(s); i++ {
		if c := s[i]; 'A' <= c && c <= 'Z' {
			b := []byte(s)
			for j := i; j < len(b); j++ {
				if c := b[j]; 'A' <= c && c <= 'Z' {
					b[j] = c + ('a' - 'A')
				}
			}
			return string(b)
		}
	}
	return s
}

// fieldColumnName returns the BigQuery column name for fd, honoring the
// storagepb.E_ColumnName extension that adapt.StorageSchemaToProto2Descriptor
// attaches for flexible column names.
func fieldColumnName(fd protoreflect.FieldDescriptor) string {
	if opts := fd.Options(); opts != nil && proto.HasExtension(opts, storagepb.E_ColumnName) {
		if name, ok := proto.GetExtension(opts, storagepb.E_ColumnName).(string); ok && name != "" {
			return name
		}
	}
	return string(fd.Name())
}

func indexFields(md protoreflect.MessageDescriptor) (*fieldIndex, error) {
	fields := md.Fields()
	idx := &fieldIndex{
		byName:  make(map[string]fieldSpec, fields.Len()),
		byLower: make(map[string]fieldSpec, fields.Len()),
	}
	for i := 0; i < fields.Len(); i++ {
		fd := fields.Get(i)
		name := fieldColumnName(fd)
		lower := asciiLower(name)
		if existing, dup := idx.byLower[lower]; dup {
			return nil, fmt.Errorf("duplicate column %q (case-insensitive conflict with %q)", name, existing.name)
		}
		spec := fieldSpec{name: name, fd: fd}
		if fd.Kind() == protoreflect.MessageKind && !fd.IsMap() {
			nested, err := indexFields(fd.Message())
			if err != nil {
				return nil, fmt.Errorf("column %q: %w", name, err)
			}
			spec.nested = nested
		}
		idx.byName[name] = spec
		idx.byLower[lower] = spec
	}
	return idx, nil
}

// Descriptor returns the normalized descriptor to hand to the write stream.
func (e *Encoder) Descriptor() *descriptorpb.DescriptorProto {
	return e.normalized
}

// Encode serializes one row using the pre-compiled zero-reflection protowire
// plan.
//
// A row that cannot be encoded is a permanent, row-scoped failure: retrying it
// would produce the same result. The caller counts and drops it rather than
// failing the whole batch.
func (e *Encoder) Encode(row transform.Row) ([]byte, error) {
	return encodeRowWithPlan(e.plan, row)
}

func (e *Encoder) encodeDynamicPB(row transform.Row) ([]byte, error) {
	msg := dynamicpb.NewMessage(e.md)
	if err := setFields(msg, e.fields, row); err != nil {
		return nil, err
	}
	b, err := proto.Marshal(msg)
	if err != nil {
		return nil, fmt.Errorf("marshaling row: %w", err)
	}
	return b, nil
}

func setFields(msg *dynamicpb.Message, fields *fieldIndex, row transform.Row) error {
	seen := make(map[protoreflect.FieldNumber]string, len(row))
	for key, val := range row {
		spec, ok := fields.byName[key]
		if !ok {
			spec, ok = fields.byLower[asciiLower(key)]
		}
		if !ok {
			// A column the table does not have. Silently dropping it would
			// hide a schema drift bug, so surface it.
			return fmt.Errorf("column %q is not present in the destination table schema", key)
		}
		fd := spec.fd
		if prev, dup := seen[fd.Number()]; dup {
			first, second := prev, key
			if second < first {
				first, second = second, first
			}
			return fmt.Errorf("duplicate column %q and %q for schema column %q", first, second, spec.name)
		}
		seen[fd.Number()] = key
		name := spec.name
		if fd.IsList() {
			if fd.Kind() != protoreflect.MessageKind {
				if err := setRepeatedScalars(msg, fd, name, val); err != nil {
					return err
				}
				continue
			}
			var nested []transform.Row
			switch v := val.(type) {
			case nil:
				continue
			case []transform.Row:
				nested = v
			case []map[string]any:
				nested = make([]transform.Row, len(v))
				for i, item := range v {
					nested[i] = item
				}
			default:
				return fmt.Errorf("column %q: expected a list of rows, got %T", name, val)
			}
			list := msg.Mutable(fd).List()
			for i, item := range nested {
				elem := dynamicpb.NewMessage(fd.Message())
				if err := setFields(elem, spec.nested, item); err != nil {
					return fmt.Errorf("column %q[%d]: %w", name, i, err)
				}
				list.Append(protoreflect.ValueOfMessage(elem))
			}
			continue
		}
		if fd.Kind() == protoreflect.MessageKind {
			// A singular STRUCT. A nil row leaves the field unset, which
			// BigQuery stores as a NULL STRUCT; an empty one is a present
			// STRUCT whose fields are all NULL.
			var nested transform.Row
			switch v := val.(type) {
			case nil:
				// A NULL STRUCT: nested stays nil.
			case transform.Row:
				nested = v
			case map[string]any:
				nested = v
			default:
				return fmt.Errorf("column %q: expected a row, got %T", name, val)
			}
			if nested == nil {
				continue
			}
			elem := dynamicpb.NewMessage(fd.Message())
			if err := setFields(elem, spec.nested, nested); err != nil {
				return fmt.Errorf("column %q: %w", name, err)
			}
			msg.Set(fd, protoreflect.ValueOfMessage(elem))
			continue
		}
		if val == nil {
			if fd.Cardinality() == protoreflect.Required {
				return fmt.Errorf("column %q: required scalar cannot be nil", name)
			}
			continue
		}
		pv, err := scalar(fd, val)
		if err != nil {
			return fmt.Errorf("column %q: %w", name, err)
		}
		msg.Set(fd, pv)
	}
	return nil
}

func setRepeatedScalars(msg *dynamicpb.Message, fd protoreflect.FieldDescriptor, name string, val any) error {
	if val == nil {
		return nil
	}
	list := msg.Mutable(fd).List()
	appendOne := func(i int, item any) error {
		pv, err := scalar(fd, item)
		if err != nil {
			return fmt.Errorf("column %q[%d]: %w", name, i, err)
		}
		list.Append(pv)
		return nil
	}

	switch s := val.(type) {
	case []any:
		for i, item := range s {
			if err := appendOne(i, item); err != nil {
				return err
			}
		}
		return nil
	case []string:
		for i, item := range s {
			if err := appendOne(i, item); err != nil {
				return err
			}
		}
		return nil
	case []int64:
		for i, item := range s {
			if err := appendOne(i, item); err != nil {
				return err
			}
		}
		return nil
	case []int:
		for i, item := range s {
			if err := appendOne(i, item); err != nil {
				return err
			}
		}
		return nil
	case []int32:
		for i, item := range s {
			if err := appendOne(i, item); err != nil {
				return err
			}
		}
		return nil
	case []float64:
		for i, item := range s {
			if err := appendOne(i, item); err != nil {
				return err
			}
		}
		return nil
	case []bool:
		for i, item := range s {
			if err := appendOne(i, item); err != nil {
				return err
			}
		}
		return nil
	case [][]byte:
		for i, item := range s {
			if err := appendOne(i, item); err != nil {
				return err
			}
		}
		return nil
	default:
		rv := reflect.ValueOf(val)
		if rv.Kind() != reflect.Slice {
			return fmt.Errorf("column %q: expected a slice of %s, got %T", name, fd.Kind(), val)
		}
		for i := 0; i < rv.Len(); i++ {
			if err := appendOne(i, rv.Index(i).Interface()); err != nil {
				return err
			}
		}
		return nil
	}
}

// scalar converts a Go value to the protobuf kind the descriptor declares.
//
// The conversion is driven by the descriptor rather than by the Go type,
// because the descriptor is derived from the real table: if BigQuery says a
// column is INT64, an int64 must go on the wire regardless of how the row was
// built.
func scalar(fd protoreflect.FieldDescriptor, val any) (protoreflect.Value, error) {
	switch fd.Kind() {
	case protoreflect.StringKind:
		s, ok := val.(string)
		if !ok {
			return protoreflect.Value{}, fmt.Errorf("expected string, got %T", val)
		}
		return protoreflect.ValueOfString(s), nil

	case protoreflect.Int64Kind, protoreflect.Sint64Kind, protoreflect.Sfixed64Kind:
		switch v := val.(type) {
		case int64:
			return protoreflect.ValueOfInt64(v), nil
		case int:
			return protoreflect.ValueOfInt64(int64(v)), nil
		default:
			return protoreflect.Value{}, fmt.Errorf("expected int64, got %T", val)
		}

	case protoreflect.Int32Kind, protoreflect.Sint32Kind, protoreflect.Sfixed32Kind:
		switch v := val.(type) {
		case int32:
			return protoreflect.ValueOfInt32(v), nil
		case int64:
			if v < math.MinInt32 || v > math.MaxInt32 {
				return protoreflect.Value{}, fmt.Errorf("int32 overflow: %d out of range [%d, %d]", v, math.MinInt32, math.MaxInt32)
			}
			return protoreflect.ValueOfInt32(int32(v)), nil
		case int:
			if int64(v) < math.MinInt32 || int64(v) > math.MaxInt32 {
				return protoreflect.Value{}, fmt.Errorf("int32 overflow: %d out of range [%d, %d]", v, math.MinInt32, math.MaxInt32)
			}
			return protoreflect.ValueOfInt32(int32(v)), nil
		default:
			return protoreflect.Value{}, fmt.Errorf("expected int32, got %T", val)
		}

	case protoreflect.DoubleKind:
		f, ok := val.(float64)
		if !ok {
			return protoreflect.Value{}, fmt.Errorf("expected float64, got %T", val)
		}
		return protoreflect.ValueOfFloat64(f), nil

	case protoreflect.BoolKind:
		b, ok := val.(bool)
		if !ok {
			return protoreflect.Value{}, fmt.Errorf("expected bool, got %T", val)
		}
		return protoreflect.ValueOfBool(b), nil

	case protoreflect.BytesKind:
		b, ok := val.([]byte)
		if !ok {
			return protoreflect.Value{}, fmt.Errorf("expected []byte, got %T", val)
		}
		return protoreflect.ValueOfBytes(b), nil

	default:
		return protoreflect.Value{}, fmt.Errorf("unsupported field kind %s", fd.Kind())
	}
}

// SchemaMismatch reports incompatibilities between want (the columns the
// exporter writes) and have (the destination table schema).
//
// Extra NULLABLE or REPEATED columns in the destination table are fine: they
// represent additive evolution, and a writer pinned to an older contract simply
// leaves them NULL or empty. Missing columns, incompatible types or modes,
// extra REQUIRED columns (top-level or inside nested STRUCTs), and duplicate
// ASCII case-insensitive columns anywhere in have are reported, because rows
// written against this contract would be rejected by BigQuery or New(have).
func SchemaMismatch(want, have *storagepb.TableSchema) []string {
	return schemaMismatchFields("", want.GetFields(), have.GetFields())
}

func schemaMismatchFields(prefix string, want, have []*storagepb.TableFieldSchema) []string {
	byName := make(map[string]*storagepb.TableFieldSchema, len(have))
	var missing []string
	for _, f := range have {
		if f == nil {
			continue
		}
		lower := asciiLower(f.GetName())
		if existing, dup := byName[lower]; dup {
			missing = append(missing, fmt.Sprintf("%s%s (duplicate column, conflicts with %q)", prefix, f.GetName(), existing.GetName()))
			continue
		}
		byName[lower] = f
	}
	wantedNames := make(map[string]struct{}, len(want))
	for _, wf := range want {
		if wf == nil {
			continue
		}
		lowerName := asciiLower(wf.GetName())
		wantedNames[lowerName] = struct{}{}
		col := prefix + wf.GetName()
		hf, ok := byName[lowerName]
		if !ok {
			missing = append(missing, col)
			continue
		}
		if wf.GetType() != storagepb.TableFieldSchema_TYPE_UNSPECIFIED &&
			hf.GetType() != storagepb.TableFieldSchema_TYPE_UNSPECIFIED &&
			wf.GetType() != hf.GetType() {
			missing = append(missing, fmt.Sprintf("%s (type %s, want %s)", col, hf.GetType(), wf.GetType()))
			continue
		}
		wantMode := wf.GetMode()
		if wantMode == storagepb.TableFieldSchema_MODE_UNSPECIFIED {
			wantMode = storagepb.TableFieldSchema_NULLABLE
		}
		haveMode := hf.GetMode()
		if haveMode == storagepb.TableFieldSchema_MODE_UNSPECIFIED {
			haveMode = storagepb.TableFieldSchema_NULLABLE
		}
		if (haveMode == storagepb.TableFieldSchema_REPEATED) != (wantMode == storagepb.TableFieldSchema_REPEATED) ||
			(haveMode == storagepb.TableFieldSchema_REQUIRED && wantMode == storagepb.TableFieldSchema_NULLABLE) {
			missing = append(missing, fmt.Sprintf("%s (mode %s, want %s)", col, haveMode, wantMode))
			continue
		}
		if len(wf.GetFields()) > 0 || len(hf.GetFields()) > 0 {
			missing = append(missing, schemaMismatchFields(col+".", wf.GetFields(), hf.GetFields())...)
		}
	}
	for _, hf := range have {
		if hf == nil {
			continue
		}
		if _, ok := wantedNames[asciiLower(hf.GetName())]; ok {
			continue
		}
		if hf.GetMode() == storagepb.TableFieldSchema_REQUIRED {
			missing = append(missing, fmt.Sprintf("%s%s (extra REQUIRED column)", prefix, hf.GetName()))
		}
		if len(hf.GetFields()) > 0 {
			missing = append(missing, schemaDuplicateFields(prefix+hf.GetName()+".", hf.GetFields())...)
		}
	}
	return missing
}

func schemaDuplicateFields(prefix string, fields []*storagepb.TableFieldSchema) []string {
	seen := make(map[string]string, len(fields))
	var dups []string
	for _, f := range fields {
		if f == nil {
			continue
		}
		lower := asciiLower(f.GetName())
		if existing, dup := seen[lower]; dup {
			dups = append(dups, fmt.Sprintf("%s%s (duplicate column, conflicts with %q)", prefix, f.GetName(), existing))
		} else {
			seen[lower] = f.GetName()
		}
		if len(f.GetFields()) > 0 {
			dups = append(dups, schemaDuplicateFields(prefix+f.GetName()+".", f.GetFields())...)
		}
	}
	return dups
}

// ProtoDescriptorFor is a convenience for callers that only need the
// descriptor, e.g. to configure a stream.
func ProtoDescriptorFor(ts *storagepb.TableSchema) (*descriptorpb.DescriptorProto, error) {
	e, err := New(ts)
	if err != nil {
		return nil, err
	}
	return e.Descriptor(), nil
}

var _ = protodesc.ToFileDescriptorProto
