//go:build go1.27

package jsontext_test

import (
	"bytes"
	"encoding/json/jsontext"
	"errors"
	"math"
	"slices"
	"strings"
	"testing"
)

func TestValueFormattingAndValidation(t *testing.T) {
	v := jsontext.Value(` { "b" : 2, "a" : [1, 2.50] } `)
	if !v.IsValid() {
		t.Fatal("Value is not valid JSON")
	}
	if k := v.Kind(); k != '{' || k.String() == "" {
		t.Fatalf("Value.Kind() = %v (%q), want '{'", k, k.String())
	}
	cloned := v.Clone()
	if err := v.Compact(); err != nil {
		t.Fatal(err)
	}
	if got, want := v.String(), `{"b":2,"a":[1,2.50]}`; got != want {
		t.Fatalf("Compact = %q, want %q", got, want)
	}
	if err := cloned.Canonicalize(); err != nil {
		t.Fatalf("Canonicalize: %v", err)
	}
	if got, want := cloned.String(), `{"a":[1,2.5],"b":2}`; got != want {
		t.Fatalf("Canonicalize = %q, want %q", got, want)
	}
	if err := cloned.Indent(jsontext.WithIndent("  ")); err != nil {
		t.Fatalf("Indent: %v", err)
	}
	if !strings.Contains(cloned.String(), "\n  \"a\"") {
		t.Fatalf("Indent output unexpected: %q", cloned.String())
	}
	if err := cloned.Format(jsontext.SpaceAfterColon(true)); err != nil {
		t.Fatalf("Format: %v", err)
	}

	raw, err := cloned.MarshalJSON()
	if err != nil {
		t.Fatalf("MarshalJSON: %v", err)
	}
	var roundtrip jsontext.Value
	if err := roundtrip.UnmarshalJSON(raw); err != nil {
		t.Fatalf("UnmarshalJSON: %v", err)
	}
	if !roundtrip.IsValid() {
		t.Fatal("roundtrip Value invalid")
	}
	if jsontext.Value(`{"x":}`).IsValid() {
		t.Fatal("invalid Value reported valid")
	}
}

func TestAppendAndPointerHelpers(t *testing.T) {
	q, err := jsontext.AppendQuote(nil, "hi\n")
	if err != nil || string(q) != `"hi\n"` {
		t.Fatalf("AppendQuote = %q, %v", q, err)
	}
	uq, err := jsontext.AppendUnquote(nil, q)
	if err != nil || string(uq) != "hi\n" {
		t.Fatalf("AppendUnquote = %q, %v", uq, err)
	}
	fnum := jsontext.AppendFloat(nil, 1.5, 64)
	if string(fnum) != "1.5" {
		t.Fatalf("AppendFloat = %q, want 1.5", fnum)
	}
	if math.IsNaN(1.0) {
		t.Fatal("math.IsNaN(1.0) = true")
	}
	formatted, err := jsontext.AppendFormat(nil, `{"k": 1}`, jsontext.Multiline(false))
	if err != nil || string(formatted) != `{"k":1}` {
		t.Fatalf("AppendFormat = %q, %v", formatted, err)
	}

	ptr := jsontext.Pointer("/a/0").AppendToken("b/c")
	if !ptr.IsValid() {
		t.Fatalf("Pointer %q should be valid", ptr)
	}
	if ptr.LastToken() != "b/c" {
		t.Fatalf("LastToken = %q, want b/c", ptr.LastToken())
	}
	parent := ptr.Parent()
	if !parent.Contains(ptr) || parent != "/a/0" {
		t.Fatalf("Parent = %q, Contains = %v", parent, parent.Contains(ptr))
	}
	toks := slices.Collect(ptr.Tokens())
	if !slices.Equal(toks, []string{"a", "0", "b/c"}) {
		t.Fatalf("Tokens = %v", toks)
	}
}

func TestEncoderDecoderTokensAndErrors(t *testing.T) {
	var buf bytes.Buffer
	var opts jsontext.Options = jsontext.SpaceAfterColon(true)
	enc := jsontext.NewEncoder(&buf, opts)
	if enc.Options() == nil {
		t.Fatal("Encoder.Options() returned nil")
	}
	if err := enc.WriteToken(jsontext.BeginObject); err != nil {
		t.Fatal(err)
	}
	if enc.StackDepth() < 1 {
		t.Fatalf("Encoder.StackDepth = %d, want >= 1", enc.StackDepth())
	}
	if k, _ := enc.StackIndex(enc.StackDepth()); k != '{' {
		t.Fatalf("Encoder.StackIndex(depth) = %v, want '{'", k)
	}
	if err := enc.WriteToken(jsontext.String("ok")); err != nil {
		t.Fatal(err)
	}
	if err := enc.WriteToken(jsontext.Bool(true)); err != nil {
		t.Fatal(err)
	}
	if err := enc.WriteToken(jsontext.String("arr")); err != nil {
		t.Fatal(err)
	}
	if err := enc.WriteToken(jsontext.BeginArray); err != nil {
		t.Fatal(err)
	}
	if err := enc.WriteToken(jsontext.Int(-7)); err != nil {
		t.Fatal(err)
	}
	if err := enc.WriteToken(jsontext.Uint(9)); err != nil {
		t.Fatal(err)
	}
	if err := enc.WriteToken(jsontext.Float(3.5)); err != nil {
		t.Fatal(err)
	}
	if err := enc.WriteToken(jsontext.Float32(1.25)); err != nil {
		t.Fatal(err)
	}
	if enc.StackPointer() != "/arr/3" {
		t.Fatalf("Encoder.StackPointer = %q, want /arr/3", enc.StackPointer())
	}
	if err := enc.WriteToken(jsontext.EndArray); err != nil {
		t.Fatal(err)
	}
	if err := enc.WriteToken(jsontext.EndObject); err != nil {
		t.Fatal(err)
	}
	if enc.OutputOffset() <= 0 || len(enc.AvailableBuffer()) != 0 {
		t.Fatalf("OutputOffset=%d AvailableBuffer=%d", enc.OutputOffset(), len(enc.AvailableBuffer()))
	}

	var resetBuf bytes.Buffer
	enc.Reset(&resetBuf)
	if err := enc.WriteValue(jsontext.Value(`{"n":1}`)); err != nil {
		t.Fatal(err)
	}
	vDec := jsontext.NewDecoder(&resetBuf)
	gotV, err := vDec.ReadValue()
	if err != nil || gotV.String() != `{"n":1}` {
		t.Fatalf("Decoder.ReadValue = %q, %v", gotV, err)
	}

	dec := jsontext.NewDecoder(bytes.NewReader(buf.Bytes()), opts)
	if dec.Options() == nil {
		t.Fatal("Decoder.Options() returned nil")
	}
	if dec.PeekKind() != '{' {
		t.Fatalf("PeekKind = %v, want '{'", dec.PeekKind())
	}
	tok, err := dec.ReadToken()
	if err != nil || tok.Clone().Kind() != '{' {
		t.Fatalf("ReadToken '{' = %v, %v", tok, err)
	}
	if dec.StackDepth() != 1 || dec.InputOffset() <= 0 {
		t.Fatalf("StackDepth=%d InputOffset=%d", dec.StackDepth(), dec.InputOffset())
	}
	if k, _ := dec.StackIndex(dec.StackDepth()); k != '{' {
		t.Fatalf("Decoder.StackIndex(depth) = %v", k)
	}
	keyTok, err := dec.ReadToken()
	if err != nil || keyTok.String() != "ok" {
		t.Fatalf("ReadToken key = %v, %v", keyTok, err)
	}
	boolTok, err := dec.ReadToken()
	if err != nil || !boolTok.Bool() {
		t.Fatalf("ReadToken bool = %v, %v", boolTok, err)
	}
	arrKey, err := dec.ReadToken()
	if err != nil || arrKey.String() != "arr" {
		t.Fatalf("ReadToken arr key = %v, %v", arrKey, err)
	}
	if err := dec.SkipValue(); err != nil {
		t.Fatalf("SkipValue: %v", err)
	}
	if _, err := dec.ReadToken(); err != nil {
		t.Fatalf("ReadToken '}': %v", err)
	}
	if sp := dec.StackPointer(); sp != "" {
		t.Fatalf("Decoder.StackPointer after object close = %q, want empty", sp)
	}
	if ub := strings.TrimSpace(string(dec.UnreadBuffer())); ub != "" {
		t.Fatalf("Decoder.UnreadBuffer trimmed after EOF object = %q, want empty", ub)
	}

	dec.Reset(strings.NewReader(`[-7, 9, 3.5, 1.25]`))
	openArrTok, err := dec.ReadToken()
	if err != nil || openArrTok.Kind() != '[' {
		t.Fatalf("ReadToken '[' = %v, %v", openArrTok, err)
	}
	if sp := dec.StackPointer(); sp != "" {
		t.Fatalf("Decoder.StackPointer inside root array = %q", sp)
	}
	if !strings.Contains(string(dec.UnreadBuffer()), "-7") {
		t.Fatalf("Decoder.UnreadBuffer = %q, expected remaining elements", dec.UnreadBuffer())
	}
	itok, _ := dec.ReadToken()
	if iv, err := itok.Int(); err != nil || iv != -7 {
		t.Fatalf("Token.Int = %d, %v", iv, err)
	}
	utok, _ := dec.ReadToken()
	if uv, err := utok.Uint(); err != nil || uv != 9 {
		t.Fatalf("Token.Uint = %d, %v", uv, err)
	}
	ftok, _ := dec.ReadToken()
	if fv, err := ftok.Float(); err != nil || fv != 3.5 {
		t.Fatalf("Token.Float = %v, %v", fv, err)
	}
	f32tok, _ := dec.ReadToken()
	if f32v, err := f32tok.Float32(); err != nil || f32v != 1.25 {
		t.Fatalf("Token.Float32 = %v, %v", f32v, err)
	}

	dupDec := jsontext.NewDecoder(strings.NewReader(`{"a":1,"a":2}`))
	var gotDup error
	for i := 0; i < 6; i++ {
		if _, err := dupDec.ReadToken(); err != nil {
			gotDup = err
			break
		}
	}
	var synErr *jsontext.SyntacticError
	if !errors.As(gotDup, &synErr) || synErr.Error() == "" || !errors.Is(synErr.Unwrap(), jsontext.ErrDuplicateName) {
		t.Fatalf("expected SyntacticError wrapping ErrDuplicateName, got %v", gotDup)
	}
	if jsontext.ErrNonStringName == nil {
		t.Fatal("ErrNonStringName is nil")
	}
	var unusedToken jsontext.Token
	var unusedKind jsontext.Kind
	_ = unusedToken
	_ = unusedKind
	_ = jsontext.Internal
}
