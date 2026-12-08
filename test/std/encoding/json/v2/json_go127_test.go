//go:build go1.27

package json_test

import (
	"bytes"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"strings"
	"testing"
)

type jsonV2Person struct {
	Name string `json:"name"`
	Age  int    `json:"age"`
}

type customMarshalerVal struct {
	N int
}

func (c customMarshalerVal) MarshalJSON() ([]byte, error) {
	return []byte(fmt.Sprintf("%d", c.N)), nil
}

func (c *customMarshalerVal) UnmarshalJSON(b []byte) error {
	var n int
	if _, err := fmt.Sscanf(string(b), "%d", &n); err != nil {
		return err
	}
	c.N = n
	return nil
}

type customToFromVal struct {
	Tag string
}

func (c customToFromVal) MarshalJSONTo(enc *jsontext.Encoder) error {
	return enc.WriteToken(jsontext.String(c.Tag))
}

func (c *customToFromVal) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	tok, err := dec.ReadToken()
	if err != nil {
		return err
	}
	c.Tag = tok.String()
	return nil
}

var (
	_ json.Marshaler       = customMarshalerVal{}
	_ json.Unmarshaler     = (*customMarshalerVal)(nil)
	_ json.MarshalerTo     = customToFromVal{}
	_ json.UnmarshalerFrom = (*customToFromVal)(nil)
)

func TestMarshalAndUnmarshal(t *testing.T) {
	want := jsonV2Person{Name: "Ada", Age: 37}
	var opts json.Options = json.Deterministic(true)
	if v, ok := json.GetOption(opts, json.Deterministic); !ok || !v {
		t.Fatalf("GetOption(Deterministic) = (%v, %v)", v, ok)
	}

	data, err := json.Marshal(want, opts)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(data); got != `{"name":"Ada","age":37}` {
		t.Fatalf("Marshal = %q", got)
	}
	var got jsonV2Person
	if err := json.Unmarshal(data, &got); err != nil || got != want {
		t.Fatalf("Unmarshal = %#v, %v; want %#v, nil", got, err, want)
	}
	if err := json.Unmarshal([]byte(`{"name":}`), &got); err == nil {
		t.Fatal("Unmarshal accepted invalid JSON")
	}

	var buf bytes.Buffer
	if err := json.MarshalWrite(&buf, want); err != nil {
		t.Fatalf("MarshalWrite: %v", err)
	}
	var gotRead jsonV2Person
	if err := json.UnmarshalRead(strings.NewReader(buf.String()), &gotRead); err != nil || gotRead != want {
		t.Fatalf("UnmarshalRead = %#v, %v", gotRead, err)
	}

	buf.Reset()
	enc := jsontext.NewEncoder(&buf)
	if err := json.MarshalEncode(enc, want); err != nil {
		t.Fatalf("MarshalEncode: %v", err)
	}
	dec := jsontext.NewDecoder(&buf)
	var gotDec jsonV2Person
	if err := json.UnmarshalDecode(dec, &gotDec); err != nil || gotDec != want {
		t.Fatalf("UnmarshalDecode = %#v, %v", gotDec, err)
	}
}

func TestCustomMarshalersAndErrors(t *testing.T) {
	var ms *json.Marshalers = json.MarshalFunc(func(v customMarshalerVal) ([]byte, error) {
		return []byte(fmt.Sprintf("%d", v.N*2)), nil
	})
	var us *json.Unmarshalers = json.UnmarshalFunc(func(b []byte, v *customMarshalerVal) error {
		var n int
		if _, err := fmt.Sscanf(string(b), "%d", &n); err != nil {
			return err
		}
		v.N = n / 2
		return nil
	})
	out, err := json.Marshal(customMarshalerVal{N: 7}, json.WithMarshalers(ms))
	if err != nil || string(out) != "14" {
		t.Fatalf("MarshalFunc = %q, %v", out, err)
	}
	var mv customMarshalerVal
	if err := json.Unmarshal(out, &mv, json.WithUnmarshalers(us)); err != nil || mv.N != 7 {
		t.Fatalf("UnmarshalFunc = %+v, %v", mv, err)
	}

	tv := customToFromVal{Tag: "llgo"}
	b, err := json.Marshal(tv)
	if err != nil || string(b) != `"llgo"` {
		t.Fatalf("MarshalJSONTo = %q, %v", b, err)
	}
	var tvOut customToFromVal
	if err := json.Unmarshal(b, &tvOut); err != nil || tvOut != tv {
		t.Fatalf("UnmarshalJSONFrom = %+v, %v", tvOut, err)
	}
}

func TestRejectUnknownMembers(t *testing.T) {
	var got jsonV2Person
	err := json.Unmarshal([]byte(`{"name":"Ada","extra":true}`), &got, json.RejectUnknownMembers(true))
	if err == nil {
		t.Fatal("RejectUnknownMembers accepted unknown field")
	}
	var sem *json.SemanticError
	if !errors.As(err, &sem) || sem.Error() == "" || !errors.Is(sem.Unwrap(), json.ErrUnknownName) {
		t.Fatalf("expected SemanticError wrapping ErrUnknownName, got %v", err)
	}
}
