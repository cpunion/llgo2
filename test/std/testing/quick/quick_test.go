package quick_test

import (
	"math/rand"
	"reflect"
	"testing"
	"testing/quick"
)

type evenInt int

func (evenInt) Generate(r *rand.Rand, _ int) reflect.Value {
	return reflect.ValueOf(evenInt(r.Intn(100) * 2))
}

var _ quick.Generator = evenInt(0)

func TestCheckSymbolsAndConfig(t *testing.T) {
	cfg := &quick.Config{
		MaxCount:      20,
		MaxCountScale: 1.0,
		Rand:          rand.New(rand.NewSource(1)),
	}
	if err := quick.Check(func(x int32) bool {
		return int64(x)+1 > int64(x)
	}, cfg); err != nil {
		t.Fatalf("quick.Check unexpected failure: %v", err)
	}
	failErr := quick.Check(func(x int) bool {
		return x != 0 && x*0 != 0
	}, cfg)
	if ce, ok := failErr.(*quick.CheckError); !ok || ce.Error() == "" || len(ce.In) == 0 {
		t.Fatalf("expected *quick.CheckError, got %T (%v)", failErr, failErr)
	}

	if err := quick.CheckEqual(
		func(a, b int16) int32 { return int32(a) + int32(b) },
		func(a, b int16) int32 { return int32(b) + int32(a) },
		cfg,
	); err != nil {
		t.Fatalf("quick.CheckEqual unexpected failure: %v", err)
	}
	eqFailErr := quick.CheckEqual(
		func(a int16) int32 { return int32(a) },
		func(a int16) int32 { return int32(a) + 1 },
		cfg,
	)
	if ce, ok := eqFailErr.(*quick.CheckEqualError); !ok || ce.Error() == "" || len(ce.Out1) == 0 || len(ce.Out2) == 0 {
		t.Fatalf("expected *quick.CheckEqualError, got %T (%v)", eqFailErr, eqFailErr)
	}

	cfgVals := quick.Config{
		MaxCount:      5,
		MaxCountScale: 1.0,
		Rand:          rand.New(rand.NewSource(2)),
		Values: func(args []reflect.Value, _ *rand.Rand) {
			for i := range args {
				args[i] = reflect.ValueOf(0)
			}
		},
	}
	if err := quick.Check(func(x int) bool { return x == 0 }, &cfgVals); err != nil {
		t.Fatalf("quick.Check with Values failed: %v", err)
	}
}

func TestCheckEqualAndError(t *testing.T) {
	ce := &quick.CheckEqualError{CheckError: quick.CheckError{Count: 1, In: []any{1}}, Out1: []any{2}, Out2: []any{3}}
	if len(ce.Out1) == 0 || len(ce.Out2) == 0 {
		t.Fatalf("CheckEqualError outputs should be non-empty")
	}
	if ce.Error() == "" {
		t.Fatalf("CheckEqualError.Error returned empty string")
	}
}

func TestValueAndSetupError(t *testing.T) {
	v, ok := quick.Value(reflect.TypeOf(evenInt(0)), rand.New(rand.NewSource(4)))
	if !ok {
		t.Fatalf("Value returned ok=false")
	}
	if got := int(v.Interface().(evenInt)); got%2 != 0 {
		t.Fatalf("generated evenInt = %d, want even", got)
	}

	se := quick.SetupError("bad setup")
	if se.Error() == "" {
		t.Fatalf("SetupError.Error returned empty string")
	}
}
