//go:build go1.27

package mldsa_test

import (
	"bytes"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"testing"
)

func TestKeyEncodingAndSignature(t *testing.T) {
	if mldsa.MLDSA44PublicKeySize <= 0 || mldsa.MLDSA44SignatureSize <= 0 ||
		mldsa.MLDSA65PublicKeySize <= mldsa.MLDSA44PublicKeySize ||
		mldsa.MLDSA65SignatureSize <= mldsa.MLDSA44SignatureSize ||
		mldsa.MLDSA87PublicKeySize <= mldsa.MLDSA65PublicKeySize ||
		mldsa.MLDSA87SignatureSize <= mldsa.MLDSA65SignatureSize {
		t.Fatalf("unexpected MLDSA size constants: 44=(%d,%d) 65=(%d,%d) 87=(%d,%d)",
			mldsa.MLDSA44PublicKeySize, mldsa.MLDSA44SignatureSize,
			mldsa.MLDSA65PublicKeySize, mldsa.MLDSA65SignatureSize,
			mldsa.MLDSA87PublicKeySize, mldsa.MLDSA87SignatureSize)
	}

	params := mldsa.MLDSA44()
	if params.PublicKeySize() != mldsa.MLDSA44PublicKeySize ||
		params.SignatureSize() != mldsa.MLDSA44SignatureSize ||
		params.String() == "" {
		t.Fatalf("unexpected params %v: pk=%d sig=%d", params.String(), params.PublicKeySize(), params.SignatureSize())
	}

	seed := make([]byte, mldsa.PrivateKeySize)
	for i := range seed {
		seed[i] = byte(i)
	}
	privateKey, err := mldsa.NewPrivateKey(params, seed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(privateKey.Bytes(), seed) {
		t.Fatalf("PrivateKey.Bytes() mismatch")
	}
	publicKey, err := mldsa.NewPublicKey(params, privateKey.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if !publicKey.Equal(privateKey.Public()) {
		t.Fatal("PublicKey.Equal(PrivateKey.Public()) = false")
	}
	if publicKey.Parameters() != params {
		t.Fatalf("PublicKey.Parameters() = %v, want %v", publicKey.Parameters(), params)
	}

	otherKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	if !privateKey.Equal(privateKey) || privateKey.Equal(otherKey) {
		t.Fatal("PrivateKey.Equal unexpected result")
	}

	var opts mldsa.Options
	if opts.HashFunc() != crypto.Hash(0) {
		t.Fatalf("Options.HashFunc() = %v, want 0", opts.HashFunc())
	}

	message := []byte("llgo mldsa")
	sigRand, err := privateKey.Sign(rand.Reader, message, &opts)
	if err != nil {
		t.Fatalf("PrivateKey.Sign: %v", err)
	}
	if err := mldsa.Verify(publicKey, message, sigRand, &opts); err != nil {
		t.Fatalf("Verify(Sign) failed: %v", err)
	}

	signature, err := privateKey.SignDeterministic(message, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := mldsa.Verify(publicKey, message, signature, nil); err != nil {
		t.Fatalf("Verify failed: %v", err)
	}
	if err := mldsa.Verify(publicKey, []byte("changed"), signature, nil); err == nil {
		t.Fatal("Verify accepted altered message")
	}
}
