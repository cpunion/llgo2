package llvm_test

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"fmt"
	"hash/crc32"
	"math/big"
	"strings"
	"testing"
)

func TestM19Plan9AsmCryptoAndBigIntCorrectness(t *testing.T) {
	msg := []byte("llgo2-plan9asm-hardware-crypto-verification-payload-0123456789abcdef-XYZ!")
	key := []byte("0123456789abcdef0123456789abcdef")
	nonce := []byte("123456789012")
	aad := []byte("additional-authenticated-data")

	s256 := sha256.Sum256(msg)
	s512 := sha512.Sum512(msg)
	s1 := sha1.Sum(msg)
	m5 := md5.Sum(msg)
	s3 := sha3.Sum256(msg)
	cIEEE := crc32.ChecksumIEEE(msg)
	cCast := crc32.Checksum(msg, crc32.MakeTable(crc32.Castagnoli))

	blk, _ := aes.NewCipher(key)
	var refEnc [16]byte
	blk.Encrypt(refEnc[:], msg[:16])
	gcm, _ := cipher.NewGCM(blk)
	ct := gcm.Seal(nil, nonce, msg, aad)

	// P-256 scalar base mult (exercises crypto/internal/fips140/nistec asm)
	priv, err := ecdh.P256().NewPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pubBytes := priv.PublicKey().Bytes()

	// big.Int Mul (exercises math/big asm)
	a := new(big.Int).SetBytes(key)
	b := new(big.Int).SetBytes(msg[:32])
	prod := new(big.Int).Mul(a, b)

	want := fmt.Sprintf("aes=%x\ngcm_ok=true\nsha256=%x\nsha512=%x\nsha1=%x\nmd5=%x\nsha3=%x\ncrc=%x:%x\ngcm=%x\np256=%x\nbig=%x",
		refEnc, s256, s512, s1, m5, s3, cIEEE, cCast, ct, pubBytes, prod.Bytes())

	src := `package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"hash/crc32"
	"math/big"
)

func main() {
	msg := []byte("llgo2-plan9asm-hardware-crypto-verification-payload-0123456789abcdef-XYZ!")
	key := []byte("0123456789abcdef0123456789abcdef")
	nonce := []byte("123456789012")
	aad := []byte("additional-authenticated-data")

	s256 := sha256.Sum256(msg)
	s512 := sha512.Sum512(msg)
	s1 := sha1.Sum(msg)
	m5 := md5.Sum(msg)
	s3 := sha3.Sum256(msg)
	cIEEE := crc32.ChecksumIEEE(msg)
	cCast := crc32.Checksum(msg, crc32.MakeTable(crc32.Castagnoli))

	blk, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	var encBlk [16]byte
	blk.Encrypt(encBlk[:], msg[:16])
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		panic(err)
	}
	ct := gcm.Seal(nil, nonce, msg, aad)
	pt, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil || string(pt) != string(msg) {
		panic("AES-GCM roundtrip mismatch")
	}

	priv, err := ecdh.P256().NewPrivateKey(key)
	if err != nil {
		panic(err)
	}
	a := new(big.Int).SetBytes(key)
	b := new(big.Int).SetBytes(msg[:32])
	prod := new(big.Int).Mul(a, b)

	fmt.Printf("aes=%s\ngcm_ok=true\nsha256=%s\nsha512=%s\nsha1=%s\nmd5=%s\nsha3=%s\ncrc=%x:%x\ngcm=%s\np256=%s\nbig=%s\n",
		hex.EncodeToString(encBlk[:]),
		hex.EncodeToString(s256[:]),
		hex.EncodeToString(s512[:]),
		hex.EncodeToString(s1[:]),
		hex.EncodeToString(m5[:]),
		hex.EncodeToString(s3[:]),
		cIEEE, cCast,
		hex.EncodeToString(ct),
		hex.EncodeToString(priv.PublicKey().Bytes()),
		hex.EncodeToString(prod.Bytes()))
}
`
	got := buildAndRunModuleWithEnv(t, "m19_plan9asm_crypto", src)
	gotNorm := strings.TrimSpace(strings.ReplaceAll(got, "\r\n", "\n"))
	wantNorm := strings.TrimSpace(strings.ReplaceAll(want, "\r\n", "\n"))
	if gotNorm != wantNorm {
		t.Fatalf("Plan9 asm crypto/big mismatch!\ngot:\n%s\nwant:\n%s", gotNorm, wantNorm)
	}
}
