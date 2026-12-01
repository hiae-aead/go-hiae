package hiae

import (
	"encoding/hex"
	"testing"
)

// Test vector structure
type testVector struct {
	name        string
	key         string
	nonce       string
	ad          string
	msg         string
	expectedCt  string
	expectedTag string
}

// All 11 test vectors from the HiAE specification
var testVectors = []testVector{
	{
		name:        "Test Vector 1 - Empty plaintext, no AD",
		key:         "4b7a9c3ef8d2165a0b3e5f8c9d4a7b1e2c5f8a9d3b6e4c7f0a1d2e5b8c9f4a7d",
		nonce:       "a5b8c2d9e3f4a7b1c8d5e9f2a3b6c7d8",
		ad:          "",
		msg:         "",
		expectedCt:  "",
		expectedTag: "a25049aa37deea054de461d10ce7840b",
	},
	{
		name:        "Test Vector 2 - Single block plaintext, no AD",
		key:         "2f8e4d7c3b9a5e1f8d2c6b4a9f3e7d5c1b8a6f4e3d2c9b5a8f7e6d4c3b2a1f9e",
		nonce:       "7c3e9f5a1d8b4c6f2e9a5d7b3f8c1e4a",
		ad:          "",
		msg:         "55f00fcc339669aa55f00fcc339669aa",
		expectedCt:  "9f7212a396f6017cc97cee18c8afcea3",
		expectedTag: "ed9e2edc8241c3184fc08972bd8e9952",
	},
	{
		name:        "Test Vector 3 - Empty plaintext with AD",
		key:         "9f3e7d5c4b8a2f1e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f6e",
		nonce:       "3d8c7f2a5b9e4c1f8a6d3b7e5c2f9a4d",
		ad:          "394a5b6c7d8e9fb0c1d2e3f405162738495a6b7c8d9eafc0d1e2f30415263748",
		msg:         "",
		expectedCt:  "",
		expectedTag: "7e19c04f68f5af633bf67529cfb5e5f4",
	},
	{
		name:  "Test Vector 4 - Rate-aligned plaintext (256 bytes)",
		key:   "6c8f2d5a9e3b7f4c1d8a5e9f3c7b2d6a4f8e1c9b5d3a7e2f4c8b6d9a1e5f3c7d",
		nonce: "9a5c7e3f1b8d4a6c2e9f5b7d3a8c1e6f",
		ad:    "",
		msg: "ffffffffffffffffffffffffffffffff" +
			"ffffffffffffffffffffffffffffffff" +
			"ffffffffffffffffffffffffffffffff" +
			"ffffffffffffffffffffffffffffffff" +
			"ffffffffffffffffffffffffffffffff" +
			"ffffffffffffffffffffffffffffffff" +
			"ffffffffffffffffffffffffffffffff" +
			"ffffffffffffffffffffffffffffffff" +
			"ffffffffffffffffffffffffffffffff" +
			"ffffffffffffffffffffffffffffffff" +
			"ffffffffffffffffffffffffffffffff" +
			"ffffffffffffffffffffffffffffffff" +
			"ffffffffffffffffffffffffffffffff" +
			"ffffffffffffffffffffffffffffffff" +
			"ffffffffffffffffffffffffffffffff" +
			"ffffffffffffffffffffffffffffffff",
		expectedCt: "b2dd721280cbe867297633b9d0886e51" +
			"ce9e5e158a4c3fcb31372c53316a6218" +
			"276eeb2236a99e65aa1f875f6b9a56b4" +
			"d26c37ca94fffc5b3eb899392f349768" +
			"d58ddbce262797c9ec4d6e0d899784ed" +
			"6a127a18ad10e052ab8668be7c82e252" +
			"3fc3f355b5d5c64f6cbdb48d734f76f2" +
			"c1bca23816e63f9e9c7733db4bcc7da5" +
			"41e3a92d7af205af6a32bbd9c3ccc688" +
			"a46f6c7d718f2f0694dad96060810275" +
			"a51b618a877b35a41c6841967c625032" +
			"72c1bb33726baefe980361ebd1d0d8e0" +
			"ede60d0243c36c9db160268ad00ca107" +
			"ab0e6c23aadfbcf7716e191cdd80c3cd" +
			"4a099db519a5fddfbfeb8e2fabc0245d" +
			"85048f5511ee32a6ff270af379dc89e8",
		expectedTag: "4f42c3042cba3973153673156309dd69",
	},
	{
		name:  "Test Vector 5 - Rate + 1 byte plaintext",
		key:   "3e9d6c5b4a8f7e2d1c9b8a7f6e5d4c3b2a1f0e9d8c7b6a5f4e3d2c1b0a9f8e7d",
		nonce: "6f2e8a5c9b3d7f1e4a8c5b9d3f7e2a6c",
		ad:    "6778899aabbccddeef00112233445566",
		msg: "cc339669aa55f00fcc339669aa55f00f" +
			"cc339669aa55f00fcc339669aa55f00f" +
			"cc339669aa55f00fcc339669aa55f00f" +
			"cc339669aa55f00fcc339669aa55f00f" +
			"cc339669aa55f00fcc339669aa55f00f" +
			"cc339669aa55f00fcc339669aa55f00f" +
			"cc339669aa55f00fcc339669aa55f00f" +
			"cc339669aa55f00fcc339669aa55f00f" +
			"cc339669aa55f00fcc339669aa55f00f" +
			"cc339669aa55f00fcc339669aa55f00f" +
			"cc339669aa55f00fcc339669aa55f00f" +
			"cc339669aa55f00fcc339669aa55f00f" +
			"cc339669aa55f00fcc339669aa55f00f" +
			"cc339669aa55f00fcc339669aa55f00f" +
			"cc339669aa55f00fcc339669aa55f00f" +
			"cc339669aa55f00fcc339669aa55f00f" +
			"cc",
		expectedCt: "fcc852ecd11637c0ab1382975a7ae513" +
			"75b21e5503e1e379ec1cb6ebc478e4ca" +
			"3cfa2df41cf9a0c2588b4fe2a61e08cf" +
			"65772af342f3874154713bc01517d87e" +
			"229d8cfcd49481687d6d56bc7bd0bf2d" +
			"7838f296337f393865fbac6aaac5685f" +
			"845ab6f0eaeabcc2b72424daf76e7cb8" +
			"4c244311dc57a7dbc5836826d25ccc29" +
			"100ca27e2958bc1dfe8e8cd1de52099a" +
			"2d27cd3e5880698b401b62de1d0d8b83" +
			"b111ce3526eb4d40cea3ed9d5334e46c" +
			"79e8545a0c4e249d03649d2f33410749" +
			"066120166103bb32cf06f46aba4cff3d" +
			"4098f1ea954a6d28bb6eea68f156a92d" +
			"c92ea05a982631a647392b8e051365a4" +
			"467ac5af0c7f382606c58fe772468359" +
			"34",
		expectedTag: "61bac11505dd8bbf55e7fbb7489de7b0",
	},
	{
		name:  "Test Vector 6 - Rate - 1 byte plaintext",
		key:   "8a7f6e5d4c3b2a1f0e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f",
		nonce: "4d8b2f6a9c3e7f5d1b8a4c6e9f3d5b7a",
		ad:    "",
		msg: "00000000000000000000000000000000" +
			"00000000000000000000000000000000" +
			"00000000000000000000000000000000" +
			"00000000000000000000000000000000" +
			"00000000000000000000000000000000" +
			"00000000000000000000000000000000" +
			"00000000000000000000000000000000" +
			"00000000000000000000000000000000" +
			"00000000000000000000000000000000" +
			"00000000000000000000000000000000" +
			"00000000000000000000000000000000" +
			"00000000000000000000000000000000" +
			"00000000000000000000000000000000" +
			"00000000000000000000000000000000" +
			"00000000000000000000000000000000" +
			"000000000000000000000000000000",
		expectedCt: "85415e9c2e243e37abd96eaaac3025d0" +
			"a84d3e0e96babce67c2e5b1239982612" +
			"5460b0a5d796be5652160107fbc81769" +
			"00a22309580d75f926fb230b0db98abc" +
			"88517ce9cfee504e9100cefe1ab38710" +
			"9c4272ccf029a789d73f3e1f1f0248d2" +
			"a42492b22bf7a81a5c47c68550dc51f3" +
			"cdc081859ae3fb86d5f066ff3b77af7d" +
			"33e4e9ec0d17b9a9722ad0fd9a480c53" +
			"6469d125a40277d0a04bace53f1f861b" +
			"b8f6cadcedfc8135150b55e017ec36b7" +
			"59a7407f41e72635158d957586b5edb9" +
			"85901eb0f46d2b949ec57cd0960002d0" +
			"7571fbeb83b5baeaeba3b13214cea2a3" +
			"0c0070975e6e2889205b910dfe898d1b" +
			"912f6d47237be10b1a54662429a1e7",
		expectedTag: "221dd1b69afb4e0c149e0a058e471a4a",
	},
	{
		name:  "Test Vector 7 - Medium plaintext with AD",
		key:   "5d9c3b7a8f2e6d4c1b9a8f7e6d5c4b3a2f1e0d9c8b7a6f5e4d3c2b1a0f9e8d7c",
		nonce: "8c5a7d3f9b1e6c4a2f8d5b9e3c7a1f6d",
		ad:    "95a6b7c8d9eafb0c1d2e3f5061728394a5b6c7d8e9fa0b1c2d3e4f60718293a4b5c6d7e8f90a1b2c3d4e5f708192a3b4c5d6e7f8091a2b3c4d5e6f8091a2b3c4",
		msg: "32e14453e7a776781d4c4e2c3b23bca2" +
			"441ee4213bc3df25021b5106c22c98e8" +
			"a7b310142252c8dcff70a91d55cdc910" +
			"3c1eccd9b5309ef21793a664e0d4b63c" +
			"83530dcd1a6ad0feda6ff19153e9ee62" +
			"0325c1cb979d7b32e54f41da3af1c169" +
			"a24c47c1f6673e115f0cb73e8c507f15" +
			"eedf155261962f2d175c9ba3832f4933" +
			"fb330d28ad6aae787f12788706f45c92" +
			"e72aea146959d2d4fa01869f7d072a7b" +
			"f43b2e75265e1a000dde451b64658919" +
			"e93143d2781955fb4ca2a38076ac9eb4" +
			"9adc2b92b05f0ec7",
		expectedCt: "aa0455f15376f488ba37554fe3070ed1" +
			"55fe44ebaa73193174fbd2e372efc902" +
			"ca6c305f458ead0017e1af4e6a83271f" +
			"90e350df7c65074a0a239e7f8aa254b3" +
			"9c72012738f00f60efe89e36791214e9" +
			"df302fa93962554b6a0db0d4aad9ee76" +
			"0e164b7e331ea05ccea0ac870c59ab73" +
			"0226cb3fc9011a922c67ee7cc304a7d9" +
			"b63fb185f05b3d6c4c2899e41f8bef9a" +
			"2a83d2ef50d949647c419819880bee34" +
			"8008a4e3e8a18d08995c6a8ef1d30ac4" +
			"b0e6895f9f647b6bdb402074ae440041" +
			"092055562485b80c",
		expectedTag: "e93686b266c481196d44536eb51b5f2d",
	},
	{
		name:        "Test Vector 8 - Single byte plaintext",
		key:         "7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1f0e9d8c7b6a",
		nonce:       "2e7c9f5d3b8a4c6f1e9b5d7a3f8c2e4a",
		ad:          "",
		msg:         "ff",
		expectedCt:  "3c",
		expectedTag: "3cf9020bd1cc59cc5f2f6ce19f7cbf68",
	},
	{
		name:        "Test Vector 9 - Two blocks plaintext",
		key:         "4c8b7a9f3e5d2c6b1a8f9e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1f0e9d8c7b",
		nonce:       "7e3c9a5f1d8b4e6c2a9f5d7b3e8c1a4f",
		ad:          "c3d4e5f60718293a4b5c6d7e8fa0b1c2d3e4f5061728394a5b6c7d8e9fb0c1d2e3f405162738495a6b7c8d9eafc0d1e2",
		msg:         "aa55f00fcc339669aa55f00fcc339669aa55f00fcc339669aa55f00fcc339669",
		expectedCt:  "e84ffe403b6a5b911d86b7eeedba72978346c5bca093798f69daf5d3e5a00ea3",
		expectedTag: "7aea3fbce699ceb1d0737e0483217745",
	},
	{
		name:  "Test Vector 10 - All zeros plaintext",
		key:   "9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e0d9c8b7a6f5e4d3c2b1a0f9e8d",
		nonce: "5f9d3b7e2c8a4f6d1b9e5c7a3d8f2b6e",
		ad:    "daebfc0d1e2f405162738495a6b7c8d9",
		msg: "00000000000000000000000000000000" +
			"00000000000000000000000000000000" +
			"00000000000000000000000000000000" +
			"00000000000000000000000000000000" +
			"00000000000000000000000000000000" +
			"00000000000000000000000000000000" +
			"00000000000000000000000000000000" +
			"00000000000000000000000000000000",
		expectedCt: "e51ed24dbbbb638fa9ed6eecf1f116f0" +
			"6e25543a2b3dd6598ed4e716555e65ca" +
			"b6307276b405ff60071b892685608278" +
			"2e0dcc8a60ee6067c209d2e0ca8c11cd" +
			"0f3bfc8413971cc341393e981fd289ff" +
			"65ed27d03d65d46661ed284cea0b3a44" +
			"8837802a7bab70b66b54f57939221bdd" +
			"410120ea1403444b4788272db01f39f7",
		expectedTag: "ad0b841c3d145a6ee86dc7b67338f113",
	},
	{
		name:        "Test Vector 11 - Partial-block AD and plaintext",
		key:         "1122334455667788112233445566778811223344556677881122334455667788",
		nonce:       "aabbccddeeff0011aabbccddeeff0011",
		ad:          "0102030405060708090a0b0c0d",
		msg:         "48656c6c6f576f726c64",
		expectedCt:  "750dca7cc9737f0aa154",
		expectedTag: "7d292173b55ba02dae56ac1224b7e775",
	},
}

// hexDecode converts hex string to bytes, panics on error
func hexDecode(s string) []byte {
	if s == "" {
		return []byte{}
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		panic("invalid hex string: " + s)
	}
	return b
}

// hexEncode converts bytes to hex string
func hexEncode(b []byte) string {
	return hex.EncodeToString(b)
}

// TestHiAEVectors runs all specification test vectors
func TestHiAEVectors(t *testing.T) {
	for i, tv := range testVectors {
		t.Run(tv.name, func(t *testing.T) {
			// Decode test vector data
			key := hexDecode(tv.key)
			nonce := hexDecode(tv.nonce)
			ad := hexDecode(tv.ad)
			msg := hexDecode(tv.msg)
			expectedCt := hexDecode(tv.expectedCt)
			expectedTag := hexDecode(tv.expectedTag)

			// Test encryption
			ct, tag, err := Encrypt(msg, ad, key, nonce)
			if err != nil {
				t.Fatalf("Vector %d: Encrypt failed: %v", i+1, err)
			}

			// Verify ciphertext
			if hexEncode(ct) != hexEncode(expectedCt) {
				t.Errorf("Vector %d: Ciphertext mismatch\nExpected: %s\nGot:      %s",
					i+1, hexEncode(expectedCt), hexEncode(ct))
			}

			// Verify tag
			if hexEncode(tag) != hexEncode(expectedTag) {
				t.Errorf("Vector %d: Tag mismatch\nExpected: %s\nGot:      %s",
					i+1, hexEncode(expectedTag), hexEncode(tag))
			}

			// Test decryption
			decryptedMsg, err := Decrypt(ct, tag, ad, key, nonce)
			if err != nil {
				t.Fatalf("Vector %d: Decrypt failed: %v", i+1, err)
			}

			// Verify decrypted message
			if hexEncode(decryptedMsg) != hexEncode(msg) {
				t.Errorf("Vector %d: Decrypted message mismatch\nExpected: %s\nGot:      %s",
					i+1, hexEncode(msg), hexEncode(decryptedMsg))
			}

			// Test authentication failure with wrong tag
			wrongTag := make([]byte, len(tag))
			copy(wrongTag, tag)
			if len(wrongTag) > 0 {
				wrongTag[0] ^= 0x01 // Flip one bit
			}

			_, err = Decrypt(ct, wrongTag, ad, key, nonce)
			if err == nil {
				t.Errorf("Vector %d: Decrypt should have failed with wrong tag", i+1)
			}
		})
	}
}

// TestAESL verifies the AESL function with the example from the specification
func TestAESL(t *testing.T) {
	input := hexDecode("00112233445566778899aabbccddeeff")
	expected := hexDecode("6379e6d9f467fb76ad063cf4d2eb8aa3")

	result := AESL(input)
	if hexEncode(result) != hexEncode(expected) {
		t.Errorf("AESL test failed\nExpected: %s\nGot:      %s",
			hexEncode(expected), hexEncode(result))
	}
}

// TestRotl40 verifies the Rotl40 function with the example from the specification
func TestRotl40(t *testing.T) {
	input := hexDecode("00112233445566778899aabbccddeeff")
	expected := hexDecode("bbccddeeff00112233445566778899aa")

	result := Rotl40(input)
	if hexEncode(result) != hexEncode(expected) {
		t.Errorf("Rotl40 test failed\nExpected: %s\nGot:      %s",
			hexEncode(expected), hexEncode(result))
	}
}

// TestCompleteEncryptionExample verifies the worked example from the specification
func TestCompleteEncryptionExample(t *testing.T) {
	key := hexDecode("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	nonce := hexDecode("00112233445566778899aabbccddeeff")
	ad := []byte("Hello")
	msg := []byte("World")
	expectedCt := "ba50aacc20"
	expectedTag := "45178cd06ef0a8bed8e9082fe49ec818"

	ct, tag, err := Encrypt(msg, ad, key, nonce)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}
	if hexEncode(ct) != expectedCt {
		t.Errorf("Ciphertext mismatch\nExpected: %s\nGot:      %s", expectedCt, hexEncode(ct))
	}
	if hexEncode(tag) != expectedTag {
		t.Errorf("Tag mismatch\nExpected: %s\nGot:      %s", expectedTag, hexEncode(tag))
	}

	decrypted, err := Decrypt(ct, tag, ad, key, nonce)
	if err != nil {
		t.Fatalf("Decrypt failed: %v", err)
	}
	if string(decrypted) != string(msg) {
		t.Errorf("Decrypted message mismatch\nExpected: %q\nGot:      %q", msg, decrypted)
	}
}

// TestUtilityFunctions tests various utility functions
func TestUtilityFunctions(t *testing.T) {
	a := []byte{0x01, 0x02, 0x03}
	b := []byte{0x04, 0x05, 0x06}
	expected := []byte{0x05, 0x07, 0x05}
	result := xorBytes(a, b)
	if hexEncode(result) != hexEncode(expected) {
		t.Errorf("XOR failed\nExpected: %s\nGot:      %s",
			hexEncode(expected), hexEncode(result))
	}

	result64 := le64(0x0123456789abcdef)
	expected64 := []byte{0xef, 0xcd, 0xab, 0x89, 0x67, 0x45, 0x23, 0x01}
	if hexEncode(result64) != hexEncode(expected64) {
		t.Errorf("le64 failed\nExpected: %s\nGot:      %s",
			hexEncode(expected64), hexEncode(result64))
	}

	data := []byte{0x01, 0x02, 0x03}
	padded := zeroPad(data, 8)
	expectedPad := []byte{0x01, 0x02, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00}
	if hexEncode(padded) != hexEncode(expectedPad) {
		t.Errorf("zeroPad failed\nExpected: %s\nGot:      %s",
			hexEncode(expectedPad), hexEncode(padded))
	}
}

// TestKeyNonceLengths tests that the implementation rejects invalid key/nonce lengths
func TestKeyNonceLengths(t *testing.T) {
	validKey := make([]byte, 32)
	validNonce := make([]byte, 16)
	validAd := []byte{}
	validMsg := []byte{}

	invalidKey := make([]byte, 31)
	_, _, err := Encrypt(validMsg, validAd, invalidKey, validNonce)
	if err == nil {
		t.Error("Expected error for invalid key length")
	}

	invalidNonce := make([]byte, 15)
	_, _, err = Encrypt(validMsg, validAd, validKey, invalidNonce)
	if err == nil {
		t.Error("Expected error for invalid nonce length")
	}

	ct := []byte{}
	invalidTag := make([]byte, 15)
	_, err = Decrypt(ct, invalidTag, validAd, validKey, validNonce)
	if err == nil {
		t.Error("Expected error for invalid tag length")
	}
}

// benchmarkEncrypt benchmarks encryption for a given message size
func benchmarkEncrypt(b *testing.B, size int) {
	key := make([]byte, 32)
	nonce := make([]byte, 16)
	msg := make([]byte, size)
	ad := []byte{}
	ct := make([]byte, size)
	tag := make([]byte, 16)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = EncryptTo(msg, ad, key, nonce, ct, tag)
	}

	bytesProcessed := int64(b.N) * int64(size)
	mbitsProcessed := float64(bytesProcessed) * 8 / 1e6
	mbitsPerSec := mbitsProcessed / b.Elapsed().Seconds()
	b.ReportMetric(mbitsPerSec, "Mb/s")
}

// benchmarkDecrypt benchmarks decryption for a given message size
func benchmarkDecrypt(b *testing.B, size int) {
	key := make([]byte, 32)
	nonce := make([]byte, 16)
	msg := make([]byte, size)
	ad := []byte{}
	ct := make([]byte, size)
	tag := make([]byte, 16)
	msgOut := make([]byte, size)

	_ = EncryptTo(msg, ad, key, nonce, ct, tag)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = DecryptTo(ct, tag, ad, key, nonce, msgOut)
	}

	bytesProcessed := int64(b.N) * int64(size)
	mbitsProcessed := float64(bytesProcessed) * 8 / 1e6
	mbitsPerSec := mbitsProcessed / b.Elapsed().Seconds()
	b.ReportMetric(mbitsPerSec, "Mb/s")
}

// Encryption benchmarks for various sizes
func BenchmarkEncrypt16B(b *testing.B)  { benchmarkEncrypt(b, 16) }
func BenchmarkEncrypt32B(b *testing.B)  { benchmarkEncrypt(b, 32) }
func BenchmarkEncrypt64B(b *testing.B)  { benchmarkEncrypt(b, 64) }
func BenchmarkEncrypt128B(b *testing.B) { benchmarkEncrypt(b, 128) }
func BenchmarkEncrypt256B(b *testing.B) { benchmarkEncrypt(b, 256) }
func BenchmarkEncrypt512B(b *testing.B) { benchmarkEncrypt(b, 512) }
func BenchmarkEncrypt1KB(b *testing.B)  { benchmarkEncrypt(b, 1024) }
func BenchmarkEncrypt2KB(b *testing.B)  { benchmarkEncrypt(b, 2048) }
func BenchmarkEncrypt4KB(b *testing.B)  { benchmarkEncrypt(b, 4096) }
func BenchmarkEncrypt8KB(b *testing.B)  { benchmarkEncrypt(b, 8192) }
func BenchmarkEncrypt16KB(b *testing.B) { benchmarkEncrypt(b, 16384) }
func BenchmarkEncrypt32KB(b *testing.B) { benchmarkEncrypt(b, 32768) }
func BenchmarkEncrypt64KB(b *testing.B) { benchmarkEncrypt(b, 65536) }

// Decryption benchmarks for various sizes
func BenchmarkDecrypt16B(b *testing.B)  { benchmarkDecrypt(b, 16) }
func BenchmarkDecrypt32B(b *testing.B)  { benchmarkDecrypt(b, 32) }
func BenchmarkDecrypt64B(b *testing.B)  { benchmarkDecrypt(b, 64) }
func BenchmarkDecrypt128B(b *testing.B) { benchmarkDecrypt(b, 128) }
func BenchmarkDecrypt256B(b *testing.B) { benchmarkDecrypt(b, 256) }
func BenchmarkDecrypt512B(b *testing.B) { benchmarkDecrypt(b, 512) }
func BenchmarkDecrypt1KB(b *testing.B)  { benchmarkDecrypt(b, 1024) }
func BenchmarkDecrypt2KB(b *testing.B)  { benchmarkDecrypt(b, 2048) }
func BenchmarkDecrypt4KB(b *testing.B)  { benchmarkDecrypt(b, 4096) }
func BenchmarkDecrypt8KB(b *testing.B)  { benchmarkDecrypt(b, 8192) }
func BenchmarkDecrypt16KB(b *testing.B) { benchmarkDecrypt(b, 16384) }
func BenchmarkDecrypt32KB(b *testing.B) { benchmarkDecrypt(b, 32768) }
func BenchmarkDecrypt64KB(b *testing.B) { benchmarkDecrypt(b, 65536) }
