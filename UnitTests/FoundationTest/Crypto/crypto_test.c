/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* The primitives against their standards' own vectors, and the fast paths
 * against the portable ones. */
#include <stdio.h>
#include <string.h>

#include "fluxion_crypto.h"
#include "fluxion_test.h"

static size_t unhex(uint8_t *out, const char *hex) {
    size_t n = 0;
    for (; hex[0] && hex[1]; hex += 2) {
        unsigned v;
        sscanf(hex, "%2x", &v);
        out[n++] = (uint8_t)v;
    }
    return n;
}

static bool is_hex(const uint8_t *bytes, size_t len, const char *hex) {
    uint8_t want[256];
    return unhex(want, hex) == len && memcmp(bytes, want, len) == 0;
}

static void sha2(void) {
    uint8_t d[64];
    fx_crypto_sha256(d, "abc", 3);
    FX_CHECK(is_hex(d, 32, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    fx_crypto_sha256(d, "", 0);
    FX_CHECK(is_hex(d, 32, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    const char *two = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    fx_crypto_sha256(d, two, strlen(two));
    FX_CHECK(is_hex(d, 32, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"));
    fx_crypto_part abc = {"abc", 3};
    fx_crypto_sha512_parts(d, &abc, 1);
    FX_CHECK(is_hex(d, 64, "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"));

    /* Every length up to a few blocks, the dispatched blocks against the
     * portable ones, whole and fed a byte at a time. */
    static uint8_t data[1000];
    for (size_t i = 0; i < sizeof data; i++) data[i] = (uint8_t)(i * 31 + 7);
    for (size_t len = 0; len <= sizeof data; len += 37) {
        uint8_t whole[32], bytewise[32];
        fx_crypto_sha256(whole, data, len);
        fx_crypto_sha256_state s;
        fx_crypto_sha256_init(&s);
        for (size_t i = 0; i < len; i++) fx_crypto_sha256_update(&s, data + i, 1);
        fx_crypto_sha256_final(&s, bytewise);
        FX_CHECK(memcmp(whole, bytewise, 32) == 0);
        uint32_t a[8] = {1, 2, 3, 4, 5, 6, 7, 8}, b[8] = {1, 2, 3, 4, 5, 6, 7, 8};
        fx_crypto_sha256_blocks(a, data, len / 64);
        fx_crypto_sha256_blocks_portable(b, data, len / 64);
        FX_CHECK(memcmp(a, b, sizeof a) == 0);
    }
}

static void hkdf(void) {
    /* RFC 5869, test case 1. */
    uint8_t ikm[22], salt[13], info[10], prk[32], okm[42];
    memset(ikm, 0x0b, sizeof ikm);
    unhex(salt, "000102030405060708090a0b0c");
    unhex(info, "f0f1f2f3f4f5f6f7f8f9");
    fx_crypto_hkdf_sha256_extract(prk, salt, sizeof salt, ikm, sizeof ikm);
    FX_CHECK(is_hex(prk, 32, "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"));
    fx_crypto_hkdf_sha256_expand(okm, sizeof okm, prk, info, sizeof info);
    FX_CHECK(is_hex(okm, 42, "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"));
}

static void gcm(void) {
    uint8_t key[32] = {0}, nonce[12] = {0}, out[64], tag[16];
    fx_crypto_aes_gcm k;
    /* GCM spec test cases 13 and 14. */
    fx_crypto_aes_gcm_init(&k, key);
    fx_crypto_aes_gcm_seal(&k, out, tag, NULL, 0, NULL, 0, nonce);
    FX_CHECK(is_hex(tag, 16, "530f8afbc74536b9a963b4f1c4cb738b"));
    uint8_t zero[16] = {0};
    fx_crypto_aes_gcm_seal(&k, out, tag, zero, 16, NULL, 0, nonce);
    FX_CHECK(is_hex(out, 16, "cea7403d4d606b6e074ec5d3baf39d18"));
    FX_CHECK(is_hex(tag, 16, "d0d1c8a799996bf0265b98b5d48ab919"));
    /* Test case 16: associated data, and a length that is not whole blocks. */
    uint8_t plain[60], ad[20];
    unhex(key, "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
    unhex(nonce, "cafebabefacedbaddecaf888");
    unhex(plain, "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39");
    unhex(ad, "feedfacedeadbeeffeedfacedeadbeefabaddad2");
    fx_crypto_aes_gcm_init(&k, key);
    fx_crypto_aes_gcm_seal(&k, out, tag, plain, 60, ad, 20, nonce);
    FX_CHECK(is_hex(out, 60, "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"));
    FX_CHECK(is_hex(tag, 16, "76fc6ece0f4e1768cddf8853bb2d551b"));
    uint8_t back[60];
    FX_CHECK(fx_crypto_aes_gcm_open(&k, back, tag, out, 60, ad, 20, nonce) && memcmp(back, plain, 60) == 0);
    tag[3] ^= 1;
    FX_CHECK(!fx_crypto_aes_gcm_open(&k, back, tag, out, 60, ad, 20, nonce));

    /* The hardware path and the portable one agree at every length. */
    static uint8_t data[700], a[700], b[700];
    for (size_t i = 0; i < sizeof data; i++) data[i] = (uint8_t)(i * 13 + 1);
    fx_crypto_aes_gcm soft = k;
    soft.hardware = false;
    uint8_t zero_block[16] = {0};
    fx_crypto_aes256_block_portable(soft.round_keys, zero_block, soft.h[0]);
    for (size_t len = 0; len <= sizeof data; len += 29) {
        uint8_t ta[16], tb[16];
        fx_crypto_aes_gcm_seal(&k, a, ta, data, len, data, len % 70, nonce);
        fx_crypto_aes_gcm_seal(&soft, b, tb, data, len, data, len % 70, nonce);
        FX_CHECK(memcmp(a, b, len) == 0 && memcmp(ta, tb, 16) == 0);
    }
}

static void curves(void) {
    /* RFC 8032, test 1 and test 3. */
    uint8_t seed[32], pub[32], sig[64];
    unhex(seed, "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    fx_crypto_ed25519_public_key(pub, seed);
    FX_CHECK(is_hex(pub, 32, "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"));
    fx_crypto_ed25519_sign(sig, NULL, 0, seed);
    FX_CHECK(is_hex(sig, 64, "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"));
    FX_CHECK(fx_crypto_ed25519_verify(sig, NULL, 0, pub));
    uint8_t msg[2];
    unhex(seed, "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7");
    unhex(msg, "af82");
    fx_crypto_part parts[2] = {{msg, 1}, {msg + 1, 1}};
    fx_crypto_ed25519_public_key(pub, seed);
    FX_CHECK(is_hex(pub, 32, "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"));
    fx_crypto_ed25519_sign(sig, parts, 2, seed);
    FX_CHECK(is_hex(sig, 64, "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"));
    FX_CHECK(fx_crypto_ed25519_verify(sig, parts, 2, pub));
    msg[1] ^= 1;
    FX_CHECK(!fx_crypto_ed25519_verify(sig, parts, 2, pub));
    msg[1] ^= 1;
    sig[40] ^= 4;
    FX_CHECK(!fx_crypto_ed25519_verify(sig, parts, 2, pub));
    /* The key the Zig standard library made from the seed 0x40, 0x41 ... */
    for (int i = 0; i < 32; i++) seed[i] = (uint8_t)(0x40 + i);
    fx_crypto_ed25519_public_key(pub, seed);
    FX_CHECK(is_hex(pub, 32, "2543b92ff1095511476adc8369db6ddc933665a11978dda1404ee1066ca9559d"));

    /* RFC 7748, 5.2, the first vector. */
    uint8_t scalar[32], u[32], out[32];
    unhex(scalar, "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
    unhex(u, "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
    fx_crypto_x25519(out, scalar, u);
    FX_CHECK(is_hex(out, 32, "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"));
}

int main(void) {
    sha2();
    hkdf();
    gcm();
    curves();
    return fx_test_result("fluxion_crypto.h");
}
