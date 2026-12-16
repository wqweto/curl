/***************************************************************************
 *                                  _   _ ____  _
 *  Project                     ___| | | |  _ \| |
 *                             / __| | | | |_) | |
 *                            | (__| |_| |  _ <| |___
 *                             \___|\___/|_| \_\_____|
 *
 * Copyright (C) Daniel Stenberg, <daniel@haxx.se>, et al.
 *
 * This software is licensed as described in the file COPYING, which
 * you should have received as part of this distribution. The terms
 * are also available at https://curl.se/docs/copyright.html.
 *
 * You may opt to use, copy, modify, merge, publish, distribute and/or sell
 * copies of the Software, and permit persons to whom the Software is
 * furnished to do so, under the terms of the COPYING file.
 *
 * This software is distributed on an "AS IS" basis, WITHOUT WARRANTY OF ANY
 * KIND, either express or implied.
 *
 * SPDX-License-Identifier: curl
 *
 ***************************************************************************/
#include "curl_setup.h"

#ifdef USE_RADMIN

#include "radmin_crypt.h"

/***************************************************************************
 * The Windows CryptoAPI
 **************************************************************************/

/*
 * Curl_radmin_crypt_init() opens the Windows CryptoAPI.
 *
 * @unittest 3429
 */
CURLcode Curl_radmin_crypt_init(struct radmin_crypt *rc)
{
  if(!CryptAcquireContext(&rc->prov, NULL, NULL, PROV_RSA_AES,
                          CRYPT_VERIFYCONTEXT | CRYPT_SILENT)) {
    rc->prov = 0;
    return CURLE_FAILED_INIT;
  }
  return CURLE_OK;
}

/*
 * Curl_radmin_crypt_cleanup() closes all handles.
 *
 * @unittest 3429
 */
void Curl_radmin_crypt_cleanup(struct radmin_crypt *rc)
{
  if(rc->send_key)
    CryptDestroyKey(rc->send_key);
  if(rc->recv_key)
    CryptDestroyKey(rc->recv_key);
  if(rc->prov)
    CryptReleaseContext(rc->prov, 0);
  memset(rc, 0, sizeof(*rc));
}

CURLcode Curl_radmin_random(struct radmin_crypt *rc, uint8_t *buf, size_t len)
{
  return CryptGenRandom(rc->prov, (DWORD)len, buf) ?
    CURLE_OK : CURLE_FAILED_INIT;
}

/*
 * Curl_radmin_hash() hashes a list of buffers.
 *
 * @unittest 3429
 */
CURLcode Curl_radmin_hash(struct radmin_crypt *rc, ALG_ID alg,
                          const struct radmin_buf *bufs, size_t count,
                          uint8_t *out, size_t outlen)
{
  HCRYPTHASH hash = 0;
  DWORD len = (DWORD)outlen;
  BOOL ok;
  size_t i;

  if(!CryptCreateHash(rc->prov, alg, 0, 0, &hash))
    return CURLE_FAILED_INIT;
  ok = TRUE;
  for(i = 0; ok && (i < count); i++) {
    if(bufs[i].len)
      ok = CryptHashData(hash, (const BYTE *)bufs[i].data,
                         (DWORD)bufs[i].len, 0);
  }
  if(ok)
    ok = CryptGetHashParam(hash, HP_HASHVAL, out, &len, 0);
  CryptDestroyHash(hash);
  return (ok && (len == (DWORD)outlen)) ? CURLE_OK : CURLE_FAILED_INIT;
}

static CURLcode crypt_import(struct radmin_crypt *rc, const uint8_t *key,
                             const uint8_t *iv, HCRYPTKEY *pkey)
{
  struct {
    BLOBHEADER hdr;
    DWORD len;
    BYTE key[RADMIN_AES_KEY];
  } blob;
  DWORD mode = CRYPT_MODE_CBC;
  BOOL ok;

  memset(&blob, 0, sizeof(blob));
  blob.hdr.bType = PLAINTEXTKEYBLOB;
  blob.hdr.bVersion = CUR_BLOB_VERSION;
  blob.hdr.aiKeyAlg = CALG_AES_256;
  blob.len = RADMIN_AES_KEY;
  memcpy(blob.key, key, RADMIN_AES_KEY);
  ok = CryptImportKey(rc->prov, (const BYTE *)&blob, sizeof(blob), 0, 0, pkey);
  SecureZeroMemory(&blob, sizeof(blob));
  if(!ok) {
    *pkey = 0;
    return CURLE_FAILED_INIT;
  }
  if(!CryptSetKeyParam(*pkey, KP_MODE, (const BYTE *)&mode, 0) ||
     !CryptSetKeyParam(*pkey, KP_IV, iv, 0))
    return CURLE_FAILED_INIT;
  return CURLE_OK;
}

/*
 * Curl_radmin_set_key() starts the encryption in both directions.
 *
 * @unittest 3429
 */
CURLcode Curl_radmin_set_key(struct radmin_crypt *rc,
                             const uint8_t key[RADMIN_AES_KEY],
                             const uint8_t send_iv[RADMIN_AES_BLOCK],
                             const uint8_t recv_iv[RADMIN_AES_BLOCK])
{
  CURLcode result = crypt_import(rc, key, send_iv, &rc->send_key);
  if(!result)
    result = crypt_import(rc, key, recv_iv, &rc->recv_key);
  return result;
}

/*
 * Curl_radmin_encrypt() continues the encryption with a complete message.
 * Both functions work in place. None of the messages is "final" for Windows,
 * as that resets the chaining and adds another padding.
 *
 * @unittest 3429
 */
CURLcode Curl_radmin_encrypt(struct radmin_crypt *rc, uint8_t *buf, size_t len)
{
  DWORD outlen = (DWORD)len;
  if(!CryptEncrypt(rc->send_key, 0, FALSE, 0, buf, &outlen, (DWORD)len) ||
     (outlen != (DWORD)len))
    return CURLE_SEND_ERROR;
  return CURLE_OK;
}

/*
 * Curl_radmin_decrypt() continues the decryption with a complete message.
 *
 * @unittest 3429
 */
CURLcode Curl_radmin_decrypt(struct radmin_crypt *rc, uint8_t *buf, size_t len)
{
  DWORD outlen = (DWORD)len;
  if(!CryptDecrypt(rc->recv_key, 0, FALSE, 0, buf, &outlen) ||
     (outlen != (DWORD)len))
    return CURLE_RECV_ERROR;
  return CURLE_OK;
}

/*
 * Curl_radmin_tag() calculates the checksum of a message: the sum of all
 * 64-bit little-endian words, hashed with MD4 and folded.
 *
 * @unittest 3429
 */
CURLcode Curl_radmin_tag(struct radmin_crypt *rc, const uint8_t *buf,
                         size_t len, uint8_t tag[RADMIN_TAG_LEN])
{
  uint64_t sum = 0;
  uint8_t digest[RADMIN_MD4_LEN];
  struct radmin_buf in;
  size_t i;
  CURLcode result;

  /* this is the byte order of Windows */
  for(i = 0; i + 8 <= len; i += 8) {
    uint64_t word;
    memcpy(&word, &buf[i], 8);
    sum += word;
  }
  if(i < len) {
    uint64_t word = 0;
    memcpy(&word, &buf[i], len - i);
    sum += word;
  }
  in.data = &sum;
  in.len = sizeof(sum);
  result = Curl_radmin_hash(rc, CALG_MD4, &in, 1, digest, sizeof(digest));
  for(i = 0; i < RADMIN_TAG_LEN; i++)
    tag[i] = (uint8_t)(digest[i] + digest[i + 8]);
  return result;
}

bool Curl_radmin_equal(const uint8_t *a, const uint8_t *b, size_t len)
{
  uint8_t diff = 0;
  size_t i;
  for(i = 0; i < len; i++)
    diff |= (uint8_t)(a[i] ^ b[i]);
  return !diff;
}

/***************************************************************************
 * Arithmetic modulo N
 *
 * Windows has no functions for this. Numbers have 32-bit digits, the lowest
 * one first. Multiplications are in Montgomery form: mont_mul() returns
 * a * b / R mod N with R = 2^2048. What takes time or which memory is used
 * does not depend on the secrets.
 **************************************************************************/

#define BN_DIGITS  (RADMIN_N_LEN / 4)
#define BN_BITS    (RADMIN_N_LEN * 8)
#define EXP_DIGITS 11 /* for a 32-byte number plus the product of two hashes */

/* The group that all Radmin 3 servers use: a safe prime and 5 as generator */
static const uint8_t radmin_N[RADMIN_N_LEN] = {
  0x98, 0x47, 0xfc, 0x7e, 0x0f, 0x89, 0x1d, 0xfd, 0x5d, 0x02, 0xf1, 0x9d,
  0x58, 0x7d, 0x8f, 0x77, 0xae, 0xc0, 0xb9, 0x80, 0xd4, 0x30, 0x4b, 0x01,
  0x13, 0xb4, 0x06, 0xf2, 0x3e, 0x2c, 0xec, 0x58, 0xca, 0xfc, 0xa0, 0x4a,
  0x53, 0xe3, 0x6f, 0xb6, 0x8e, 0x0c, 0x3b, 0xff, 0x92, 0xcf, 0x33, 0x57,
  0x86, 0xb0, 0xdb, 0xe6, 0x0d, 0xfe, 0x41, 0x78, 0xef, 0x2f, 0xcd, 0x2a,
  0x4d, 0xd0, 0x99, 0x47, 0xff, 0xd8, 0xdf, 0x96, 0xfd, 0x0f, 0x9e, 0x29,
  0x81, 0xa3, 0x2d, 0xa9, 0x55, 0x03, 0x34, 0x2e, 0xca, 0x9f, 0x08, 0x06,
  0x2c, 0xbd, 0xd4, 0xac, 0x2d, 0x7c, 0xdf, 0x81, 0x0d, 0xb4, 0xdb, 0x96,
  0xdb, 0x70, 0x10, 0x22, 0x66, 0x26, 0x1c, 0xd3, 0xf8, 0xbd, 0xd5, 0x6a,
  0x10, 0x2f, 0xc6, 0xce, 0xed, 0xbb, 0xa5, 0xea, 0xe9, 0x9e, 0x61, 0x27,
  0xbd, 0xd9, 0x52, 0xf7, 0xa0, 0xd1, 0x8a, 0x79, 0x02, 0x1c, 0x88, 0x1a,
  0xe6, 0x3e, 0xc4, 0xb3, 0x59, 0x03, 0x87, 0xf5, 0x48, 0x59, 0x8f, 0x2c,
  0xb8, 0xf9, 0x0d, 0xea, 0x36, 0xfc, 0x4f, 0x80, 0xc5, 0x47, 0x3f, 0xdb,
  0x6b, 0x0c, 0x6b, 0xdb, 0x0f, 0xdb, 0xaf, 0x46, 0x01, 0xf5, 0x60, 0xdd,
  0x14, 0x91, 0x67, 0xea, 0x12, 0x5d, 0xb8, 0xad, 0x34, 0xfd, 0x0f, 0xd4,
  0x53, 0x50, 0xde, 0xc7, 0x2c, 0xfb, 0x3b, 0x52, 0x8b, 0xa2, 0x33, 0x2d,
  0x60, 0x91, 0xac, 0xea, 0x89, 0xdf, 0xd0, 0x6c, 0x9c, 0x4d, 0x18, 0xf6,
  0x97, 0x24, 0x5b, 0xd2, 0xac, 0x92, 0x78, 0xb9, 0x2b, 0xfe, 0x7d, 0xba,
  0xfa, 0xa0, 0xc4, 0x3b, 0x40, 0xa7, 0x1f, 0x19, 0x30, 0xeb, 0xc4, 0xfd,
  0x24, 0xc9, 0xe5, 0xa2, 0xe5, 0xa4, 0xcc, 0xf5, 0xd7, 0xf5, 0x15, 0x44,
  0xd7, 0x0b, 0x2b, 0xca, 0x4a, 0xf5, 0xb8, 0xd3, 0x7b, 0x37, 0x9f, 0xd7,
  0x74, 0x0a, 0x68, 0x2f
};

#define RADMIN_G 5

/*
 * Curl_radmin_group_ok() checks the group that the server wants to use.
 *
 * @unittest 3429
 */
bool Curl_radmin_group_ok(const uint8_t N[RADMIN_N_LEN], uint8_t g)
{
  return (g == RADMIN_G) && !memcmp(N, radmin_N, RADMIN_N_LEN);
}

struct bn_mod {
  uint32_t n[BN_DIGITS];
  uint32_t r[BN_DIGITS];  /* R mod N, this is 1 in Montgomery form */
  uint32_t r2[BN_DIGITS]; /* R^2 mod N, to convert to Montgomery form */
  uint32_t inv;           /* -1/N mod 2^32 */
};

static void bn_load(uint32_t *d, size_t digits, const uint8_t *buf, size_t len)
{
  size_t i;
  memset(d, 0, digits * sizeof(*d));
  for(i = 0; i < len; i++)
    d[i / 4] |= (uint32_t)buf[len - 1 - i] << (8 * (i % 4));
}

static void bn_store(uint8_t *buf, const uint32_t *d)
{
  size_t i;
  for(i = 0; i < RADMIN_N_LEN; i++)
    buf[RADMIN_N_LEN - 1 - i] = (uint8_t)(d[i / 4] >> (8 * (i % 4)));
}

/* out = a - b, returns the borrow */
static uint32_t bn_sub(uint32_t *out, const uint32_t *a, const uint32_t *b)
{
  uint64_t borrow = 0;
  size_t i;
  for(i = 0; i < BN_DIGITS; i++) {
    uint64_t v = (uint64_t)a[i] - b[i] - borrow;
    out[i] = (uint32_t)v;
    borrow = (v >> 32) & 1;
  }
  return (uint32_t)borrow;
}

/* out = choose ? a : b, for choose being 0 or 1 */
static void bn_select(uint32_t *out, uint32_t choose, const uint32_t *a,
                      const uint32_t *b)
{
  const uint32_t mask = (uint32_t)0 - choose;
  size_t i;
  for(i = 0; i < BN_DIGITS; i++)
    out[i] = (a[i] & mask) | (b[i] & ~mask);
}

static void mont_mul(const struct bn_mod *m, uint32_t *out,
                     const uint32_t *a, const uint32_t *b)
{
  uint32_t t[BN_DIGITS + 2];
  uint32_t reduced[BN_DIGITS];
  uint32_t borrow;
  size_t i;
  size_t j;

  memset(t, 0, sizeof(t));
  for(i = 0; i < BN_DIGITS; i++) {
    uint64_t carry = 0;
    uint64_t v;
    uint32_t q;
    for(j = 0; j < BN_DIGITS; j++) {
      v = (uint64_t)a[j] * b[i] + t[j] + carry;
      t[j] = (uint32_t)v;
      carry = v >> 32;
    }
    v = (uint64_t)t[BN_DIGITS] + carry;
    t[BN_DIGITS] = (uint32_t)v;
    t[BN_DIGITS + 1] = (uint32_t)(v >> 32);

    q = t[0] * m->inv;
    v = (uint64_t)q * m->n[0] + t[0];
    carry = v >> 32;
    for(j = 1; j < BN_DIGITS; j++) {
      v = (uint64_t)q * m->n[j] + t[j] + carry;
      t[j - 1] = (uint32_t)v;
      carry = v >> 32;
    }
    v = (uint64_t)t[BN_DIGITS] + carry;
    t[BN_DIGITS - 1] = (uint32_t)v;
    t[BN_DIGITS] = t[BN_DIGITS + 1] + (uint32_t)(v >> 32);
  }
  borrow = bn_sub(reduced, t, m->n);
  /* keep the number if it is smaller than N */
  bn_select(out, borrow & (t[BN_DIGITS] ^ 1), t, reduced);
}

static void mont_init(struct bn_mod *m)
{
  uint32_t zero[BN_DIGITS];
  uint32_t x = 1;
  size_t i;

  bn_load(m->n, BN_DIGITS, radmin_N, sizeof(radmin_N));
  for(i = 0; i < 5; i++)
    x *= 2 - (m->n[0] * x);
  m->inv = (uint32_t)0 - x;

  /* the highest bit of N is set, so that R mod N is R - N */
  memset(zero, 0, sizeof(zero));
  bn_sub(m->r, zero, m->n);

  /* double it for each bit of R */
  memcpy(m->r2, m->r, sizeof(m->r2));
  for(i = 0; i < BN_BITS; i++) {
    uint32_t twice[BN_DIGITS];
    uint32_t reduced[BN_DIGITS];
    uint32_t high = 0;
    uint32_t borrow;
    size_t j;
    for(j = 0; j < BN_DIGITS; j++) {
      twice[j] = (m->r2[j] << 1) | high;
      high = m->r2[j] >> 31;
    }
    borrow = bn_sub(reduced, twice, m->n);
    bn_select(m->r2, borrow & (high ^ 1), twice, reduced);
  }
}

/* out = base^exp, with base and out in Montgomery form */
static void mont_exp(const struct bn_mod *m, uint32_t *out,
                     const uint32_t *base, const uint32_t *exp, size_t digits)
{
  uint32_t acc[BN_DIGITS];
  uint32_t product[BN_DIGITS];
  size_t i;

  memcpy(acc, m->r, sizeof(acc));
  for(i = digits * 32; i--;) {
    mont_mul(m, acc, acc, acc);
    mont_mul(m, product, acc, base);
    bn_select(acc, (exp[i / 32] >> (i % 32)) & 1, product, acc);
  }
  memcpy(out, acc, sizeof(acc));
}

static void mont_generator(const struct bn_mod *m, uint32_t *out)
{
  uint32_t g[BN_DIGITS];
  memset(g, 0, sizeof(g));
  g[0] = RADMIN_G;
  mont_mul(m, out, g, m->r2);
}

/* Convert from Montgomery form */
static void mont_store(const struct bn_mod *m, uint8_t *buf, const uint32_t *a)
{
  uint32_t one[BN_DIGITS];
  uint32_t v[BN_DIGITS];
  memset(one, 0, sizeof(one));
  one[0] = 1;
  mont_mul(m, v, a, one);
  bn_store(buf, v);
  SecureZeroMemory(v, sizeof(v));
}

/***************************************************************************
 * SRP-6a with SHA-1
 **************************************************************************/

/*
 * Curl_radmin_srp_start() creates the public value A from the random secret.
 *
 * @unittest 3429
 */
void Curl_radmin_srp_start(struct radmin_srp *srp)
{
  struct bn_mod m;
  uint32_t g[BN_DIGITS];
  uint32_t a[EXP_DIGITS];

  mont_init(&m);
  mont_generator(&m, g);
  bn_load(a, EXP_DIGITS, srp->secret, sizeof(srp->secret));
  mont_exp(&m, g, g, a, EXP_DIGITS);
  mont_store(&m, srp->A, g);
  SecureZeroMemory(a, sizeof(a));
}

/* Everything that has to be cleared afterwards */
struct srp_work {
  uint8_t inner[RADMIN_SHA1_LEN];
  uint8_t x[RADMIN_SHA1_LEN];
  uint8_t S[RADMIN_N_LEN];
  uint8_t K[2 * RADMIN_SHA1_LEN];
  uint32_t dx[RADMIN_SHA1_LEN / 4];
  uint32_t exp[EXP_DIGITS];
  uint32_t v[BN_DIGITS];
  uint32_t base[BN_DIGITS];
};

static CURLcode srp_calc(struct radmin_crypt *rc, struct radmin_srp *srp,
                         const uint8_t *user, size_t userlen,
                         const uint8_t *passwd, size_t passwdlen,
                         const uint8_t *salt, const uint8_t *B, size_t Blen,
                         struct srp_work *w)
{
  static const uint8_t counters[2][4] = { { 0, 0, 0, 0 }, { 0, 0, 0, 1 } };
  static const uint8_t generator = RADMIN_G;
  struct radmin_buf bufs[6];
  struct bn_mod m;
  uint8_t hash[RADMIN_SHA1_LEN];
  uint8_t hashN[RADMIN_SHA1_LEN];
  uint8_t hashuser[RADMIN_SHA1_LEN];
  uint8_t padded[RADMIN_N_LEN];
  uint32_t dB[BN_DIGITS];
  uint32_t dk[BN_DIGITS];
  uint32_t du[RADMIN_SHA1_LEN / 4];
  uint32_t tmp[BN_DIGITS];
  uint64_t carry;
  uint8_t any = 0;
  size_t i;
  size_t j;
  CURLcode result;

  mont_init(&m);

  /* B has to be in the range 1 to N - 1 */
  if(Blen > RADMIN_N_LEN)
    return CURLE_AUTH_ERROR;
  for(i = 0; i < Blen; i++)
    any |= B[i];
  bn_load(dB, BN_DIGITS, B, Blen);
  if(!any || !bn_sub(tmp, dB, m.n))
    return CURLE_AUTH_ERROR;

  /* x = SHA1(salt | SHA1(user | ":" | password)) */
  bufs[0].data = user;
  bufs[0].len = userlen;
  bufs[1].data = ":";
  bufs[1].len = 1;
  bufs[2].data = passwd;
  bufs[2].len = passwdlen;
  result = Curl_radmin_hash(rc, CALG_SHA1, bufs, 3, w->inner,
                            sizeof(w->inner));
  if(result)
    return result;
  bufs[0].data = salt;
  bufs[0].len = RADMIN_SALT_LEN;
  bufs[1].data = w->inner;
  bufs[1].len = sizeof(w->inner);
  result = Curl_radmin_hash(rc, CALG_SHA1, bufs, 2, w->x, sizeof(w->x));
  if(result)
    return result;
  bn_load(w->dx, CURL_ARRAYSIZE(w->dx), w->x, sizeof(w->x));

  /* v = g^x */
  mont_generator(&m, w->v);
  mont_exp(&m, w->v, w->v, w->dx, CURL_ARRAYSIZE(w->dx));

  /* k = SHA1(N | g), with g padded to the length of N */
  memset(padded, 0, sizeof(padded));
  padded[sizeof(padded) - 1] = RADMIN_G;
  bufs[0].data = radmin_N;
  bufs[0].len = RADMIN_N_LEN;
  bufs[1].data = padded;
  bufs[1].len = sizeof(padded);
  result = Curl_radmin_hash(rc, CALG_SHA1, bufs, 2, hash, sizeof(hash));
  if(result)
    return result;
  bn_load(dk, BN_DIGITS, hash, sizeof(hash));

  /* base = B - k * v, all in Montgomery form */
  mont_mul(&m, dk, dk, m.r2);
  mont_mul(&m, w->v, w->v, dk);
  mont_mul(&m, dB, dB, m.r2);
  {
    uint32_t borrow = bn_sub(w->base, dB, w->v);
    uint64_t sum = 0;
    for(i = 0; i < BN_DIGITS; i++) {
      sum += (uint64_t)w->base[i] + m.n[i];
      tmp[i] = (uint32_t)sum;
      sum >>= 32;
    }
    bn_select(w->base, borrow, tmp, w->base);
  }

  /* u = SHA1(A | B), both padded to the length of N */
  memset(padded, 0, sizeof(padded));
  memcpy(&padded[sizeof(padded) - Blen], B, Blen);
  bufs[0].data = srp->A;
  bufs[0].len = RADMIN_N_LEN;
  bufs[1].data = padded;
  bufs[1].len = sizeof(padded);
  result = Curl_radmin_hash(rc, CALG_SHA1, bufs, 2, hash, sizeof(hash));
  if(result)
    return result;
  any = 0;
  for(i = 0; i < sizeof(hash); i++)
    any |= hash[i];
  if(!any)
    return CURLE_AUTH_ERROR;
  bn_load(du, CURL_ARRAYSIZE(du), hash, sizeof(hash));

  /* exp = a + u * x */
  bn_load(w->exp, EXP_DIGITS, srp->secret, sizeof(srp->secret));
  for(i = 0; i < CURL_ARRAYSIZE(du); i++) {
    carry = 0;
    for(j = 0; i + j < EXP_DIGITS; j++) {
      uint64_t v = (uint64_t)w->exp[i + j] + carry;
      if(j < CURL_ARRAYSIZE(w->dx))
        v += (uint64_t)du[i] * w->dx[j];
      w->exp[i + j] = (uint32_t)v;
      carry = v >> 32;
    }
  }

  /* S = base^exp */
  mont_exp(&m, w->base, w->base, w->exp, EXP_DIGITS);
  mont_store(&m, w->S, w->base);

  /* K = SHA1(S | 0) | SHA1(S | 1), without zero bytes at the start of S */
  for(i = 0; (i < sizeof(w->S) - 1) && !w->S[i]; i++)
    ;
  bufs[0].data = &w->S[i];
  bufs[0].len = sizeof(w->S) - i;
  for(i = 0; !result && (i < 2); i++) {
    bufs[1].data = counters[i];
    bufs[1].len = sizeof(counters[i]);
    result = Curl_radmin_hash(rc, CALG_SHA1, bufs, 2,
                              &w->K[i * RADMIN_SHA1_LEN], RADMIN_SHA1_LEN);
  }
  if(result)
    return result;
  memcpy(srp->key, w->K, RADMIN_AES_KEY);

  /* proof = SHA1((SHA1(N) ^ SHA1(g)) | SHA1(user) | salt | A | B | K) */
  bufs[0].data = radmin_N;
  bufs[0].len = RADMIN_N_LEN;
  result = Curl_radmin_hash(rc, CALG_SHA1, bufs, 1, hashN, sizeof(hashN));
  if(!result) {
    bufs[0].data = &generator;
    bufs[0].len = 1;
    result = Curl_radmin_hash(rc, CALG_SHA1, bufs, 1, hash, sizeof(hash));
  }
  if(!result) {
    bufs[0].data = user;
    bufs[0].len = userlen;
    result = Curl_radmin_hash(rc, CALG_SHA1, bufs, 1, hashuser,
                              sizeof(hashuser));
  }
  if(result)
    return result;
  for(i = 0; i < sizeof(hashN); i++)
    hashN[i] ^= hash[i];
  bufs[0].data = hashN;
  bufs[0].len = sizeof(hashN);
  bufs[1].data = hashuser;
  bufs[1].len = sizeof(hashuser);
  bufs[2].data = salt;
  bufs[2].len = RADMIN_SALT_LEN;
  bufs[3].data = srp->A;
  bufs[3].len = RADMIN_N_LEN;
  bufs[4].data = B;
  bufs[4].len = Blen;
  bufs[5].data = w->K;
  bufs[5].len = sizeof(w->K);
  result = Curl_radmin_hash(rc, CALG_SHA1, bufs, 6, srp->proof,
                            sizeof(srp->proof));
  if(result)
    return result;

  /* expect = SHA1(A | proof | K) */
  bufs[0].data = srp->A;
  bufs[0].len = RADMIN_N_LEN;
  bufs[1].data = srp->proof;
  bufs[1].len = sizeof(srp->proof);
  bufs[2].data = w->K;
  bufs[2].len = sizeof(w->K);
  return Curl_radmin_hash(rc, CALG_SHA1, bufs, 3, srp->expect,
                          sizeof(srp->expect));
}

/*
 * Curl_radmin_srp_finish() calculates the key and the proofs.
 *
 * @unittest 3429
 */
CURLcode Curl_radmin_srp_finish(struct radmin_crypt *rc,
                                struct radmin_srp *srp,
                                const uint8_t *user, size_t userlen,
                                const uint8_t *passwd, size_t passwdlen,
                                const uint8_t salt[RADMIN_SALT_LEN],
                                const uint8_t *B, size_t Blen)
{
  struct srp_work work;
  CURLcode result = srp_calc(rc, srp, user, userlen, passwd, passwdlen,
                             salt, B, Blen, &work);
  SecureZeroMemory(&work, sizeof(work));
  return result;
}

#ifdef USE_WINDOWS_SSPI

/***************************************************************************
 * Login with a Windows account
 **************************************************************************/

SECURITY_STATUS Curl_radmin_sspi_start(struct radmin_sspi *rs,
                                       const char *user, const char *passwd)
{
  SEC_WINNT_AUTH_IDENTITY_EX identity;
  SECURITY_STATUS status;
  TimeStamp expiry;

  if(Curl_create_sspi_identity(user, passwd, &identity))
    return SEC_E_INSUFFICIENT_MEMORY;
  status = Curl_pSecFn->AcquireCredentialsHandle(
    NULL, CURL_UNCONST(TEXT(SP_NAME_NTLM)), SECPKG_CRED_OUTBOUND, NULL,
    &identity, NULL, NULL, &rs->cred, &expiry);
  if(identity.Password)
    SecureZeroMemory(CURL_UNCONST(identity.Password),
                     identity.PasswordLength * sizeof(TCHAR));
  Curl_sspi_free_identity(&identity);
  rs->have_cred = (status == SEC_E_OK);
  return status;
}

SECURITY_STATUS Curl_radmin_sspi_step(struct radmin_sspi *rs,
                                      const uint8_t *in, size_t inlen,
                                      uint8_t *out, size_t *outlen)
{
  SecBuffer inbuf;
  SecBuffer outbuf;
  SecBufferDesc indesc;
  SecBufferDesc outdesc;
  SECURITY_STATUS status;
  unsigned long attrs;
  TimeStamp expiry;

  inbuf.BufferType = SECBUFFER_TOKEN;
  inbuf.cbBuffer = (unsigned long)inlen;
  inbuf.pvBuffer = CURL_UNCONST(in);
  indesc.ulVersion = SECBUFFER_VERSION;
  indesc.cBuffers = 1;
  indesc.pBuffers = &inbuf;
  outbuf.BufferType = SECBUFFER_TOKEN;
  outbuf.cbBuffer = (unsigned long)*outlen;
  outbuf.pvBuffer = out;
  outdesc.ulVersion = SECBUFFER_VERSION;
  outdesc.cBuffers = 1;
  outdesc.pBuffers = &outbuf;

  /* the server can only encrypt the key for the connection if this is
     requested */
  status = Curl_pSecFn->InitializeSecurityContext(
    &rs->cred, in ? &rs->ctx : NULL, NULL,
    ISC_REQ_CONFIDENTIALITY | ISC_REQ_INTEGRITY | ISC_REQ_REPLAY_DETECT |
    ISC_REQ_SEQUENCE_DETECT, 0, SECURITY_NATIVE_DREP, in ? &indesc : NULL, 0,
    &rs->ctx, &outdesc, &attrs, &expiry);
  if((status == SEC_E_OK) || (status == SEC_I_CONTINUE_NEEDED))
    rs->have_ctx = TRUE;
  *outlen = outbuf.cbBuffer;
  return status;
}

SECURITY_STATUS Curl_radmin_sspi_key(struct radmin_sspi *rs,
                                     uint8_t key[RADMIN_AES_KEY],
                                     const uint8_t *signature, size_t len)
{
  uint8_t token[64];
  SecBuffer bufs[2];
  SecBufferDesc desc;
  unsigned long qop;

  if(len > sizeof(token))
    return SEC_E_INVALID_TOKEN;
  memcpy(token, signature, len);
  bufs[0].BufferType = SECBUFFER_DATA;
  bufs[0].cbBuffer = RADMIN_AES_KEY;
  bufs[0].pvBuffer = key;
  bufs[1].BufferType = SECBUFFER_TOKEN;
  bufs[1].cbBuffer = (unsigned long)len;
  bufs[1].pvBuffer = token;
  desc.ulVersion = SECBUFFER_VERSION;
  desc.cBuffers = 2;
  desc.pBuffers = bufs;
  return Curl_pSecFn->DecryptMessage(&rs->ctx, &desc, 0, &qop);
}

void Curl_radmin_sspi_cleanup(struct radmin_sspi *rs)
{
  if(rs->have_ctx)
    Curl_pSecFn->DeleteSecurityContext(&rs->ctx);
  if(rs->have_cred)
    Curl_pSecFn->FreeCredentialsHandle(&rs->cred);
  rs->have_ctx = FALSE;
  rs->have_cred = FALSE;
}

#endif /* USE_WINDOWS_SSPI */

#endif /* USE_RADMIN */
