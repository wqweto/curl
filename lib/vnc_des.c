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

#ifndef CURL_DISABLE_VNC

#include "vnc_des.h"

/* A plain implementation of the DES block encryption as described in FIPS
   46-3. The RFB "VNC authentication" encrypts two blocks per connection, this
   is therefore written for size and not for speed. DES offers no real
   protection, do not use this for anything else.

   The bit numbers in all tables start with 1 for the most significant bit. */

/* initial permutation */
static const uint8_t des_ip[64] = {
  58, 50, 42, 34, 26, 18, 10,  2,
  60, 52, 44, 36, 28, 20, 12,  4,
  62, 54, 46, 38, 30, 22, 14,  6,
  64, 56, 48, 40, 32, 24, 16,  8,
  57, 49, 41, 33, 25, 17,  9,  1,
  59, 51, 43, 35, 27, 19, 11,  3,
  61, 53, 45, 37, 29, 21, 13,  5,
  63, 55, 47, 39, 31, 23, 15,  7
};

/* final permutation */
static const uint8_t des_fp[64] = {
  40,  8, 48, 16, 56, 24, 64, 32,
  39,  7, 47, 15, 55, 23, 63, 31,
  38,  6, 46, 14, 54, 22, 62, 30,
  37,  5, 45, 13, 53, 21, 61, 29,
  36,  4, 44, 12, 52, 20, 60, 28,
  35,  3, 43, 11, 51, 19, 59, 27,
  34,  2, 42, 10, 50, 18, 58, 26,
  33,  1, 41,  9, 49, 17, 57, 25
};

/* expansion of a half block */
static const uint8_t des_e[48] = {
  32,  1,  2,  3,  4,  5,
   4,  5,  6,  7,  8,  9,
   8,  9, 10, 11, 12, 13,
  12, 13, 14, 15, 16, 17,
  16, 17, 18, 19, 20, 21,
  20, 21, 22, 23, 24, 25,
  24, 25, 26, 27, 28, 29,
  28, 29, 30, 31, 32,  1
};

/* permutation of the S-box output */
static const uint8_t des_p[32] = {
  16,  7, 20, 21, 29, 12, 28, 17,
   1, 15, 23, 26,  5, 18, 31, 10,
   2,  8, 24, 14, 32, 27,  3,  9,
  19, 13, 30,  6, 22, 11,  4, 25
};

/* key schedule, permuted choice 1 */
static const uint8_t des_pc1[56] = {
  57, 49, 41, 33, 25, 17,  9,
   1, 58, 50, 42, 34, 26, 18,
  10,  2, 59, 51, 43, 35, 27,
  19, 11,  3, 60, 52, 44, 36,
  63, 55, 47, 39, 31, 23, 15,
   7, 62, 54, 46, 38, 30, 22,
  14,  6, 61, 53, 45, 37, 29,
  21, 13,  5, 28, 20, 12,  4
};

/* key schedule, permuted choice 2 */
static const uint8_t des_pc2[48] = {
  14, 17, 11, 24,  1,  5,
   3, 28, 15,  6, 21, 10,
  23, 19, 12,  4, 26,  8,
  16,  7, 27, 20, 13,  2,
  41, 52, 31, 37, 47, 55,
  30, 40, 51, 45, 33, 48,
  44, 49, 39, 56, 34, 53,
  46, 42, 50, 36, 29, 32
};

/* the S-boxes, four rows of 16 values in each */
static const uint8_t des_sbox[8][64] = {
  {
    14,  4, 13,  1,  2, 15, 11,  8,  3, 10,  6, 12,  5,  9,  0,  7,
     0, 15,  7,  4, 14,  2, 13,  1, 10,  6, 12, 11,  9,  5,  3,  8,
     4,  1, 14,  8, 13,  6,  2, 11, 15, 12,  9,  7,  3, 10,  5,  0,
    15, 12,  8,  2,  4,  9,  1,  7,  5, 11,  3, 14, 10,  0,  6, 13
  },
  {
    15,  1,  8, 14,  6, 11,  3,  4,  9,  7,  2, 13, 12,  0,  5, 10,
     3, 13,  4,  7, 15,  2,  8, 14, 12,  0,  1, 10,  6,  9, 11,  5,
     0, 14,  7, 11, 10,  4, 13,  1,  5,  8, 12,  6,  9,  3,  2, 15,
    13,  8, 10,  1,  3, 15,  4,  2, 11,  6,  7, 12,  0,  5, 14,  9
  },
  {
    10,  0,  9, 14,  6,  3, 15,  5,  1, 13, 12,  7, 11,  4,  2,  8,
    13,  7,  0,  9,  3,  4,  6, 10,  2,  8,  5, 14, 12, 11, 15,  1,
    13,  6,  4,  9,  8, 15,  3,  0, 11,  1,  2, 12,  5, 10, 14,  7,
     1, 10, 13,  0,  6,  9,  8,  7,  4, 15, 14,  3, 11,  5,  2, 12
  },
  {
     7, 13, 14,  3,  0,  6,  9, 10,  1,  2,  8,  5, 11, 12,  4, 15,
    13,  8, 11,  5,  6, 15,  0,  3,  4,  7,  2, 12,  1, 10, 14,  9,
    10,  6,  9,  0, 12, 11,  7, 13, 15,  1,  3, 14,  5,  2,  8,  4,
     3, 15,  0,  6, 10,  1, 13,  8,  9,  4,  5, 11, 12,  7,  2, 14
  },
  {
     2, 12,  4,  1,  7, 10, 11,  6,  8,  5,  3, 15, 13,  0, 14,  9,
    14, 11,  2, 12,  4,  7, 13,  1,  5,  0, 15, 10,  3,  9,  8,  6,
     4,  2,  1, 11, 10, 13,  7,  8, 15,  9, 12,  5,  6,  3,  0, 14,
    11,  8, 12,  7,  1, 14,  2, 13,  6, 15,  0,  9, 10,  4,  5,  3
  },
  {
    12,  1, 10, 15,  9,  2,  6,  8,  0, 13,  3,  4, 14,  7,  5, 11,
    10, 15,  4,  2,  7, 12,  9,  5,  6,  1, 13, 14,  0, 11,  3,  8,
     9, 14, 15,  5,  2,  8, 12,  3,  7,  0,  4, 10,  1, 13, 11,  6,
     4,  3,  2, 12,  9,  5, 15, 10, 11, 14,  1,  7,  6,  0,  8, 13
  },
  {
     4, 11,  2, 14, 15,  0,  8, 13,  3, 12,  9,  7,  5, 10,  6,  1,
    13,  0, 11,  7,  4,  9,  1, 10, 14,  3,  5, 12,  2, 15,  8,  6,
     1,  4, 11, 13, 12,  3,  7, 14, 10, 15,  6,  8,  0,  5,  9,  2,
     6, 11, 13,  8,  1,  4, 10,  7,  9,  5,  0, 15, 14,  2,  3, 12
  },
  {
    13,  2,  8,  4,  6, 15, 11,  1, 10,  9,  3, 14,  5,  0, 12,  7,
     1, 15, 13,  8, 10,  3,  7,  4, 12,  5,  6, 11,  0, 14,  9,  2,
     7, 11,  4,  1,  9, 12, 14,  2,  0,  6, 10, 13, 15,  3,  5,  8,
     2,  1, 14,  7,  4, 10,  8, 13, 15, 12,  9,  0,  3,  5,  6, 11
  }
};

/* Build a value out of the bits of 'in', which has 'inbits' bits, in the
   order given by the table */
static uint64_t des_permute(uint64_t in, unsigned int inbits,
                            const uint8_t *table, size_t tablelen)
{
  uint64_t out = 0;
  size_t i;
  for(i = 0; i < tablelen; i++)
    out = (out << 1) | ((in >> (inbits - table[i])) & 1);
  return out;
}

static uint32_t des_rol28(uint32_t v, unsigned int n)
{
  return ((v << n) | (v >> (28 - n))) & 0x0fffffff;
}

static uint32_t des_round(uint32_t half, uint64_t subkey)
{
  uint64_t x = des_permute(half, 32, des_e, sizeof(des_e)) ^ subkey;
  uint32_t out = 0;
  int i;
  for(i = 0; i < 8; i++) {
    unsigned int six = (unsigned int)(x >> (42 - (i * 6))) & 0x3f;
    unsigned int row = ((six >> 4) & 2) | (six & 1);
    unsigned int col = (six >> 1) & 0x0f;
    out = (out << 4) | des_sbox[i][(row * 16) + col];
  }
  return (uint32_t)des_permute(out, 32, des_p, sizeof(des_p));
}

static uint64_t des_load(const uint8_t *buf)
{
  uint64_t v = 0;
  int i;
  for(i = 0; i < VNC_DES_BLOCK; i++)
    v = (v << 8) | buf[i];
  return v;
}

/*
 * Curl_vnc_des() encrypts a single block.
 *
 * @unittest 3428
 */
void Curl_vnc_des(const uint8_t key[VNC_DES_BLOCK],
                  const uint8_t in[VNC_DES_BLOCK],
                  uint8_t out[VNC_DES_BLOCK])
{
  uint64_t k = des_permute(des_load(key), 64, des_pc1, sizeof(des_pc1));
  uint64_t b = des_permute(des_load(in), 64, des_ip, sizeof(des_ip));
  uint32_t c = (uint32_t)(k >> 28);
  uint32_t d = (uint32_t)k & 0x0fffffff;
  uint32_t l = (uint32_t)(b >> 32);
  uint32_t r = (uint32_t)(b & 0xffffffff);
  int i;

  for(i = 0; i < 16; i++) {
    /* rotate by one in the rounds 1, 2, 9 and 16, otherwise by two */
    unsigned int n = (i < 2 || i == 8 || i == 15) ? 1 : 2;
    uint32_t tmp = r;
    c = des_rol28(c, n);
    d = des_rol28(d, n);
    r = l ^ des_round(r, des_permute(((uint64_t)c << 28) | d, 56,
                                     des_pc2, sizeof(des_pc2)));
    l = tmp;
  }
  b = des_permute(((uint64_t)r << 32) | l, 64, des_fp, sizeof(des_fp));
  for(i = VNC_DES_BLOCK - 1; i >= 0; i--) {
    out[i] = (uint8_t)(b & 0xff);
    b >>= 8;
  }
}

/*
 * Curl_vnc_auth() creates the response to a VNC authentication challenge. The
 * key is the first eight bytes of the password, padded with zeroes, where the
 * order of the bits is reversed in every byte.
 *
 * @unittest 3428
 */
void Curl_vnc_auth(const char *passwd,
                   const uint8_t challenge[VNC_CHALLENGE_LEN],
                   uint8_t response[VNC_CHALLENGE_LEN])
{
  uint8_t key[VNC_DES_BLOCK];
  size_t i;

  memset(key, 0, sizeof(key));
  for(i = 0; i < sizeof(key) && passwd[i]; i++) {
    unsigned int c = (unsigned char)passwd[i];
    int bit;
    for(bit = 0; bit < 8; bit++) {
      key[i] = (uint8_t)((key[i] << 1) | (c & 1));
      c >>= 1;
    }
  }
  Curl_vnc_des(key, challenge, response);
  Curl_vnc_des(key, &challenge[VNC_DES_BLOCK], &response[VNC_DES_BLOCK]);
  curlx_memzero(key, sizeof(key));
}

#endif /* CURL_DISABLE_VNC */
