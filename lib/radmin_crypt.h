#ifndef HEADER_CURL_RADMIN_CRYPT_H
#define HEADER_CURL_RADMIN_CRYPT_H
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

#include <wincrypt.h>

#include "curl_sspi.h"

#define RADMIN_SHA1_LEN   20
#define RADMIN_MD4_LEN    16
#define RADMIN_MD5_LEN    16
#define RADMIN_AES_BLOCK  16
#define RADMIN_AES_KEY    32
#define RADMIN_TAG_LEN    8

#define RADMIN_N_LEN      256 /* also the length of A and B */
#define RADMIN_SALT_LEN   32
#define RADMIN_SECRET_LEN 32 /* the random number behind A */

/* Handles of the Windows CryptoAPI. All zeroes is a valid unused state. The
   keys remember the last block for the chaining of the next message. */
struct radmin_crypt {
  HCRYPTPROV prov;
  HCRYPTKEY send_key;
  HCRYPTKEY recv_key;
};

/* a piece of the data to hash */
struct radmin_buf {
  const void *data;
  size_t len;
};

CURLcode Curl_radmin_crypt_init(struct radmin_crypt *rc);
void Curl_radmin_crypt_cleanup(struct radmin_crypt *rc);

CURLcode Curl_radmin_random(struct radmin_crypt *rc, uint8_t *buf, size_t len);

/* Hash a list of buffers with CALG_SHA1, CALG_MD4 or CALG_MD5 */
CURLcode Curl_radmin_hash(struct radmin_crypt *rc, ALG_ID alg,
                          const struct radmin_buf *bufs, size_t count,
                          uint8_t *out, size_t outlen);

/* AES-256-CBC. 'len' is a multiple of the block size. */
CURLcode Curl_radmin_set_key(struct radmin_crypt *rc,
                             const uint8_t key[RADMIN_AES_KEY],
                             const uint8_t send_iv[RADMIN_AES_BLOCK],
                             const uint8_t recv_iv[RADMIN_AES_BLOCK]);
CURLcode Curl_radmin_encrypt(struct radmin_crypt *rc, uint8_t *buf,
                             size_t len);
CURLcode Curl_radmin_decrypt(struct radmin_crypt *rc, uint8_t *buf,
                             size_t len);

/* The checksum of a message */
CURLcode Curl_radmin_tag(struct radmin_crypt *rc, const uint8_t *buf,
                         size_t len, uint8_t tag[RADMIN_TAG_LEN]);

/* SRP-6a */
struct radmin_srp {
  uint8_t secret[RADMIN_SECRET_LEN];
  uint8_t A[RADMIN_N_LEN];
  uint8_t key[RADMIN_AES_KEY];
  uint8_t proof[RADMIN_SHA1_LEN];  /* to send */
  uint8_t expect[RADMIN_SHA1_LEN]; /* the proof of the server */
};

bool Curl_radmin_group_ok(const uint8_t N[RADMIN_N_LEN], uint8_t g);
/* Calculate A from the secret */
void Curl_radmin_srp_start(struct radmin_srp *srp);
/* Calculate the key and the proofs. The name and the password are in UTF-16LE.
   'B' may come without the zero bytes at the start. Fails with
   CURLE_AUTH_ERROR if it is not acceptable. */
CURLcode Curl_radmin_srp_finish(struct radmin_crypt *rc,
                                struct radmin_srp *srp,
                                const uint8_t *user, size_t userlen,
                                const uint8_t *passwd, size_t passwdlen,
                                const uint8_t salt[RADMIN_SALT_LEN],
                                const uint8_t *B, size_t Blen);

#ifdef USE_WINDOWS_SSPI
#define RADMIN_MAX_TOKEN 4096 /* size of an NTLMSSP message */

/* A login with a Windows account. All zeroes is a valid unused state. */
struct radmin_sspi {
  CredHandle cred;
  CtxtHandle ctx;
  BIT(have_cred);
  BIT(have_ctx);
};

/* 'user' is in the format domain\user */
SECURITY_STATUS Curl_radmin_sspi_start(struct radmin_sspi *rs,
                                       const char *user, const char *passwd);
/* Create the next message for the server. 'in' is the message from the server
   or NULL at the start. 'outlen' is the size of the buffer and is set to the
   size of the message. */
SECURITY_STATUS Curl_radmin_sspi_step(struct radmin_sspi *rs,
                                      const uint8_t *in, size_t inlen,
                                      uint8_t *out, size_t *outlen);
/* Decrypt the key for the connection, 'key' is both input and output */
SECURITY_STATUS Curl_radmin_sspi_key(struct radmin_sspi *rs,
                                     uint8_t key[RADMIN_AES_KEY],
                                     const uint8_t *signature, size_t len);
void Curl_radmin_sspi_cleanup(struct radmin_sspi *rs);
#endif

/* Compare in constant time */
bool Curl_radmin_equal(const uint8_t *a, const uint8_t *b, size_t len);

#endif /* USE_RADMIN */

#endif /* HEADER_CURL_RADMIN_CRYPT_H */
