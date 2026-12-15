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
#include "unitcheck.h"

#include "vnc_des.h"

static CURLcode test_unit3428(const char *arg)
{
  UNITTEST_BEGIN_SIMPLE

#ifndef CURL_DISABLE_VNC
  struct auth_case {
    const char *passwd;
    uint8_t response[VNC_CHALLENGE_LEN];
  };
  static const struct auth_case cases[] = {
    { "0000",
      { 0x45, 0x90, 0x4e, 0x24, 0xf3, 0xc6, 0x92, 0x8b,
        0x5a, 0xd0, 0x25, 0x44, 0x8e, 0x00, 0xde, 0x3b } },
    { "secret",
      { 0xee, 0x22, 0x53, 0x9f, 0x33, 0xa5, 0x98, 0x3e,
        0xc1, 0x2f, 0x9c, 0x2e, 0xdb, 0xc9, 0x95, 0xdd } },
    /* only the first eight bytes count */
    { "longerthan8",
      { 0x76, 0x54, 0x38, 0x20, 0xb2, 0xc3, 0x58, 0xfe,
        0x35, 0x90, 0x83, 0xc1, 0x92, 0xfa, 0x77, 0xc9 } },
    { "longerth",
      { 0x76, 0x54, 0x38, 0x20, 0xb2, 0xc3, 0x58, 0xfe,
        0x35, 0x90, 0x83, 0xc1, 0x92, 0xfa, 0x77, 0xc9 } },
    { "",
      { 0x49, 0x1e, 0x89, 0x0d, 0xe9, 0xac, 0xe9, 0x32,
        0x83, 0x8a, 0x49, 0x79, 0x2f, 0x22, 0x13, 0xf3 } }
  };
  static const uint8_t key[VNC_DES_BLOCK] = {
    0x13, 0x34, 0x57, 0x79, 0x9b, 0xbc, 0xdf, 0xf1
  };
  static const uint8_t plain[VNC_DES_BLOCK] = {
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef
  };
  static const uint8_t crypted[VNC_DES_BLOCK] = {
    0x85, 0xe8, 0x13, 0x54, 0x0f, 0x0a, 0xb4, 0x05
  };
  uint8_t block[VNC_DES_BLOCK];
  uint8_t challenge[VNC_CHALLENGE_LEN];
  uint8_t response[VNC_CHALLENGE_LEN];
  size_t i;

  Curl_vnc_des(key, plain, block);
  fail_unless(!memcmp(block, crypted, sizeof(block)), "wrong DES output");

  for(i = 0; i < sizeof(challenge); i++)
    challenge[i] = (uint8_t)i;

  for(i = 0; i < CURL_ARRAYSIZE(cases); i++) {
    Curl_vnc_auth(cases[i].passwd, challenge, response);
    if(memcmp(response, cases[i].response, sizeof(response))) {
      curl_mfprintf(stderr, "password '%s'\n", cases[i].passwd);
      fail("wrong VNC authentication response");
    }
  }
#endif

  UNITTEST_END_SIMPLE
}
