#ifndef HEADER_CURL_VNC_DES_H
#define HEADER_CURL_VNC_DES_H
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

#define VNC_DES_BLOCK     8
#define VNC_CHALLENGE_LEN 16

void Curl_vnc_des(const uint8_t key[VNC_DES_BLOCK],
                  const uint8_t in[VNC_DES_BLOCK],
                  uint8_t out[VNC_DES_BLOCK]);

void Curl_vnc_auth(const char *passwd,
                   const uint8_t challenge[VNC_CHALLENGE_LEN],
                   uint8_t response[VNC_CHALLENGE_LEN]);

#endif /* CURL_DISABLE_VNC */

#endif /* HEADER_CURL_VNC_DES_H */
