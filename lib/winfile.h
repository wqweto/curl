#ifndef HEADER_CURL_WINFILE_H
#define HEADER_CURL_WINFILE_H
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

/* Code shared by the protocols that transfer files of a remote Windows
   computer: VNC and Radmin */
#if !defined(CURL_DISABLE_VNC) || defined(USE_RADMIN)
#define USE_WINFILE

struct Curl_frzn_strs;

typedef enum {
  WINFILE_MKDIR,
  WINFILE_REMOVE,
  WINFILE_RENAME,
  WINFILE_MTIME
} winfile_op;

/* a command for the server, not a transfer */
struct winfile_cmd {
  struct winfile_cmd *next;
  char *path;
  char *target;              /* the new name for WINFILE_RENAME */
  time_t mtime;              /* the new time for WINFILE_MTIME */
  winfile_op op;
  BIT(acceptfail);           /* continue if it fails */
};

/* a directory entry */
struct winfile_entry {
  curl_off_t size;
  time_t mtime;
  const char *name;          /* not null-terminated */
  size_t namelen;
  bool dir;
};

void Curl_winfile_free_cmds(struct winfile_cmd *cmd);
CURLcode Curl_winfile_parse_cmds(struct Curl_easy *data, const char *proto,
                                 bool can_mtime, struct Curl_frzn_strs *strs,
                                 struct winfile_cmd **plist);
const char *Curl_winfile_cmd_name(const struct winfile_cmd *cmd);
const char *Curl_winfile_cmd_verb(const struct winfile_cmd *cmd);
CURLcode Curl_winfile_add_dirs(const char *path, struct winfile_cmd **plist);

CURLcode Curl_winfile_url_path(struct Curl_easy *data, const char *proto,
                               char **ppath, bool *pisdir);
char *Curl_winfile_winpath(const char *src, bool isdir);
size_t Curl_winfile_utf8(const uint8_t *p, size_t units, bool bigendian,
                         char *out);
time_t Curl_winfile_time(uint64_t filetime);

CURLcode Curl_winfile_write_entry(struct Curl_easy *data, const char *owner,
                                  const struct winfile_entry *e, time_t now);
CURLcode Curl_winfile_write_headers(struct Curl_easy *data, bool dir,
                                    curl_off_t size, time_t mtime);
CURLcode Curl_winfile_seek(struct Curl_easy *data, curl_off_t offset);
CURLcode Curl_winfile_read(struct Curl_easy *data, char *buf, size_t len);

#endif /* !CURL_DISABLE_VNC || USE_RADMIN */

#endif /* HEADER_CURL_WINFILE_H */
