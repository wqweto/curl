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
#include "urldata.h"
#include "winfile.h"

#ifdef USE_WINFILE

#include "curl_trc.h"
#include "escape.h"
#include "parsedate.h"
#include "sendf.h"
#include "strcase.h"
#include "curlx/strdup.h"
#include "curlx/strparse.h"
#include "curlx/timeval.h"

#define WINFILE_MAX_PATH  (64 * 1024) /* in a command */
#define WINFILE_MAX_LINE  (17 * 1024 * 1024) /* a line of output */

/***************************************************************************
 * Commands
 *
 * The quote commands have the names and the syntax of the SFTP ones. What they
 * do exactly depends on the server: there is a single request to remove both
 * files and directories.
 **************************************************************************/

static const struct {
  const char *name;
  winfile_op op;
} winfile_ops[] = {
  { "mkdir", WINFILE_MKDIR },
  { "mtime", WINFILE_MTIME },
  { "rename", WINFILE_RENAME },
  { "rm", WINFILE_REMOVE },
  { "rmdir", WINFILE_REMOVE }
};

void Curl_winfile_free_cmds(struct winfile_cmd *cmd)
{
  while(cmd) {
    struct winfile_cmd *next = cmd->next;
    curlx_free(cmd->path);
    curlx_free(cmd->target);
    curlx_free(cmd);
    cmd = next;
  }
}

/* The name of the quote command */
const char *Curl_winfile_cmd_name(const struct winfile_cmd *cmd)
{
  size_t i;
  for(i = 0; i < CURL_ARRAYSIZE(winfile_ops); i++) {
    if(winfile_ops[i].op == cmd->op)
      return winfile_ops[i].name;
  }
  return "";
}

/* What a command does, for messages */
const char *Curl_winfile_cmd_verb(const struct winfile_cmd *cmd)
{
  switch(cmd->op) {
  case WINFILE_MKDIR:
    return "create";
  case WINFILE_RENAME:
    return "rename";
  case WINFILE_MTIME:
    return "set the time of";
  default:
    return "remove";
  }
}

/* Get the next parameter of a command. The escapes in quotes are those of the
   SFTP commands. */
static CURLcode winfile_param(const char **pp, struct dynbuf *out)
{
  const char *p = *pp;
  char quot = 0;

  curlx_str_passblanks(&p);
  if((*p == '\"') || (*p == '\''))
    quot = *p++;

  for(; *p && (quot ? (*p != quot) : !ISBLANK(*p)); p++) {
    CURLcode result;
    if(quot && (*p == '\\')) {
      p++;
      if((*p != '\'') && (*p != '\"') && (*p != '\\'))
        return CURLE_QUOTE_ERROR;
    }
    if(ISCNTRL(*p))
      return CURLE_QUOTE_ERROR;
    result = curlx_dyn_addn(out, p, 1);
    if(result)
      return result;
  }
  if(quot && (*p++ != quot))
    return CURLE_QUOTE_ERROR;
  if(*p && !ISBLANK(*p))
    return CURLE_QUOTE_ERROR;
  curlx_str_passblanks(&p);
  *pp = p;
  return curlx_dyn_len(out) ? CURLE_OK : CURLE_QUOTE_ERROR;
}

/* Get the path of a command in the format of the path in the URL: with forward
   slashes, one of them at the start */
static CURLcode winfile_cmd_path(const char **pp, char **ppath)
{
  struct dynbuf in;
  struct dynbuf out;
  const char *src;
  char *path = NULL;
  size_t len = 0;
  CURLcode result;

  curlx_dyn_init(&in, WINFILE_MAX_PATH);
  curlx_dyn_init(&out, WINFILE_MAX_PATH + 1);
  result = winfile_param(pp, &in);
  if(result)
    goto out;

  src = curlx_dyn_ptr(&in);
  if((*src != '/') && (*src != '\\')) {
    /* without a slash it has to start with a drive, for an absolute path */
    if(!ISALPHA(*src) || (src[1] != ':') ||
       ((src[2] != '/') && (src[2] != '\\'))) {
      result = CURLE_QUOTE_ERROR;
      goto out;
    }
    result = curlx_dyn_addn(&out, "/", 1);
  }
  if(!result)
    result = curlx_dyn_addn(&out, src, curlx_dyn_len(&in));
  if(result)
    goto out;

  path = curlx_dyn_ptr(&out);
  for(len = 0; path[len]; len++) {
    if(path[len] == '\\')
      path[len] = '/';
  }
  while((len > 1) && (path[len - 1] == '/'))
    len--;
  /* not for a drive or the root */
  if((len < 2) || (path[len - 1] == ':'))
    result = CURLE_QUOTE_ERROR;
out:
  curlx_dyn_free(&in);
  if(result)
    curlx_dyn_free(&out);
  else {
    path[len] = 0;
    *ppath = path;
  }
  return result;
}

static CURLcode winfile_cmd_date(const char **pp, time_t *pdate)
{
  struct dynbuf in;
  CURLcode result;
  curlx_dyn_init(&in, WINFILE_MAX_PATH);
  result = winfile_param(pp, &in);
  if(!result && Curl_getdate_capped(curlx_dyn_ptr(&in), pdate))
    result = CURLE_QUOTE_ERROR;
  curlx_dyn_free(&in);
  return result;
}

static void winfile_append(struct winfile_cmd **plist, struct winfile_cmd *cmd)
{
  while(*plist)
    plist = &(*plist)->next;
  *plist = cmd;
}

/* Parse the commands that the user wants and add them to a list. All of them
   are verified before the first one is sent. */
CURLcode Curl_winfile_parse_cmds(struct Curl_easy *data, const char *proto,
                                 bool can_mtime, struct Curl_frzn_strs *strs,
                                 struct winfile_cmd **plist)
{
  size_t i;

  for(i = 0; i < Curl_frzn_strs_count(strs); i++) {
    const char *line = Curl_frzn_strs_get_str(strs, i);
    const char *p;
    struct winfile_cmd *cmd;
    bool acceptfail = FALSE;
    size_t len;
    size_t n;
    CURLcode result = CURLE_OK;

    if(*line == '*') {
      acceptfail = TRUE;
      line++;
    }
    len = strcspn(line, " \t");
    for(n = 0; n < CURL_ARRAYSIZE(winfile_ops); n++) {
      if((strlen(winfile_ops[n].name) == len) &&
         !memcmp(line, winfile_ops[n].name, len))
        break;
    }
    if((n == CURL_ARRAYSIZE(winfile_ops)) ||
       ((winfile_ops[n].op == WINFILE_MTIME) && !can_mtime)) {
      failf(data, "Unknown %s command '%s'", proto, line);
      return CURLE_QUOTE_ERROR;
    }

    cmd = curlx_calloc(1, sizeof(*cmd));
    if(!cmd)
      return CURLE_OUT_OF_MEMORY;
    cmd->op = winfile_ops[n].op;
    cmd->acceptfail = acceptfail;

    p = line + len;
    if(cmd->op == WINFILE_MTIME)
      result = winfile_cmd_date(&p, &cmd->mtime);
    if(!result)
      result = winfile_cmd_path(&p, &cmd->path);
    if(!result && (cmd->op == WINFILE_RENAME))
      result = winfile_cmd_path(&p, &cmd->target);
    if(!result && *p)
      result = CURLE_QUOTE_ERROR;
    if(result) {
      if(result == CURLE_QUOTE_ERROR)
        failf(data, "Bad parameters of %s command '%s', %s", proto, line,
              (cmd->op == WINFILE_MTIME) ?
              "a date and an absolute path are required" :
              "absolute paths are required");
      Curl_winfile_free_cmds(cmd);
      return result;
    }
    winfile_append(plist, cmd);
  }
  return CURLE_OK;
}

/* Add commands that create the directories in the path of a file. They may
   fail, as they do for directories that exist. */
CURLcode Curl_winfile_add_dirs(const char *path, struct winfile_cmd **plist)
{
  const char *p = path + 1;

  /* skip the drive or the names of the server and the share */
  if(*p == '/') {
    p = strchr(p + 1, '/');
    if(p)
      p = strchr(p + 1, '/');
  }
  else if(*p && (p[1] == ':'))
    p += 2;

  while(p && *p) {
    p = strchr(p + 1, '/');
    if(p && (p[-1] != '/')) {
      struct winfile_cmd *cmd = curlx_calloc(1, sizeof(*cmd));
      if(!cmd)
        return CURLE_OUT_OF_MEMORY;
      cmd->op = WINFILE_MKDIR;
      cmd->acceptfail = TRUE;
      cmd->path = curlx_memdup0(path, (size_t)(p - path));
      if(!cmd->path) {
        curlx_free(cmd);
        return CURLE_OUT_OF_MEMORY;
      }
      winfile_append(plist, cmd);
    }
  }
  return CURLE_OK;
}

/***************************************************************************
 * Conversions
 **************************************************************************/

/* Get the file name out of the URL. A directory has a slash at the end, which
   is removed. */
CURLcode Curl_winfile_url_path(struct Curl_easy *data, const char *proto,
                               char **ppath, bool *pisdir)
{
  size_t len = 0;
  char *path = NULL;
  CURLcode result = Curl_urldecode(data->state.up.path, 0, &path, &len,
                                   REJECT_CTRL);
  *pisdir = FALSE;
  if(!result && (!len || (path[0] != '/'))) {
    curlx_safefree(path);
    result = CURLE_URL_MALFORMAT;
  }
  if(result) {
    failf(data, "Bad path in %s URL", proto);
    return result;
  }
  if(path[len - 1] == '/') {
    *pisdir = TRUE;
    while((len > 1) && (path[len - 1] == '/'))
      path[--len] = 0;
  }
  *ppath = path;
  return CURLE_OK;
}

/* Convert the path to the format of Windows: "/C:/dir/file" to "C:\dir\file"
   and "//server/share" to "\\server\share" */
char *Curl_winfile_winpath(const char *src, bool isdir)
{
  size_t len;
  size_t i;
  char *path;

  if(src[1] != '/')
    src++; /* otherwise this is the start of a network path */
  len = strlen(src);
  path = curlx_malloc(len + 2);
  if(!path)
    return NULL;
  for(i = 0; i < len; i++)
    path[i] = (char)((src[i] == '/') ? '\\' : src[i]);
  if(isdir && len)
    path[i++] = '\\';
  path[i] = 0;
  return path;
}

/* Convert UTF-16 up to a null character. Returns the length of the UTF-8
   text, which is at most three bytes for a unit. */
size_t Curl_winfile_utf8(const uint8_t *p, size_t units, bool bigendian,
                         char *out)
{
  unsigned char *o = (unsigned char *)out;
  const size_t hi = bigendian ? 0 : 1;
  const size_t lo = bigendian ? 1 : 0;
  size_t i;
  for(i = 0; i < units; i++) {
    uint32_t c = p[(i * 2) + lo] | ((uint32_t)p[(i * 2) + hi] << 8);
    if(!c)
      break;
    if((c >= 0xD800) && (c < 0xE000)) {
      uint32_t low = 0;
      if((c < 0xDC00) && (i + 1 < units))
        low = p[(i * 2) + 2 + lo] | ((uint32_t)p[(i * 2) + 2 + hi] << 8);
      if((low >= 0xDC00) && (low < 0xE000)) {
        c = 0x10000 + ((c - 0xD800) << 10) + (low - 0xDC00);
        *o++ = (unsigned char)(0xF0 | (c >> 18));
        *o++ = (unsigned char)(0x80 | ((c >> 12) & 0x3F));
        *o++ = (unsigned char)(0x80 | ((c >> 6) & 0x3F));
        *o++ = (unsigned char)(0x80 | (c & 0x3F));
        i++;
        continue;
      }
      c = 0xFFFD; /* replacement character */
    }
    if(c < 0x80)
      *o++ = (unsigned char)c;
    else {
      if(c < 0x800)
        *o++ = (unsigned char)(0xC0 | (c >> 6));
      else {
        *o++ = (unsigned char)(0xE0 | (c >> 12));
        *o++ = (unsigned char)(0x80 | ((c >> 6) & 0x3F));
      }
      *o++ = (unsigned char)(0x80 | (c & 0x3F));
    }
  }
  return (size_t)(o - (unsigned char *)out);
}

/* Convert a Windows FILETIME: units of 100 nanoseconds since 1601 */
time_t Curl_winfile_time(uint64_t filetime)
{
  curl_off_t secs = (curl_off_t)(filetime / 10000000) - 11644473600LL;
  if(secs < 0)
    return 0;
#if SIZEOF_TIME_T < 8
  if(secs > TIME_T_MAX)
    return TIME_T_MAX;
#endif
  return (time_t)secs;
}

/***************************************************************************
 * Output and input
 **************************************************************************/

/* Write a directory entry in a format similar to "ls -l" */
CURLcode Curl_winfile_write_entry(struct Curl_easy *data, const char *owner,
                                  const struct winfile_entry *e, time_t now)
{
  struct dynbuf line;
  size_t namepos;
  CURLcode result = CURLE_OK;

  curlx_dyn_init(&line, WINFILE_MAX_LINE);
  if(!data->state.list_only) {
    struct tm tm;
    char when[16];
    if(curlx_gmtime(e->mtime, &tm)) {
      memset(&tm, 0, sizeof(tm));
      tm.tm_mday = 1;
      tm.tm_year = 70;
    }
    /* show the year instead of the time when it is more than about half a
       year away */
    if((e->mtime <= now) && (now - e->mtime < (time_t)180 * 24 * 3600))
      curl_msnprintf(when, sizeof(when), "%02d:%02d", tm.tm_hour, tm.tm_min);
    else
      curl_msnprintf(when, sizeof(when), "%5d", tm.tm_year + 1900);
    result = curlx_dyn_addf(&line, "%s    1 %-8s %-8s %12" FMT_OFF_T
                            " %s %2d %s ",
                            e->dir ? "drwxrwxrwx" : "-rw-rw-rw-",
                            owner, owner, e->size, Curl_month[tm.tm_mon],
                            tm.tm_mday, when);
  }
  namepos = curlx_dyn_len(&line);
  if(!result)
    result = curlx_dyn_addn(&line, e->name, e->namelen);
  if(!result)
    result = curlx_dyn_addn(&line, "\n", 1);
  if(!result) {
    /* one entry is always one line */
    char *p = curlx_dyn_ptr(&line);
    size_t len = curlx_dyn_len(&line);
    size_t i;
    for(i = namepos; i < len - 1; i++) {
      if((unsigned char)p[i] < ' ')
        p[i] = '?';
    }
    result = Curl_client_write(data, CLIENTWRITE_BODY, p, len);
  }
  curlx_dyn_free(&line);
  return result;
}

/* As for FTP, headers are always part of the output */
static CURLcode winfile_write_header(struct Curl_easy *data, const char *buf,
                                     size_t len)
{
  CURLcode result;
  bool save = (bool)data->set.include_header;
  data->set.include_header = TRUE;
  result = Curl_client_write(data, CLIENTWRITE_HEADER, buf, len);
  data->set.include_header = save;
  return result;
}

/* Show the properties of a file as headers, like for FTP and FILE */
CURLcode Curl_winfile_write_headers(struct Curl_easy *data, bool dir,
                                    curl_off_t size, time_t mtime)
{
  CURLcode result = CURLE_OK;
  struct tm tm;
  char header[80];
  size_t len;

  if(!dir) {
    len = curl_msnprintf(header, sizeof(header),
                         "Content-Length: %" FMT_OFF_T "\r\n", size);
    result = winfile_write_header(data, header, len);
  }
  if(!result && mtime && !curlx_gmtime(mtime, &tm)) {
    /* format: "Tue, 15 Nov 1994 12:45:26 GMT" */
    len = curl_msnprintf(header, sizeof(header),
                         "Last-Modified: %s, %02d %s %4d %02d:%02d:%02d "
                         "GMT\r\n",
                         Curl_wkday[tm.tm_wday ? tm.tm_wday - 1 : 6],
                         tm.tm_mday, Curl_month[tm.tm_mon],
                         tm.tm_year + 1900, tm.tm_hour, tm.tm_min, tm.tm_sec);
    result = winfile_write_header(data, header, len);
  }
  return result;
}

/* Read from the start of the data to upload, the part that the server has
   already */
CURLcode Curl_winfile_read(struct Curl_easy *data, char *buf, size_t len)
{
  while(len) {
    struct Curl_mapi_guard guard;
    size_t nread;
    CURL_CBAPI_START(&guard, data, easy_fread_func);
    nread = data->state.fread_func(buf, 1, len, data->state.in);
    CURL_CBAPI_END(&guard);
    if(!nread || (nread > len)) {
      /* the special return codes are larger than any valid size */
      failf(data, "Failed to read the data that is uploaded already");
      return CURLE_READ_ERROR;
    }
    buf += nread;
    len -= nread;
  }
  return CURLE_OK;
}

/* Skip the first part of the data to upload */
CURLcode Curl_winfile_seek(struct Curl_easy *data, curl_off_t offset)
{
  int seekerr = CURL_SEEKFUNC_CANTSEEK;

  if(data->set.seek_func) {
    struct Curl_mapi_guard guard;
    CURL_CBAPI_START(&guard, data, easy_seek_func);
    seekerr = data->set.seek_func(data->set.seek_client, offset, SEEK_SET);
    CURL_CBAPI_END(&guard);
  }
  if(seekerr == CURL_SEEKFUNC_CANTSEEK) {
    while(offset > 0) {
      char scratch[4 * 1024];
      size_t len = (offset > (curl_off_t)sizeof(scratch)) ?
        sizeof(scratch) : curlx_sotouz(offset);
      CURLcode result = Curl_winfile_read(data, scratch, len);
      if(result)
        return result;
      offset -= (curl_off_t)len;
    }
  }
  else if(seekerr != CURL_SEEKFUNC_OK) {
    failf(data, "Could not seek stream");
    return CURLE_READ_ERROR;
  }
  return CURLE_OK;
}

#endif /* USE_WINFILE */
