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
/*
 * File transfer with Radmin Server 3.x
 *
 * There are two ways to log in: SRP with a Radmin user and NTLMSSP with a
 * Windows account. A user name with a backslash selects the second one.
 *
 * After the login everything is encrypted. A request is a list of
 * type-length-value fields, compressed on its own. The server keeps no state
 * between requests: reads and writes have the path and an offset. It replies
 * in order, so that there can be several requests in flight.
 */
#include "curl_setup.h"
#include "urldata.h"

#ifdef USE_RADMIN

#include <zlib.h>

#include "curl_trc.h"
#include "cfilters.h"
#include "connect.h"
#include "creds.h"
#include "curl_range.h"
#include "multiif.h"
#include "progress.h"
#include "select.h"
#include "sendf.h"
#include "strcase.h"
#include "strerror.h"
#include "transfer.h"
#include "url.h"
#include "radmin.h"
#include "radmin_crypt.h"
#include "winfile.h"

/* meta keys for storing protocol meta at the connection and the easy handle */
#define CURL_META_RADMIN_CONN   "meta:proto:radmin:conn"
#define CURL_META_RADMIN_EASY   "meta:proto:radmin:easy"

/* fields of the login messages */
#define SRP_SEQUENCE      0x1000
#define SRP_USER          0x2000
#define SRP_N             0x3000
#define SRP_G             0x4000
#define SRP_SALT          0x5000
#define SRP_PUBLIC        0x6000
#define SRP_PROOF         0x7000

/* fields of the key after a login with a Windows account */
#define NTLM_KEY          0x10
#define NTLM_SIGNATURE    0x20

/* messages of the login with a Windows account */
#define RADMIN_MSG_NTLM       0x1F
#define RADMIN_MSG_KEY_SIGNED 0x2B
#define RADMIN_MSG_KEY        0x2D

/* messages after the login */
#define RADMIN_MSG_AUTH       0x1A
#define RADMIN_MSG_CIPHER     0x2E
#define RADMIN_MSG_AUTH_ERROR 0x2F
#define RADMIN_MSG_FILES      0x35

/* file transfer commands */
#define RADMIN_CMD_READ   0x05
#define RADMIN_CMD_WRITE  0x06
#define RADMIN_CMD_REMOVE 0x20
#define RADMIN_CMD_LIST   0x21
#define RADMIN_CMD_MKDIR  0x22
#define RADMIN_CMD_RENAME 0x23
#define RADMIN_CMD_ATTRS  0x24
#define RADMIN_CMD_MD5    0x25

/* fields of the file transfer messages */
#define TLV_COMMAND     0x10
#define TLV_OFFSET      0x20
#define TLV_SIZE        0x30
#define TLV_DATA        0x40
#define TLV_PATH        0x50
#define TLV_TARGET      0x70
#define TLV_ATTRS       0x80
#define TLV_MTIME       0x90
#define TLV_CTIME       0x98
#define TLV_MD5         0xA0
#define TLV_ENTRY       0xB0
#define TLV_INFO        0xC0
#define TLV_ERROR       0xF0

#define RADMIN_INFO_LEN   29 /* size of TLV_INFO */
#define RADMIN_ATTR_DIR   0x10

/* error codes of the server */
#define RADMIN_ERR_LOGIN        11
#define RADMIN_ERR_UNSUPPORTED  31
#define RADMIN_ERR_OPEN         100
#define RADMIN_ERR_GETATTRS     110

#define RADMIN_BOOT_HEAD  9 /* type, length and checksum */
#define RADMIN_HEAD       4 /* length */

#define RADMIN_BLOCK      (256 * 1024) /* size of a read or write */
#define RADMIN_READS      4  /* number of reads in flight */
#define RADMIN_WRITES     64 /* number of writes in flight */
#define RADMIN_UNACKED    (1024 * 1024) /* number of bytes in flight */

/* limits for what the server may send */
#define RADMIN_MAX_SMALL  (64 * 1024) /* a reply without data */
#define RADMIN_MAX_LIST   (64 * 1024 * 1024) /* a directory listing */
#define RADMIN_MAX_SEND   (16 * 1024 * 1024)

/* longer paths need a prefix. Directories have the lower limit. */
#define RADMIN_LONG_PATH  247

typedef enum {
  RADMIN_BOOT,      /* wait for the reply to the first message */
  RADMIN_PARAMS,    /* wait for the parameters of the login */
  RADMIN_PUBLIC,    /* wait for the public value of the server */
  RADMIN_PROOF,     /* wait for the proof of the server */
  RADMIN_CHALLENGE, /* Windows account: wait for the challenge */
  RADMIN_KEY,       /* Windows account: wait for the key */
  RADMIN_CIPHER,    /* wait for the encryption to start */
  RADMIN_AUTH,      /* wait for the permission to connect */
  RADMIN_FILES,     /* wait for the file transfer to start */
  RADMIN_READY
} radmin_connstate;

struct radmin_conn {
  radmin_connstate state;
  struct radmin_crypt crypt;
  struct radmin_srp srp;     /* cleared after the login */
#ifdef USE_WINDOWS_SSPI
  struct radmin_sspi sspi;
#endif
  uint8_t salt[RADMIN_SALT_LEN];
  z_stream deflater;
  z_stream inflater;         /* one stream for all replies */
  struct dynbuf request;     /* the fields of the request being made */
  struct dynbuf sendbuf;     /* not yet sent */
  size_t sent;               /* number of bytes sent from sendbuf */
  uint8_t head[RADMIN_BOOT_HEAD];
  size_t headlen;            /* number of bytes in head */
  uint8_t *frame;            /* the message being received */
  size_t framealloc;         /* size of the allocation */
  size_t framelen;           /* number of bytes received */
  uint8_t *body;             /* the uncompressed reply */
  size_t bodyalloc;          /* size of the allocation */
  const uint8_t *msg;        /* the last complete message or reply */
  size_t msglen;
  size_t pending;            /* number of replies to come */
  BIT(deflating);            /* deflater is initialized */
  BIT(inflating);            /* inflater is initialized */
};

typedef enum {
  RADMIN_STOP,      /* nothing more to transfer */
  RADMIN_COMMANDS,  /* commands before the transfer */
  RADMIN_STAT,      /* wait for the properties of the file */
  RADMIN_LIST,      /* wait for a directory listing */
  RADMIN_VERIFY,    /* wait for the MD5 of the last block before a resume */
  RADMIN_CREATE,    /* wait for the file to be created */
  RADMIN_TRANSFER   /* the content of the file */
} radmin_state;

struct radmin_stat {
  curl_off_t size;
  time_t mtime;
  uint32_t attrs;
  bool found;
  bool dir;
};

/* a write or hash request in flight */
struct radmin_block {
  struct radmin_block *next;
  curl_off_t offset;
  size_t len;
  uint8_t *data;             /* to write if the hash is different */
  uint8_t md5[RADMIN_MD5_LEN];
};

struct radmin_easy {
  radmin_state state;
  char *path;                /* decoded path without a slash at the end */
  struct winfile_cmd *precmds; /* commands to run before the transfer */
  struct winfile_cmd *postcmds; /* and after it */
  struct radmin_stat st;
  uint32_t cmdattrs;         /* attributes of the file in a command */

  /* download */
  curl_off_t pos;            /* offset of the next byte to deliver */
  curl_off_t next;           /* offset of the next request */
  curl_off_t end;            /* where to stop */
  size_t sizes[RADMIN_READS]; /* size of the requests in flight */
  size_t nreads;             /* number of them */
  size_t discard;            /* replies to ignore */
  size_t block;              /* size of a request */
  const uint8_t *data;       /* not yet delivered */
  size_t datalen;

  /* upload */
  curl_off_t offset;         /* where to write */
  struct radmin_block *blocks; /* in flight */
  size_t nblocks;            /* number of them */
  size_t unacked;            /* number of bytes in them */
  size_t taken;              /* bytes sent, but not reported yet */
  curl_off_t skipped;        /* bytes that the server had already */
  uint8_t md5[RADMIN_MD5_LEN]; /* of the last block before a resume */
  size_t verifylen;          /* size of that block */

  BIT(isdir);                /* the URL is for a directory */
  BIT(noparent);             /* there are no properties of the directory */
  BIT(delta);                /* write only the blocks that differ */
  BIT(made_dirs);            /* created the directories for the upload */
  BIT(uploaded);             /* resume: the server has the complete file */
  BIT(cmdsent);              /* the first command in the list was sent */
  BIT(cmdstat);              /* got the attributes for the command */
  BIT(truncate);             /* cut the file on the server at the end */
};

static void radmin_conn_dtor(const void *key, size_t klen, void *entry)
{
  struct radmin_conn *rc = entry;
  (void)key;
  (void)klen;
  Curl_radmin_crypt_cleanup(&rc->crypt);
#ifdef USE_WINDOWS_SSPI
  Curl_radmin_sspi_cleanup(&rc->sspi);
#endif
  if(rc->deflating)
    (void)deflateEnd(&rc->deflater);
  if(rc->inflating)
    (void)inflateEnd(&rc->inflater);
  curlx_dyn_free(&rc->request);
  curlx_dyn_free(&rc->sendbuf);
  curlx_free(rc->frame);
  curlx_free(rc->body);
  SecureZeroMemory(&rc->srp, sizeof(rc->srp));
  curlx_free(rc);
}

static void radmin_free_block(struct radmin_block *b)
{
  curlx_free(b->data);
  curlx_free(b);
}

static void radmin_easy_dtor(const void *key, size_t klen, void *entry)
{
  struct radmin_easy *ra = entry;
  (void)key;
  (void)klen;
  while(ra->blocks) {
    struct radmin_block *b = ra->blocks;
    ra->blocks = b->next;
    radmin_free_block(b);
  }
  Curl_winfile_free_cmds(ra->precmds);
  Curl_winfile_free_cmds(ra->postcmds);
  curlx_free(ra->path);
  curlx_free(ra);
}

static const char *radmin_strerror(uint32_t code)
{
  switch(code) {
  case RADMIN_ERR_LOGIN:
    return "Incorrect user name or password";
  case 22:
  case 23:
    return "Windows security is not available";
  case 24:
    return "No permission for this connection type";
  case 25:
    return "Radmin authentication failed";
  case 26:
    return "File transfer is disabled on the server";
  case 27:
    return "Rejected by the remote user";
  case 28:
    return "Closed because of the IP filter";
  case 29:
    return "Closed because of binding restrictions";
  case 30:
    return "Too many active connections to the server";
  case RADMIN_ERR_UNSUPPORTED:
    return "File transfer is not supported by the server";
  case 36:
    return "Too many connections for the licenses of the server";
  case RADMIN_ERR_OPEN:
    return "Cannot open file";
  case 101:
    return "Cannot create file";
  case 102:
    return "Cannot read from file";
  case 103:
    return "Cannot write to file";
  case 104:
    return "Cannot set pointer in file";
  case 105:
    return "Cannot create directory";
  case 106:
    return "Cannot rename item";
  case 107:
    return "Cannot delete directory";
  case 108:
    return "Cannot delete file";
  case 109:
    return "Cannot set file time";
  case RADMIN_ERR_GETATTRS:
    return "Cannot get file attributes";
  case 111:
    return "Cannot set file attributes";
  case 112:
    return "Cannot get list of logical drives";
  default:
    return "Unknown error";
  }
}

static CURLcode radmin_malformed(struct Curl_easy *data)
{
  failf(data, "Malformed message from the Radmin server");
  return CURLE_WEIRD_SERVER_REPLY;
}

static uint32_t radmin_get32(const uint8_t *p)
{
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
    ((uint32_t)p[2] << 8) | p[3];
}

static uint64_t radmin_get64(const uint8_t *p)
{
  return ((uint64_t)radmin_get32(p) << 32) | radmin_get32(p + 4);
}

static void radmin_put32(uint8_t *p, uint32_t v)
{
  p[0] = (uint8_t)(v >> 24);
  p[1] = (uint8_t)(v >> 16);
  p[2] = (uint8_t)(v >> 8);
  p[3] = (uint8_t)v;
}

/***************************************************************************
 * Sending
 **************************************************************************/

static CURLcode radmin_flush(struct Curl_easy *data, struct radmin_conn *rc)
{
  size_t len = curlx_dyn_len(&rc->sendbuf);

  while(rc->sent < len) {
    size_t nwritten;
    CURLcode result =
      Curl_cf_send(data, curlx_dyn_uptr(&rc->sendbuf) + rc->sent,
                   len - rc->sent, FALSE, &nwritten);
    if(result)
      return result;
    rc->sent += nwritten;
  }
  curlx_dyn_reset(&rc->sendbuf);
  rc->sent = 0;
  return CURLE_OK;
}

static bool radmin_want_flush(struct radmin_conn *rc)
{
  return curlx_dyn_len(&rc->sendbuf) > rc->sent;
}

/* Queue a message that is not encrypted */
static CURLcode radmin_send_plain(struct radmin_conn *rc, const uint8_t *buf,
                                  size_t len)
{
  uint8_t head[RADMIN_HEAD];
  CURLcode result;
  radmin_put32(head, (uint32_t)len);
  result = curlx_dyn_addn(&rc->sendbuf, head, sizeof(head));
  if(!result)
    result = curlx_dyn_addn(&rc->sendbuf, buf, len);
  return result;
}

/* Start an encrypted message at the end of the send buffer */
static CURLcode radmin_secure_start(struct radmin_conn *rc, size_t *pstart)
{
  static const uint8_t head[RADMIN_HEAD] = { 0, 0, 0, 0 };
  *pstart = curlx_dyn_len(&rc->sendbuf);
  return curlx_dyn_addn(&rc->sendbuf, head, sizeof(head));
}

/* All of the message is in the send buffer: add the padding and the checksum
   and encrypt it */
static CURLcode radmin_secure_end(struct radmin_conn *rc, size_t start)
{
  uint8_t trailer[RADMIN_TAG_LEN + RADMIN_AES_BLOCK];
  size_t len = curlx_dyn_len(&rc->sendbuf) - start - RADMIN_HEAD;
  size_t total = ((len + RADMIN_TAG_LEN + RADMIN_AES_BLOCK) /
                  RADMIN_AES_BLOCK) * RADMIN_AES_BLOCK;
  size_t pad = total - len;
  uint8_t *msg;
  CURLcode result;

  memset(trailer, 0xCC, sizeof(trailer));
  trailer[pad - 1] = (uint8_t)pad;
  result = curlx_dyn_addn(&rc->sendbuf, trailer, pad);
  if(result)
    return result;
  msg = curlx_dyn_uptr(&rc->sendbuf) + start;
  radmin_put32(msg, (uint32_t)total);
  msg += RADMIN_HEAD;
  result = Curl_radmin_tag(&rc->crypt, msg, total - RADMIN_TAG_LEN - 1,
                           &msg[total - RADMIN_TAG_LEN - 1]);
  if(!result)
    result = Curl_radmin_encrypt(&rc->crypt, msg, total);
  return result;
}

static CURLcode radmin_send_secure(struct radmin_conn *rc, const uint8_t *buf,
                                   size_t len)
{
  size_t start;
  CURLcode result = radmin_secure_start(rc, &start);
  if(!result)
    result = curlx_dyn_addn(&rc->sendbuf, buf, len);
  if(!result)
    result = radmin_secure_end(rc, start);
  return result;
}

static CURLcode radmin_add_field(struct radmin_conn *rc, uint8_t type,
                                 const void *buf, size_t len)
{
  uint8_t head[4];
  CURLcode result;
  DEBUGASSERT(len < 0x1000000);
  radmin_put32(head, (uint32_t)len);
  head[0] = type;
  result = curlx_dyn_addn(&rc->request, head, sizeof(head));
  if(!result && len)
    result = curlx_dyn_addn(&rc->request, buf, len);
  return result;
}

static CURLcode radmin_add32(struct radmin_conn *rc, uint8_t type, uint32_t v)
{
  uint8_t buf[4];
  radmin_put32(buf, v);
  return radmin_add_field(rc, type, buf, sizeof(buf));
}

static CURLcode radmin_add64(struct radmin_conn *rc, uint8_t type, uint64_t v)
{
  uint8_t buf[8];
  radmin_put32(buf, (uint32_t)(v >> 32));
  radmin_put32(&buf[4], (uint32_t)v);
  return radmin_add_field(rc, type, buf, sizeof(buf));
}

/* Convert UTF-8 to UTF-16 in an allocated buffer, that has room for another
   character. Returns CURLE_BAD_FUNCTION_ARGUMENT if it is not valid. */
static CURLcode radmin_utf16(struct Curl_easy *data, const char *str,
                             bool bigendian, uint8_t **pout, size_t *plen)
{
  static const uint32_t smallest[] = { 0, 0x80, 0x800, 0x10000 };
  const unsigned char *p = (const unsigned char *)str;
  /* never more than two bytes for each byte */
  uint8_t *out = curlx_malloc((2 * strlen(str)) + 2);
  size_t len = 0;

  *pout = NULL;
  if(!out)
    return CURLE_OUT_OF_MEMORY;
  while(*p) {
    uint32_t units[2];
    size_t count = 1;
    uint32_t c = *p++;
    size_t more = (c < 0x80) ? 0 : ((c & 0xE0) == 0xC0) ? 1 :
      ((c & 0xF0) == 0xE0) ? 2 : ((c & 0xF8) == 0xF0) ? 3 : 4;
    size_t i;
    if(more == 4)
      goto fail;
    if(more)
      c &= (uint32_t)0x3F >> more;
    for(i = 0; i < more; i++) {
      if((*p & 0xC0) != 0x80)
        goto fail;
      c = (c << 6) | (*p++ & 0x3F);
    }
    if((c < smallest[more]) || (c > 0x10FFFF) || ((c & 0xFFFFF800) == 0xD800))
      goto fail;
    units[0] = c;
    units[1] = 0;
    if(c >= 0x10000) {
      units[0] = 0xD800 + ((c - 0x10000) >> 10);
      units[1] = 0xDC00 + ((c - 0x10000) & 0x3FF);
      count = 2;
    }
    for(i = 0; i < count; i++) {
      out[len + (bigendian ? 0 : 1)] = (uint8_t)(units[i] >> 8);
      out[len + (bigendian ? 1 : 0)] = (uint8_t)units[i];
      len += 2;
    }
  }
  *pout = out;
  *plen = len;
  return CURLE_OK;
fail:
  curlx_free(out);
  failf(data, "Text for the Radmin server is not valid UTF-8");
  return CURLE_BAD_FUNCTION_ARGUMENT;
}

/* Add a path, with an optional text after it. It ends with the character
   U+0001. */
static CURLcode radmin_add_path(struct Curl_easy *data, struct radmin_conn *rc,
                                uint8_t type, const char *path,
                                const char *suffix)
{
  char *winpath = Curl_winfile_winpath(path, FALSE);
  uint8_t *out = NULL;
  size_t len = 0;
  CURLcode result = CURLE_OUT_OF_MEMORY;

  if(winpath && suffix) {
    char *full = curl_maprintf("%s%s", winpath, suffix);
    curlx_free(winpath);
    winpath = full;
  }
  if(winpath)
    result = radmin_utf16(data, winpath, TRUE, &out, &len);
  if(!result && (len / 2 > RADMIN_LONG_PATH)) {
    bool unc = (winpath[0] == '\\');
    char *full = curl_maprintf("\\\\?\\%s%s", unc ? "UNC" : "",
                               unc ? &winpath[1] : winpath);
    curlx_safefree(out);
    result = full ? radmin_utf16(data, full, TRUE, &out, &len) :
      CURLE_OUT_OF_MEMORY;
    curlx_free(full);
  }
  if(!result) {
    out[len++] = 0;
    out[len++] = 1;
    result = radmin_add_field(rc, type, out, len);
  }
  curlx_free(out);
  curlx_free(winpath);
  return result;
}

static CURLcode radmin_request(struct radmin_conn *rc, uint32_t cmd)
{
  curlx_dyn_reset(&rc->request);
  return radmin_add32(rc, TLV_COMMAND, cmd);
}

/* The request is complete: compress, encrypt and queue it */
static CURLcode radmin_send_request(struct radmin_conn *rc)
{
  uint8_t buf[4096];
  z_stream *z = &rc->deflater;
  size_t len = curlx_dyn_len(&rc->request);
  size_t start;
  CURLcode result = radmin_secure_start(rc, &start);
  if(result)
    return result;

  radmin_put32(buf, (uint32_t)len);
  result = curlx_dyn_addn(&rc->sendbuf, buf, 4);
  if(result)
    return result;

  /* each request is a stream of its own */
  if(deflateReset(z) != Z_OK)
    return CURLE_SEND_ERROR;
  z->next_in = curlx_dyn_uptr(&rc->request);
  z->avail_in = (uInt)len;
  do {
    int rv;
    z->next_out = buf;
    z->avail_out = sizeof(buf);
    rv = deflate(z, Z_SYNC_FLUSH);
    if((rv != Z_OK) && (rv != Z_BUF_ERROR))
      return CURLE_SEND_ERROR;
    if(z->avail_out < sizeof(buf)) {
      result = curlx_dyn_addn(&rc->sendbuf, buf, sizeof(buf) - z->avail_out);
      if(result)
        return result;
    }
  } while(!z->avail_out);

  result = radmin_secure_end(rc, start);
  if(!result)
    rc->pending++;
  return result;
}

/***************************************************************************
 * Receiving
 *
 * The transfer loop waits for activity on the socket. To never wait for
 * something that has arrived already, nothing is read from the connection
 * beyond the current message.
 **************************************************************************/

static CURLcode radmin_read(struct Curl_easy *data, void *buf, size_t len,
                            size_t *pnread)
{
  CURLcode result = Curl_cf_recv(data, buf, len, pnread);
  if(!result && !*pnread) {
    failf(data, "Radmin server closed the connection");
    return CURLE_RECV_ERROR;
  }
  return result;
}

/* Receive a message of at most 'maxlen' bytes. Returns CURLE_AGAIN when it is
   not complete yet. */
static CURLcode radmin_recv_plain(struct Curl_easy *data,
                                  struct radmin_conn *rc, size_t maxlen)
{
  const bool boot = (rc->state == RADMIN_BOOT);
  const size_t headsize = boot ? RADMIN_BOOT_HEAD : RADMIN_HEAD;
  size_t len;
  size_t nread;

  while(rc->headlen < headsize) {
    CURLcode result = radmin_read(data, &rc->head[rc->headlen],
                                  headsize - rc->headlen, &nread);
    if(result)
      return result;
    rc->headlen += nread;
  }
  len = radmin_get32(&rc->head[boot ? 1 : 0]);
  if(!len || (len > maxlen) || (boot && (rc->head[0] != 1)))
    return radmin_malformed(data);

  while(rc->framelen < len) {
    CURLcode result;
    if(rc->framelen == rc->framealloc) {
      /* do not trust the length before the data has arrived */
      size_t size = CURLMIN(len, CURLMAX(rc->framealloc * 2, 16 * 1024));
      uint8_t *frame = curlx_realloc(rc->frame, size);
      if(!frame)
        return CURLE_OUT_OF_MEMORY;
      rc->frame = frame;
      rc->framealloc = size;
    }
    result = radmin_read(data, &rc->frame[rc->framelen],
                         CURLMIN(len, rc->framealloc) - rc->framelen, &nread);
    if(result)
      return result;
    rc->framelen += nread;
  }
  rc->headlen = 0;
  rc->framelen = 0;
  rc->msg = rc->frame;
  rc->msglen = len;
  return CURLE_OK;
}

static CURLcode radmin_recv_secure(struct Curl_easy *data,
                                   struct radmin_conn *rc, size_t maxlen)
{
  uint8_t tag[RADMIN_TAG_LEN];
  size_t len;
  size_t pad;
  CURLcode result = radmin_recv_plain(data, rc, maxlen);
  if(result)
    return result;
  len = rc->msglen;
  if(len % RADMIN_AES_BLOCK)
    return radmin_malformed(data);
  result = Curl_radmin_decrypt(&rc->crypt, rc->frame, len);
  if(!result)
    result = Curl_radmin_tag(&rc->crypt, rc->frame, len - RADMIN_TAG_LEN - 1,
                             tag);
  if(result) {
    failf(data, "Failed to decrypt a message from the Radmin server");
    return result;
  }
  pad = rc->frame[len - 1];
  if((pad <= RADMIN_TAG_LEN) || (pad > len) ||
     (pad > RADMIN_TAG_LEN + RADMIN_AES_BLOCK) ||
     !Curl_radmin_equal(tag, &rc->frame[len - RADMIN_TAG_LEN - 1],
                        RADMIN_TAG_LEN)) {
    failf(data, "Wrong checksum of a message from the Radmin server");
    return CURLE_WEIRD_SERVER_REPLY;
  }
  rc->msglen = len - pad;
  return CURLE_OK;
}

/* Uncompress the message. All compressed replies are a single stream. */
static CURLcode radmin_inflate(struct Curl_easy *data, struct radmin_conn *rc,
                               size_t maxlen)
{
  z_stream *z = &rc->inflater;
  size_t len;
  size_t have = 0;

  if(rc->msglen < 4)
    return radmin_malformed(data);
  len = radmin_get32(rc->msg);
  if(len > maxlen)
    return radmin_malformed(data);
  z->next_in = CURL_UNCONST(&rc->msg[4]);
  z->avail_in = (uInt)(rc->msglen - 4);

  for(;;) {
    uInt room;
    int rv;
    if(have == rc->bodyalloc) {
      /* one byte more than announced, to notice when there is too much */
      size_t size = CURLMIN(len + 1, CURLMAX(have * 2, 64 * 1024));
      uint8_t *body = curlx_realloc(rc->body, size);
      if(!body)
        return CURLE_OUT_OF_MEMORY;
      rc->body = body;
      rc->bodyalloc = size;
    }
    room = (uInt)(CURLMIN(len + 1, rc->bodyalloc) - have);
    z->next_out = &rc->body[have];
    z->avail_out = room;
    rv = inflate(z, Z_SYNC_FLUSH);
    have += room - z->avail_out;
    if(((rv != Z_OK) && (rv != Z_BUF_ERROR)) || (have > len) || z->avail_out)
      break;
  }
  if((have != len) || z->avail_in) {
    failf(data, "Malformed compressed reply from the Radmin server");
    return CURLE_WEIRD_SERVER_REPLY;
  }
  rc->msg = rc->body;
  rc->msglen = len;
  return CURLE_OK;
}

/* Get the next field of a reply or of another field and advance 'pmsg'.
   Returns FALSE at the end and if it is malformed. */
static bool radmin_field(const uint8_t **pmsg, size_t *pmsglen,
                         uint8_t *ptype, const uint8_t **pval, size_t *plen)
{
  const uint8_t *p = *pmsg;
  size_t len;
  if(*pmsglen < 4)
    return FALSE;
  len = radmin_get32(p) & 0xFFFFFF;
  if(len > *pmsglen - 4)
    return FALSE;
  *ptype = p[0];
  *pval = p + 4;
  *plen = len;
  *pmsg += 4 + len;
  *pmsglen -= 4 + len;
  return TRUE;
}

/* Find a field that has a known size */
static const uint8_t *radmin_find(const uint8_t *msg, size_t msglen,
                                  uint8_t type, size_t size)
{
  const uint8_t *val;
  size_t len;
  uint8_t t;
  while(radmin_field(&msg, &msglen, &t, &val, &len)) {
    if((t == type) && (len == size))
      return val;
  }
  return NULL;
}

/* Receive the reply to the oldest request. 'maxlen' is the limit for the
   uncompressed size or zero if the reply to this request is not compressed.
   'pcode' is set to the error code from the server or zero. */
static CURLcode radmin_reply(struct Curl_easy *data, struct radmin_conn *rc,
                             size_t maxlen, uint32_t *pcode)
{
  const uint8_t *msg;
  const uint8_t *val;
  size_t msglen;
  size_t len;
  uint8_t type;
  CURLcode result;

  *pcode = 0;
  result = radmin_recv_secure(data, rc, maxlen ?
                              maxlen + (maxlen / 1000) + 1024 :
                              RADMIN_MAX_SMALL);
  if(!result && maxlen)
    result = radmin_inflate(data, rc, maxlen);
  if(result)
    return result;
  msg = rc->msg;
  msglen = rc->msglen;
  if(!msglen)
    return radmin_malformed(data);
  while(radmin_field(&msg, &msglen, &type, &val, &len)) {
    if(type == TLV_ERROR) {
      if(len != 4)
        return radmin_malformed(data);
      *pcode = radmin_get32(val);
      if(!*pcode)
        *pcode = 1; /* an unknown error */
    }
  }
  if(msglen)
    return radmin_malformed(data);
  rc->pending--;
  return CURLE_OK;
}

/***************************************************************************
 * Login
 **************************************************************************/

static CURLcode srp_add(struct radmin_conn *rc, unsigned int type,
                        const uint8_t *buf, size_t len)
{
  uint8_t head[4];
  CURLcode result;
  head[0] = (uint8_t)(type >> 8);
  head[1] = (uint8_t)type;
  head[2] = (uint8_t)(len >> 8);
  head[3] = (uint8_t)len;
  result = curlx_dyn_addn(&rc->request, head, sizeof(head));
  if(!result)
    result = curlx_dyn_addn(&rc->request, buf, len);
  return result;
}

/* A login message has a sequence number and one other field */
static CURLcode srp_send(struct radmin_conn *rc, uint32_t sequence,
                         unsigned int type, const uint8_t *buf, size_t len)
{
  uint8_t seq[4];
  CURLcode result;
  radmin_put32(seq, sequence);
  curlx_dyn_reset(&rc->request);
  result = srp_add(rc, SRP_SEQUENCE, seq, sizeof(seq));
  if(!result)
    result = srp_add(rc, type, buf, len);
  if(!result)
    result = radmin_send_plain(rc, curlx_dyn_uptr(&rc->request),
                               curlx_dyn_len(&rc->request));
  return result;
}

/* Find a field in a login message */
static const uint8_t *srp_find_any(const uint8_t *msg, size_t msglen,
                                   unsigned int type, size_t *plen)
{
  while(msglen >= 4) {
    unsigned int t = ((unsigned int)msg[0] << 8) | msg[1];
    size_t len = ((size_t)msg[2] << 8) | msg[3];
    if(len > msglen - 4)
      break;
    if(t == type) {
      *plen = len;
      return msg + 4;
    }
    msg += 4 + len;
    msglen -= 4 + len;
  }
  return NULL;
}

/* Find a field that has a known size */
static const uint8_t *srp_find(const uint8_t *msg, size_t msglen,
                               unsigned int type, size_t size)
{
  size_t len;
  const uint8_t *val = srp_find_any(msg, msglen, type, &len);
  return (val && (len == size)) ? val : NULL;
}

/* Servers have either Radmin users or Windows accounts. The login does not
   tell which, so the user name has to do it: domain\user */
static bool radmin_windows_user(struct Curl_easy *data)
{
  return strchr(Curl_creds_user(data->conn->creds), '\\') != NULL;
}

static CURLcode radmin_login_denied(struct Curl_easy *data)
{
  if(radmin_windows_user(data))
    failf(data, "Radmin login denied, check the domain, the user name and the "
          "password");
  else
    failf(data, "Radmin login denied, check the user name and the password, "
          "both are case-sensitive");
  return CURLE_LOGIN_DENIED;
}

static CURLcode radmin_no_auth(struct Curl_easy *data)
{
  failf(data, "Unsupported login method of the Radmin server");
  return CURLE_AUTH_ERROR;
}

/* The server does not allow the connection */
static CURLcode radmin_refused(struct Curl_easy *data, uint32_t code)
{
  if(code == RADMIN_ERR_LOGIN)
    return radmin_login_denied(data);
  failf(data, "Radmin server refused the connection: %s",
        radmin_strerror(code));
  return ((code == 22) || (code == 23) || (code == 25)) ?
    CURLE_AUTH_ERROR : CURLE_REMOTE_ACCESS_DENIED;
}

#ifdef USE_WINDOWS_SSPI
static CURLcode radmin_sspi_failed(struct Curl_easy *data,
                                   SECURITY_STATUS status)
{
  char buffer[STRERROR_LEN];
  failf(data, "Radmin login with a Windows account failed: %s",
        Curl_sspi_strerror(status, buffer, sizeof(buffer)));
  return (status == SEC_E_INSUFFICIENT_MEMORY) ?
    CURLE_OUT_OF_MEMORY : CURLE_AUTH_ERROR;
}

/* Send the next message of NTLMSSP. 'in' is the one from the server. */
static CURLcode radmin_send_ntlm(struct Curl_easy *data,
                                 struct radmin_conn *rc, const uint8_t *in,
                                 size_t inlen)
{
  uint8_t out[1 + RADMIN_MAX_TOKEN];
  size_t len = RADMIN_MAX_TOKEN;
  SECURITY_STATUS status =
    Curl_radmin_sspi_step(&rc->sspi, in, inlen, &out[1], &len);
  if((status != SEC_E_OK) && (status != SEC_I_CONTINUE_NEEDED))
    return radmin_sspi_failed(data, status);
  if(!len)
    return radmin_malformed(data);
  out[0] = RADMIN_MSG_NTLM;
  return radmin_send_plain(rc, out, len + 1);
}

static CURLcode radmin_start_ntlm(struct Curl_easy *data,
                                  struct radmin_conn *rc)
{
  SECURITY_STATUS status =
    Curl_radmin_sspi_start(&rc->sspi, Curl_creds_user(data->conn->creds),
                           Curl_creds_passwd(data->conn->creds));
  if(status != SEC_E_OK)
    return radmin_sspi_failed(data, status);
  rc->state = RADMIN_CHALLENGE;
  return radmin_send_ntlm(data, rc, NULL, 0);
}

static CURLcode radmin_st_challenge(struct Curl_easy *data,
                                    struct radmin_conn *rc)
{
  CURLcode result = radmin_recv_plain(data, rc, RADMIN_MAX_SMALL);
  if(result)
    return result;
  if(rc->msglen == 1)
    return radmin_refused(data, rc->msg[0]);
  if(rc->msg[0] != RADMIN_MSG_NTLM) {
    failf(data, "Radmin server does not use Windows accounts");
    return CURLE_AUTH_ERROR;
  }
  rc->state = RADMIN_KEY;
  return radmin_send_ntlm(data, rc, &rc->msg[1], rc->msglen - 1);
}

/* The server knows the password or has asked a domain controller if it can
   encrypt the key */
static CURLcode radmin_st_key(struct Curl_easy *data, struct radmin_conn *rc)
{
  static const uint8_t cipher[] = { RADMIN_MSG_CIPHER };
  const uint8_t *msg;
  const uint8_t *val;
  const uint8_t *key = NULL;
  const uint8_t *signature = NULL;
  size_t siglen = 0;
  size_t msglen;
  size_t len;
  uint8_t type;
  SECURITY_STATUS status;
  CURLcode result = radmin_recv_plain(data, rc, RADMIN_MAX_SMALL);
  if(result)
    return result;
  if(rc->msglen == 1)
    return radmin_refused(data, rc->msg[0]);
  if(rc->msg[0] != RADMIN_MSG_KEY) {
    if(rc->msg[0] != RADMIN_MSG_KEY_SIGNED)
      return radmin_malformed(data);
    failf(data, "Radmin server does not encrypt the key for the connection, "
          "this is not supported");
    return CURLE_AUTH_ERROR;
  }

  msg = &rc->msg[1];
  msglen = rc->msglen - 1;
  while(radmin_field(&msg, &msglen, &type, &val, &len)) {
    if((type == NTLM_KEY) && (len == sizeof(rc->srp.key)))
      key = val;
    else if(type == NTLM_SIGNATURE) {
      signature = val;
      siglen = len;
    }
  }
  if(!key || !signature || msglen)
    return radmin_malformed(data);
  memcpy(rc->srp.key, key, sizeof(rc->srp.key));
  status = Curl_radmin_sspi_key(&rc->sspi, rc->srp.key, signature, siglen);
  Curl_radmin_sspi_cleanup(&rc->sspi);
  if(status != SEC_E_OK)
    return radmin_sspi_failed(data, status);
  rc->state = RADMIN_CIPHER;
  return radmin_send_plain(rc, cipher, sizeof(cipher));
}
#else
static CURLcode radmin_start_ntlm(struct Curl_easy *data,
                                  struct radmin_conn *rc)
{
  (void)rc;
  failf(data, "Radmin logins with a Windows account need SSPI");
  return CURLE_NOT_BUILT_IN;
}
#endif

static CURLcode radmin_st_boot(struct Curl_easy *data, struct radmin_conn *rc)
{
  static const uint8_t expect[] = { 0x27, 0, 0, 0, 0 };
  uint8_t *user;
  size_t len;
  CURLcode result = radmin_recv_plain(data, rc, RADMIN_MAX_SMALL);
  if(result)
    return result;
  if((rc->msglen != sizeof(expect)) ||
     memcmp(rc->msg, expect, sizeof(expect)))
    return radmin_no_auth(data);

  if(radmin_windows_user(data))
    return radmin_start_ntlm(data, rc);

  result = radmin_utf16(data, Curl_creds_user(data->conn->creds), TRUE,
                        &user, &len);
  if(result)
    return result;
  rc->state = RADMIN_PARAMS;
  result = (len > 0x8000) ? radmin_login_denied(data) :
    srp_send(rc, 1, SRP_USER, user, len);
  curlx_free(user);
  return result;
}

static CURLcode radmin_st_params(struct Curl_easy *data,
                                 struct radmin_conn *rc)
{
  const uint8_t *N;
  const uint8_t *g;
  const uint8_t *salt;
  CURLcode result = radmin_recv_plain(data, rc, RADMIN_MAX_SMALL);
  if(result)
    return result;
  if(rc->msglen == 1) {
    /* only an error code */
    if(rc->msg[0] == RADMIN_ERR_LOGIN) {
      failf(data, "Radmin login denied, the server may need a Windows "
            "account: domain\\user");
      return CURLE_LOGIN_DENIED;
    }
    return radmin_refused(data, rc->msg[0]);
  }
  N = srp_find(rc->msg, rc->msglen, SRP_N, RADMIN_N_LEN);
  g = srp_find(rc->msg, rc->msglen, SRP_G, 1);
  salt = srp_find(rc->msg, rc->msglen, SRP_SALT, RADMIN_SALT_LEN);
  if(!N || !g || !salt)
    return radmin_no_auth(data);
  /* with numbers chosen by somebody else the login could be used to guess the
     password */
  if(!Curl_radmin_group_ok(N, *g)) {
    failf(data, "Radmin server uses unknown login parameters");
    return CURLE_AUTH_ERROR;
  }
  memcpy(rc->salt, salt, sizeof(rc->salt));

  result = Curl_radmin_random(&rc->crypt, rc->srp.secret,
                              sizeof(rc->srp.secret));
  if(result)
    return result;
  Curl_radmin_srp_start(&rc->srp);
  rc->state = RADMIN_PUBLIC;
  return srp_send(rc, 3, SRP_PUBLIC, rc->srp.A, sizeof(rc->srp.A));
}

static CURLcode radmin_st_public(struct Curl_easy *data,
                                 struct radmin_conn *rc)
{
  const uint8_t *B;
  size_t Blen;
  uint8_t *user = NULL;
  uint8_t *passwd = NULL;
  size_t userlen = 0;
  size_t passwdlen = 0;
  CURLcode result = radmin_recv_plain(data, rc, RADMIN_MAX_SMALL);
  if(result)
    return result;
  B = srp_find_any(rc->msg, rc->msglen, SRP_PUBLIC, &Blen);
  if(!B)
    return radmin_login_denied(data);

  result = radmin_utf16(data, Curl_creds_user(data->conn->creds), FALSE,
                        &user, &userlen);
  if(!result)
    result = radmin_utf16(data, Curl_creds_passwd(data->conn->creds), FALSE,
                          &passwd, &passwdlen);
  if(!result) {
    result = Curl_radmin_srp_finish(&rc->crypt, &rc->srp, user, userlen,
                                    passwd, passwdlen, rc->salt, B, Blen);
    if(result == CURLE_AUTH_ERROR)
      failf(data, "Radmin server sent an invalid number in the login");
  }
  if(passwd)
    SecureZeroMemory(passwd, passwdlen);
  curlx_free(passwd);
  curlx_free(user);
  if(result)
    return result;

  rc->state = RADMIN_PROOF;
  return srp_send(rc, 5, SRP_PROOF, rc->srp.proof, sizeof(rc->srp.proof));
}

static CURLcode radmin_st_proof(struct Curl_easy *data, struct radmin_conn *rc)
{
  static const uint8_t cipher[] = { RADMIN_MSG_CIPHER };
  const uint8_t *proof;
  CURLcode result = radmin_recv_plain(data, rc, RADMIN_MAX_SMALL);
  if(result)
    return result;
  proof = srp_find(rc->msg, rc->msglen, SRP_PROOF, RADMIN_SHA1_LEN);
  if(!proof)
    return radmin_login_denied(data);
  if(!Curl_radmin_equal(proof, rc->srp.expect, RADMIN_SHA1_LEN)) {
    failf(data, "Radmin server does not know the password, "
          "this may be another server");
    return CURLE_AUTH_ERROR;
  }
  rc->state = RADMIN_CIPHER;
  return radmin_send_plain(rc, cipher, sizeof(cipher));
}

static CURLcode radmin_st_cipher(struct Curl_easy *data,
                                 struct radmin_conn *rc)
{
  /* the last number is the connection type */
  static const uint8_t auth[] = { RADMIN_MSG_AUTH, 0, 0, 0, 4 };
  CURLcode result = radmin_recv_plain(data, rc, RADMIN_MAX_SMALL);
  if(result)
    return result;
  if((rc->msglen != 1 + (2 * RADMIN_AES_BLOCK)) ||
     (rc->msg[0] != RADMIN_MSG_CIPHER))
    return radmin_malformed(data);
  result = Curl_radmin_set_key(&rc->crypt, rc->srp.key,
                               &rc->msg[1 + RADMIN_AES_BLOCK], &rc->msg[1]);
  SecureZeroMemory(&rc->srp, sizeof(rc->srp));
  if(result) {
    failf(data, "The Windows CryptoAPI failed to set the key");
    return result;
  }
  rc->state = RADMIN_AUTH;
  return radmin_send_secure(rc, auth, sizeof(auth));
}

static const uint8_t radmin_files[] = {
  RADMIN_MSG_FILES, TLV_COMMAND, 0, 0, 4, 0, 0, 0, 0
};

static CURLcode radmin_st_auth(struct Curl_easy *data, struct radmin_conn *rc)
{
  CURLcode result = radmin_recv_secure(data, rc, RADMIN_MAX_SMALL);
  if(result)
    return result;
  if((rc->msglen != 1) || (rc->msg[0] != RADMIN_MSG_AUTH)) {
    const uint8_t *code = NULL;
    if(rc->msglen && (rc->msg[0] == RADMIN_MSG_AUTH_ERROR))
      code = srp_find(&rc->msg[1], rc->msglen - 1, 0x1000, 4);
    return radmin_refused(data, code ? radmin_get32(code) : 0);
  }
  rc->state = RADMIN_FILES;
  return radmin_send_secure(rc, radmin_files, sizeof(radmin_files));
}

static CURLcode radmin_st_files(struct Curl_easy *data, struct radmin_conn *rc)
{
  CURLcode result = radmin_recv_secure(data, rc, RADMIN_MAX_SMALL);
  if(result)
    return result;
  if((rc->msglen != sizeof(radmin_files)) ||
     memcmp(rc->msg, radmin_files, sizeof(radmin_files)))
    return radmin_refused(data, RADMIN_ERR_UNSUPPORTED);

  rc->deflating = (deflateInit2(&rc->deflater, Z_BEST_SPEED, Z_DEFLATED,
                                -MAX_WBITS, MAX_MEM_LEVEL,
                                Z_DEFAULT_STRATEGY) == Z_OK);
  rc->inflating = (inflateInit2(&rc->inflater, -MAX_WBITS) == Z_OK);
  if(!rc->deflating || !rc->inflating)
    return CURLE_OUT_OF_MEMORY;
  rc->state = RADMIN_READY;
  infof(data, "Radmin login succeeded, ready for file transfer");
  return CURLE_OK;
}

static CURLcode radmin_connecting(struct Curl_easy *data, bool *done)
{
  struct radmin_conn *rc =
    Curl_conn_meta_get(data->conn, CURL_META_RADMIN_CONN);
  CURLcode result = CURLE_OK;

  *done = FALSE;
  if(!rc)
    return CURLE_FAILED_INIT;

  while(!result) {
    result = radmin_flush(data, rc);
    if(result)
      break;
    switch(rc->state) {
    case RADMIN_BOOT:
      result = radmin_st_boot(data, rc);
      break;
    case RADMIN_PARAMS:
      result = radmin_st_params(data, rc);
      break;
    case RADMIN_PUBLIC:
      result = radmin_st_public(data, rc);
      break;
    case RADMIN_PROOF:
      result = radmin_st_proof(data, rc);
      break;
#ifdef USE_WINDOWS_SSPI
    case RADMIN_CHALLENGE:
      result = radmin_st_challenge(data, rc);
      break;
    case RADMIN_KEY:
      result = radmin_st_key(data, rc);
      break;
#endif
    case RADMIN_CIPHER:
      result = radmin_st_cipher(data, rc);
      break;
    case RADMIN_AUTH:
      result = radmin_st_auth(data, rc);
      break;
    case RADMIN_FILES:
      result = radmin_st_files(data, rc);
      break;
    default:
      *done = TRUE;
      return CURLE_OK;
    }
  }
  if(result == CURLE_BAD_FUNCTION_ARGUMENT)
    return CURLE_LOGIN_DENIED; /* the name or the password is not UTF-8 */
  return (result == CURLE_AGAIN) ? CURLE_OK : result;
}

static CURLcode radmin_connect(struct Curl_easy *data, bool *done)
{
  /* this first exchange has another header, with a checksum */
  static const uint8_t boot[] = {
    0x01, 0, 0, 0, 5, 0, 0, 2, 0x27, 0x27, 2, 0, 0, 0
  };
  struct radmin_conn *rc =
    Curl_conn_meta_get(data->conn, CURL_META_RADMIN_CONN);
  CURLcode result;

  *done = FALSE;
  if(!rc)
    return CURLE_FAILED_INIT;
  if(!Curl_creds_has_user(data->conn->creds)) {
    failf(data, "Radmin needs a user name and a password");
    return CURLE_LOGIN_DENIED;
  }
  result = Curl_radmin_crypt_init(&rc->crypt);
  if(result) {
    failf(data, "The Windows CryptoAPI is not available");
    return result;
  }
  rc->state = RADMIN_BOOT;
  result = curlx_dyn_addn(&rc->sendbuf, boot, sizeof(boot));
  if(!result)
    result = radmin_connecting(data, done);
  return result;
}

static CURLcode radmin_pollset(struct Curl_easy *data, struct easy_pollset *ps)
{
  struct radmin_conn *rc =
    Curl_conn_meta_get(data->conn, CURL_META_RADMIN_CONN);
  curl_socket_t sock = data->conn->chain.sock;

  if(!rc || (sock == CURL_SOCKET_BAD))
    return CURLE_OK;
  if(radmin_want_flush(rc))
    return Curl_pollset_set_out_only(data, ps, sock);
  return Curl_pollset_set_in_only(data, ps, sock);
}

/***************************************************************************
 * Directory entries
 **************************************************************************/

/* Parse an entry. 'name' is a buffer with room for 'msglen' * 3 / 2 bytes or
   NULL. */
static bool radmin_entry(const uint8_t *msg, size_t msglen,
                         struct radmin_stat *st, char *name, size_t *pnamelen)
{
  const uint8_t *info = radmin_find(msg, msglen, TLV_INFO, RADMIN_INFO_LEN);
  uint64_t size;
  if(!info)
    return FALSE;
  size = radmin_get64(info);
  if(size > CURL_OFF_T_MAX)
    return FALSE;
  st->size = (curl_off_t)size;
  st->mtime = Curl_winfile_time(radmin_get64(&info[16]));
  st->attrs = radmin_get32(&info[24]);
  /* drives have other types than files and directories */
  st->dir = (st->attrs & RADMIN_ATTR_DIR) || (info[28] != 1);
  st->found = TRUE;
  if(name) {
    const uint8_t *val;
    size_t len;
    uint8_t type;
    *pnamelen = 0;
    while(radmin_field(&msg, &msglen, &type, &val, &len)) {
      if((type == TLV_PATH) && (len >= 2)) {
        *pnamelen = Curl_winfile_utf8(val, (len - 2) / 2, TRUE, name);
        break;
      }
    }
  }
  return TRUE;
}

static CURLcode radmin_send_stat(struct Curl_easy *data,
                                 struct radmin_conn *rc, const char *path)
{
  CURLcode result = radmin_request(rc, RADMIN_CMD_LIST);
  if(!result)
    result = radmin_add_path(data, rc, TLV_PATH, path, NULL);
  if(!result)
    result = radmin_send_request(rc);
  return result;
}

/* Receive the properties of a single file. One that does not exist is not an
   error for the server. */
static CURLcode radmin_recv_stat(struct Curl_easy *data,
                                 struct radmin_conn *rc,
                                 struct radmin_stat *st)
{
  const uint8_t *msg;
  const uint8_t *val;
  size_t msglen;
  size_t len;
  uint8_t type;
  uint32_t code;
  CURLcode result = radmin_reply(data, rc, 2 * RADMIN_MAX_SMALL, &code);
  if(result)
    return result;
  memset(st, 0, sizeof(*st));
  msg = rc->msg;
  msglen = rc->msglen;
  while(!code && radmin_field(&msg, &msglen, &type, &val, &len)) {
    if(type == TLV_ENTRY) {
      if(!radmin_entry(val, len, st, NULL, NULL))
        return radmin_malformed(data);
      break;
    }
  }
  return CURLE_OK;
}

static CURLcode radmin_write_list(struct Curl_easy *data,
                                  struct radmin_conn *rc)
{
  const uint8_t *msg = rc->msg;
  size_t msglen = rc->msglen;
  const uint8_t *val;
  size_t len;
  uint8_t type;
  time_t now = time(NULL);
  char *name = NULL;
  size_t namealloc = 0;
  CURLcode result = CURLE_OK;

  while(!result && radmin_field(&msg, &msglen, &type, &val, &len)) {
    struct radmin_stat st;
    struct winfile_entry e;
    size_t namelen = 0;
    if(type != TLV_ENTRY)
      continue;
    if(!name || (namealloc < 2 * len)) {
      curlx_free(name);
      namealloc = 2 * CURLMAX(len, 512);
      name = curlx_malloc(namealloc);
      if(!name)
        return CURLE_OUT_OF_MEMORY;
    }
    if(!radmin_entry(val, len, &st, name, &namelen)) {
      result = radmin_malformed(data);
      break;
    }
    if(!namelen || ((name[0] == '.') &&
                    ((namelen == 1) || ((namelen == 2) && name[1] == '.'))))
      continue;
    if((namelen > 1) && (name[namelen - 1] == '\\'))
      namelen--; /* a drive */
    e.size = st.size;
    e.mtime = st.mtime;
    e.dir = st.dir;
    e.name = name;
    e.namelen = namelen;
    result = Curl_winfile_write_entry(data, "radmin", &e, now);
  }
  curlx_free(name);
  return result;
}

/***************************************************************************
 * Commands
 **************************************************************************/

static CURLcode radmin_send_cmd(struct Curl_easy *data, struct radmin_conn *rc,
                                struct radmin_easy *ra,
                                const struct winfile_cmd *cmd)
{
  CURLcode result;

  switch(cmd->op) {
  case WINFILE_MTIME:
    /* the file has to keep its attributes. A zero keeps the creation time. */
    result = radmin_request(rc, RADMIN_CMD_ATTRS);
    if(!result)
      result = radmin_add32(rc, TLV_ATTRS, ra->cmdattrs);
    if(!result)
      result = radmin_add64(rc, TLV_CTIME, 0);
    if(!result)
      result = radmin_add64(rc, TLV_MTIME,
                            ((uint64_t)cmd->mtime + 11644473600ULL) *
                            10000000);
    break;
  case WINFILE_MKDIR:
    result = radmin_request(rc, RADMIN_CMD_MKDIR);
    break;
  case WINFILE_RENAME:
    result = radmin_request(rc, RADMIN_CMD_RENAME);
    break;
  default:
    result = radmin_request(rc, RADMIN_CMD_REMOVE);
    break;
  }
  if(!result)
    result = radmin_add_path(data, rc, TLV_PATH, cmd->path, NULL);
  if(!result && cmd->target)
    result = radmin_add_path(data, rc, TLV_TARGET, cmd->target, NULL);
  if(!result)
    result = radmin_send_request(rc);
  return result;
}

/* Run a list of commands. Returns CURLE_AGAIN until all of them are done. */
static CURLcode radmin_run_cmds(struct Curl_easy *data, struct radmin_conn *rc,
                                struct radmin_easy *ra,
                                struct winfile_cmd **plist)
{
  while(*plist) {
    struct winfile_cmd *cmd = *plist;
    const bool wants_stat = (cmd->op == WINFILE_MTIME) && !ra->cmdstat;
    uint32_t code = 0;
    CURLcode result = CURLE_OK;
    if(!ra->cmdsent) {
      result = wants_stat ? radmin_send_stat(data, rc, cmd->path) :
        radmin_send_cmd(data, rc, ra, cmd);
      if(result)
        return (result == CURLE_BAD_FUNCTION_ARGUMENT) ?
          CURLE_QUOTE_ERROR : result;
      ra->cmdsent = TRUE;
    }
    result = radmin_flush(data, rc);
    if(result)
      return result;
    if(wants_stat) {
      struct radmin_stat st;
      result = radmin_recv_stat(data, rc, &st);
      if(result)
        return result;
      if(st.found) {
        ra->cmdattrs = st.attrs;
        ra->cmdstat = TRUE;
        ra->cmdsent = FALSE;
        continue;
      }
      code = RADMIN_ERR_GETATTRS;
    }
    else {
      result = radmin_reply(data, rc, 0, &code);
      if(result)
        return result;
    }
    ra->cmdsent = FALSE;
    ra->cmdstat = FALSE;

    if(!code)
      infof(data, "Radmin command to %s '%s' succeeded",
            Curl_winfile_cmd_verb(cmd), cmd->path);
    else if(cmd->acceptfail)
      infof(data, "Radmin server failed to %s '%s', ignored: %s",
            Curl_winfile_cmd_verb(cmd), cmd->path, radmin_strerror(code));
    else {
      failf(data, "Radmin server failed to %s '%s': %s",
            Curl_winfile_cmd_verb(cmd), cmd->path, radmin_strerror(code));
      return CURLE_QUOTE_ERROR;
    }
    *plist = cmd->next;
    cmd->next = NULL;
    Curl_winfile_free_cmds(cmd);
  }
  return CURLE_OK;
}

/***************************************************************************
 * The DO phase: everything up to the first byte of the file
 **************************************************************************/

static CURLcode radmin_recv(struct Curl_easy *data, char *buf, size_t len,
                            size_t *pnread);
static CURLcode radmin_send(struct Curl_easy *data, const uint8_t *buf,
                            size_t blen, bool eos, size_t *pnwritten);

/* Nothing more to do for this transfer */
static void radmin_finish(struct Curl_easy *data, struct radmin_easy *ra)
{
  Curl_xfer_setup_nop(data);
  ra->state = RADMIN_STOP;
}

/* Returns FALSE if the file is not transferred because of its time. Commands
   like removing it are for after a transfer only. */
static bool radmin_time_ok(struct Curl_easy *data, struct radmin_easy *ra)
{
  data->info.filetime = ra->st.mtime;
  if(data->state.range || !data->set.timecondition ||
     Curl_meets_timecondition(data, ra->st.mtime))
    return TRUE;
  if(ra->postcmds) {
    infof(data, "Skipping the Radmin commands after the transfer");
    Curl_winfile_free_cmds(ra->postcmds);
    ra->postcmds = NULL;
  }
  radmin_finish(data, ra);
  return FALSE;
}

static bool radmin_has_pattern(const struct radmin_easy *ra)
{
  return strpbrk(ra->path, "*?") != NULL;
}

static CURLcode radmin_start_list(struct Curl_easy *data,
                                  struct radmin_conn *rc,
                                  struct radmin_easy *ra)
{
  CURLcode result;
  if(data->req.no_body) {
    radmin_finish(data, ra);
    return ra->st.found ?
      Curl_winfile_write_headers(data, TRUE, 0, ra->st.mtime) : CURLE_OK;
  }
  result = radmin_request(rc, RADMIN_CMD_LIST);
  if(!result)
    /* an empty path is for the list of drives */
    result = radmin_add_path(data, rc, TLV_PATH, ra->path,
                             (radmin_has_pattern(ra) || !ra->path[1]) ?
                             NULL : "\\*");
  if(!result)
    result = radmin_send_request(rc);
  ra->state = RADMIN_LIST;
  return result;
}

static CURLcode radmin_st_list(struct Curl_easy *data, struct radmin_conn *rc,
                               struct radmin_easy *ra)
{
  uint32_t code;
  CURLcode result = radmin_reply(data, rc, RADMIN_MAX_LIST, &code);
  if(result)
    return result;
  if(code) {
    failf(data, "Radmin server failed to list '%s': %s", ra->path,
          radmin_strerror(code));
    return CURLE_REMOTE_FILE_NOT_FOUND;
  }
  result = radmin_write_list(data, rc);
  if(!result)
    radmin_finish(data, ra);
  return result;
}

static CURLcode radmin_start_download(struct Curl_easy *data,
                                      struct radmin_easy *ra)
{
  curl_off_t size;

  if(!ra->st.found) {
    failf(data, "Radmin server has no file '%s'", ra->path);
    return CURLE_REMOTE_FILE_NOT_FOUND;
  }
  if(!radmin_time_ok(data, ra))
    return CURLE_OK;
  if(data->req.no_body) {
    radmin_finish(data, ra);
    return Curl_winfile_write_headers(data, ra->st.dir, ra->st.size,
                                      ra->st.mtime);
  }
  if(ra->st.dir) {
    failf(data, "'%s' is a directory, end the URL with a slash to list it",
          ra->path);
    return CURLE_REMOTE_FILE_NOT_FOUND;
  }
  size = ra->st.size;
  if(data->state.resume_from < 0) {
    /* the last bytes, which are all of them in a shorter file */
    data->state.resume_from += size;
    if(data->state.resume_from < 0)
      data->state.resume_from = 0;
  }
  if(data->state.resume_from > size) {
    failf(data, "Offset was beyond file size (%" FMT_OFF_T ")", size);
    return CURLE_BAD_DOWNLOAD_RESUME;
  }
  ra->pos = data->state.resume_from;
  ra->next = ra->pos;
  size -= ra->pos;
  if((data->req.maxdownload >= 0) && (size > data->req.maxdownload))
    size = data->req.maxdownload;
  ra->end = ra->pos + size;
  ra->block = RADMIN_BLOCK;
  Curl_pgrsSetDownloadSize(data, size);
  if(!size && ra->pos)
    infof(data, "File already completely downloaded");

  data->conn->do_recv = radmin_recv;
  Curl_xfer_setup_recv(data, -1);
  ra->state = RADMIN_TRANSFER;
  /* there is nothing to wait for */
  Curl_multi_mark_dirty(data);
  return CURLE_OK;
}

static CURLcode radmin_send_write(struct Curl_easy *data,
                                  struct radmin_conn *rc,
                                  struct radmin_easy *ra, curl_off_t offset,
                                  const uint8_t *buf, size_t len)
{
  CURLcode result = radmin_request(rc, RADMIN_CMD_WRITE);
  if(!result)
    result = radmin_add64(rc, TLV_OFFSET, (uint64_t)offset);
  if(!result)
    result = radmin_add_path(data, rc, TLV_PATH, ra->path, NULL);
  if(!result && len)
    result = radmin_add_field(rc, TLV_DATA, buf, len);
  if(!result)
    result = radmin_send_request(rc);
  return result;
}

static CURLcode radmin_send_md5(struct Curl_easy *data,
                                struct radmin_conn *rc,
                                struct radmin_easy *ra, curl_off_t offset,
                                size_t len)
{
  CURLcode result = radmin_request(rc, RADMIN_CMD_MD5);
  if(!result)
    result = radmin_add32(rc, TLV_SIZE, (uint32_t)len);
  if(!result)
    result = radmin_add64(rc, TLV_OFFSET, (uint64_t)offset);
  if(!result)
    result = radmin_add_path(data, rc, TLV_PATH, ra->path, NULL);
  if(!result)
    result = radmin_send_request(rc);
  return result;
}

/* Check if the last reply says that the server has this data */
static bool radmin_same(struct radmin_conn *rc, size_t len, const uint8_t *md5)
{
  const uint8_t *size = radmin_find(rc->msg, rc->msglen, TLV_SIZE, 4);
  const uint8_t *hash = radmin_find(rc->msg, rc->msglen, TLV_MD5,
                                    RADMIN_MD5_LEN);
  return size && hash && (radmin_get32(size) == len) &&
    !memcmp(hash, md5, RADMIN_MD5_LEN);
}

static CURLcode radmin_md5(struct radmin_conn *rc, const void *buf, size_t len,
                           uint8_t *md5)
{
  struct radmin_buf in;
  in.data = buf;
  in.len = len;
  return Curl_radmin_hash(&rc->crypt, CALG_MD5, &in, 1, md5, RADMIN_MD5_LEN);
}

static void radmin_start_sending(struct Curl_easy *data,
                                 struct radmin_easy *ra)
{
  if(data->state.infilesize > 0)
    Curl_pgrsSetUploadSize(data, data->state.infilesize);
  data->conn->do_send = radmin_send;
  Curl_xfer_setup_send(data);
  ra->state = RADMIN_TRANSFER;
  /* there is nothing to wait for */
  Curl_multi_mark_dirty(data);
}

/* Create the file or truncate the one that exists. This also tells early if
   it is not possible. */
static CURLcode radmin_create(struct Curl_easy *data, struct radmin_conn *rc,
                              struct radmin_easy *ra)
{
  ra->state = RADMIN_CREATE;
  return radmin_send_write(data, rc, ra, 0, NULL, 0);
}

/* Continue an interrupted upload at 'offset'. The size alone does not tell
   that this is the same file, so compare the last block before that point. */
static CURLcode radmin_start_resume(struct Curl_easy *data,
                                    struct radmin_conn *rc,
                                    struct radmin_easy *ra, curl_off_t offset)
{
  char *buf;
  curl_off_t start;
  CURLcode result;

  if(offset > ra->st.size) {
    failf(data, "Offset was beyond file size (%" FMT_OFF_T ")", ra->st.size);
    return CURLE_BAD_DOWNLOAD_RESUME;
  }
  if(data->state.infilesize >= 0) {
    if(offset > data->state.infilesize) {
      failf(data, "The file on the Radmin server is larger than the local "
            "one, not resuming");
      return CURLE_BAD_DOWNLOAD_RESUME;
    }
    ra->uploaded = (offset == data->state.infilesize);
  }
  ra->verifylen = (offset < RADMIN_BLOCK) ? (size_t)offset : RADMIN_BLOCK;
  start = offset - (curl_off_t)ra->verifylen;
  buf = curlx_malloc(ra->verifylen);
  if(!buf)
    return CURLE_OUT_OF_MEMORY;
  result = Curl_winfile_seek(data, start);
  if(!result)
    result = Curl_winfile_read(data, buf, ra->verifylen);
  if(!result)
    result = radmin_md5(rc, buf, ra->verifylen, ra->md5);
  curlx_free(buf);
  if(!result)
    result = radmin_send_md5(data, rc, ra, start, ra->verifylen);
  if(result)
    return result;
  if(data->state.infilesize > 0)
    data->state.infilesize -= offset;
  ra->offset = offset;
  ra->truncate = (ra->st.size > offset);
  ra->state = RADMIN_VERIFY;
  return CURLE_OK;
}

static CURLcode radmin_st_verify(struct Curl_easy *data,
                                 struct radmin_conn *rc,
                                 struct radmin_easy *ra)
{
  uint32_t code;
  CURLcode result = radmin_reply(data, rc, 0, &code);
  if(result)
    return result;
  if(code) {
    failf(data, "Radmin server failed to read '%s': %s", ra->path,
          radmin_strerror(code));
    return CURLE_UPLOAD_FAILED;
  }
  if(!radmin_same(rc, ra->verifylen, ra->md5)) {
    failf(data, "The file on the Radmin server has other content than the "
          "local one, not resuming");
    return CURLE_BAD_DOWNLOAD_RESUME;
  }
  if(ra->uploaded && !ra->truncate) {
    infof(data, "File already completely uploaded");
    radmin_finish(data, ra);
  }
  else
    radmin_start_sending(data, ra);
  return CURLE_OK;
}

static CURLcode radmin_start_upload(struct Curl_easy *data,
                                    struct radmin_conn *rc,
                                    struct radmin_easy *ra)
{
  curl_off_t offset = data->state.resume_from;
  const bool delta = (bool)ra->delta;

  ra->delta = FALSE;
  if(ra->st.found && ra->st.dir) {
    failf(data, "Radmin upload target '%s' is a directory", ra->path);
    return CURLE_UPLOAD_FAILED;
  }
  if(data->set.remote_append) {
    if(!ra->st.found)
      return radmin_create(data, rc, ra);
    ra->offset = ra->st.size;
    radmin_start_sending(data, ra);
    return CURLE_OK;
  }
  if(offset) {
    if(offset < 0)
      offset = ra->st.size;
    data->state.resume_from = offset;
    if(offset)
      return radmin_start_resume(data, rc, ra, offset);
  }
  else if(delta && ra->st.found) {
    ra->delta = TRUE;
    ra->truncate = TRUE;
    radmin_start_sending(data, ra);
    return CURLE_OK;
  }
  return radmin_create(data, rc, ra);
}

static CURLcode radmin_st_create(struct Curl_easy *data,
                                 struct radmin_conn *rc,
                                 struct radmin_easy *ra)
{
  uint32_t code;
  CURLcode result = radmin_reply(data, rc, 0, &code);
  if(result)
    return result;
  if(!code) {
    radmin_start_sending(data, ra);
    return CURLE_OK;
  }
  if(data->set.ftp_create_missing_dirs && !ra->made_dirs) {
    /* create the directories in the path and try once more */
    ra->made_dirs = TRUE;
    result = Curl_winfile_add_dirs(ra->path, &ra->precmds);
    if(result)
      return result;
    if(ra->precmds) {
      infof(data, "Creating the directories for '%s'", ra->path);
      ra->state = RADMIN_COMMANDS;
      return CURLE_OK;
    }
  }
  failf(data, "Radmin server failed to create '%s': %s", ra->path,
        radmin_strerror(code));
  return CURLE_UPLOAD_FAILED;
}

/* Get the properties first: they are needed to resume and to tell a missing
   directory from an empty one */
static CURLcode radmin_start_stat(struct Curl_easy *data,
                                  struct radmin_conn *rc,
                                  struct radmin_easy *ra)
{
  CURLcode result;
  if(!radmin_has_pattern(ra))
    result = radmin_send_stat(data, rc, ra->path);
  else {
    /* for a pattern this is about the directory */
    char *name = strrchr(ra->path, '/');
    *name = 0;
    result = radmin_send_stat(data, rc, ra->path);
    *name = '/';
  }
  ra->state = RADMIN_STAT;
  return result;
}

static CURLcode radmin_st_stat(struct Curl_easy *data, struct radmin_conn *rc,
                               struct radmin_easy *ra)
{
  CURLcode result = radmin_recv_stat(data, rc, &ra->st);
  if(result)
    return result;
  if(data->state.upload)
    return radmin_start_upload(data, rc, ra);
  if(ra->isdir || radmin_has_pattern(ra)) {
    if(!ra->st.found || !ra->st.dir) {
      failf(data, "Radmin server has no directory for '%s'", ra->path);
      return CURLE_REMOTE_FILE_NOT_FOUND;
    }
    return radmin_start_list(data, rc, ra);
  }
  return radmin_start_download(data, ra);
}

/* After the commands */
static CURLcode radmin_begin(struct Curl_easy *data, struct radmin_conn *rc,
                             struct radmin_easy *ra)
{
  if(data->state.upload) {
    if(data->set.remote_append || data->state.resume_from || ra->delta)
      return radmin_start_stat(data, rc, ra);
    return radmin_create(data, rc, ra);
  }
  if(ra->noparent)
    return radmin_start_list(data, rc, ra);
  return radmin_start_stat(data, rc, ra);
}

static CURLcode radmin_doing(struct Curl_easy *data, bool *done)
{
  struct radmin_conn *rc =
    Curl_conn_meta_get(data->conn, CURL_META_RADMIN_CONN);
  struct radmin_easy *ra = Curl_meta_get(data, CURL_META_RADMIN_EASY);
  CURLcode result = CURLE_OK;

  *done = FALSE;
  if(!rc || !ra)
    return CURLE_FAILED_INIT;

  while(!result) {
    result = radmin_flush(data, rc);
    if(result)
      break;
    switch(ra->state) {
    case RADMIN_COMMANDS:
      result = radmin_run_cmds(data, rc, ra, &ra->precmds);
      if(!result)
        result = radmin_begin(data, rc, ra);
      break;
    case RADMIN_STAT:
      result = radmin_st_stat(data, rc, ra);
      break;
    case RADMIN_LIST:
      result = radmin_st_list(data, rc, ra);
      break;
    case RADMIN_VERIFY:
      result = radmin_st_verify(data, rc, ra);
      break;
    case RADMIN_CREATE:
      result = radmin_st_create(data, rc, ra);
      break;
    case RADMIN_STOP:
      /* there is nothing more to transfer */
      result = radmin_run_cmds(data, rc, ra, &ra->postcmds);
      if(result)
        break;
      FALLTHROUGH();
    default:
      *done = TRUE;
      return CURLE_OK;
    }
  }
  if(result == CURLE_BAD_FUNCTION_ARGUMENT)
    return CURLE_URL_MALFORMAT; /* the path is not valid UTF-8 */
  return (result == CURLE_AGAIN) ? CURLE_OK : result;
}

/* Find out what kind of path this is */
static CURLcode radmin_parse_path(struct Curl_easy *data,
                                  struct radmin_easy *ra)
{
  bool isdir;
  const char *path;
  const char *wild;
  const char *name;
  CURLcode result = Curl_winfile_url_path(data, "Radmin", &ra->path, &isdir);
  if(result)
    return result;

  path = ra->path;
  wild = strpbrk(path, "*?");
  name = strrchr(path, '/');
  if(wild && (data->state.upload || isdir || (wild < name) ||
              (name == path))) {
    failf(data, "Wildcards in a Radmin URL are only possible in the last part "
          "of the path, for a listing");
    return CURLE_URL_MALFORMAT;
  }

  /* the server has no properties of the list of drives, a drive and the root
     of a share */
  if(!path[1]) {
    isdir = TRUE;
    ra->noparent = TRUE;
  }
  else if(path[1] == '/') {
    const char *p = strchr(&path[2], '/');
    p = p ? strchr(p + 1, '/') : NULL;
    if(!p)
      isdir = TRUE;
    ra->noparent = !p || (wild && (p == name));
  }
  else if((path[2] == ':') && !path[3]) {
    isdir = TRUE;
    ra->noparent = TRUE;
  }
  else if(path[2] == ':')
    ra->noparent = wild && (name == &path[3]);
  ra->isdir = isdir;

  if(data->state.upload && isdir) {
    failf(data, "Radmin upload needs a file name at the end of the URL");
    return CURLE_URL_MALFORMAT;
  }
  return CURLE_OK;
}

static CURLcode radmin_do(struct Curl_easy *data, bool *done)
{
  struct radmin_easy *ra = Curl_meta_get(data, CURL_META_RADMIN_EASY);
  CURLcode result;

  *done = FALSE;
  if(!ra)
    return CURLE_FAILED_INIT;

  result = radmin_parse_path(data, ra);
  if(!result && !data->state.upload) {
    result = Curl_range(data);
    if(ra->isdir)
      data->req.maxdownload = -1; /* ranges are for files */
  }
  if(!result)
    result = Curl_winfile_parse_cmds(data, "Radmin", TRUE, data->set.a.quote,
                                     &ra->precmds);
  if(!result)
    result = Curl_winfile_parse_cmds(data, "Radmin", TRUE,
                                     data->set.a.prequote, &ra->precmds);
  if(!result)
    result = Curl_winfile_parse_cmds(data, "Radmin", TRUE,
                                     data->set.a.postquote, &ra->postcmds);
  if(result)
    return result;
  ra->state = RADMIN_COMMANDS;
  return radmin_doing(data, done);
}

/***************************************************************************
 * The PERFORMING phase: the content of the file
 **************************************************************************/

/* Keep some requests in flight. Waiting for each reply is very slow. */
static CURLcode radmin_request_data(struct Curl_easy *data,
                                    struct radmin_conn *rc,
                                    struct radmin_easy *ra)
{
  while((ra->nreads < RADMIN_READS) && (ra->next < ra->end)) {
    curl_off_t left = ra->end - ra->next;
    size_t len = (left < (curl_off_t)ra->block) ? (size_t)left : ra->block;
    CURLcode result = radmin_request(rc, RADMIN_CMD_READ);
    if(!result)
      result = radmin_add32(rc, TLV_SIZE, (uint32_t)len);
    if(!result)
      result = radmin_add64(rc, TLV_OFFSET, (uint64_t)ra->next);
    if(!result)
      result = radmin_add_path(data, rc, TLV_PATH, ra->path, NULL);
    if(!result)
      result = radmin_send_request(rc);
    if(result)
      return result;
    ra->sizes[ra->nreads++] = len;
    ra->next += (curl_off_t)len;
  }
  return CURLE_OK;
}

/* Receive the next block of the file */
static CURLcode radmin_recv_block(struct Curl_easy *data,
                                  struct radmin_conn *rc,
                                  struct radmin_easy *ra)
{
  const uint8_t *msg;
  const uint8_t *val;
  size_t msglen;
  size_t len;
  size_t want;
  uint8_t type;
  uint32_t code;
  CURLcode result = radmin_reply(data, rc, RADMIN_BLOCK + 1024, &code);
  if(result)
    return result;
  if(ra->discard) {
    ra->discard--;
    return CURLE_OK;
  }
  DEBUGASSERT(ra->nreads);
  want = ra->sizes[0];
  ra->nreads--;
  memmove(&ra->sizes[0], &ra->sizes[1], ra->nreads * sizeof(ra->sizes[0]));
  if(code) {
    failf(data, "Radmin server failed to read '%s': %s", ra->path,
          radmin_strerror(code));
    return (code == RADMIN_ERR_OPEN) ?
      CURLE_REMOTE_ACCESS_DENIED : CURLE_RECV_ERROR;
  }

  msg = rc->msg;
  msglen = rc->msglen;
  while(radmin_field(&msg, &msglen, &type, &val, &len)) {
    if(type == TLV_DATA) {
      ra->data = val;
      ra->datalen = len;
      break;
    }
  }
  if(!ra->datalen) {
    failf(data, "The file on the Radmin server is shorter than expected");
    return CURLE_PARTIAL_FILE;
  }
  if(ra->datalen > want) {
    ra->datalen = 0;
    return radmin_malformed(data);
  }
  if(ra->datalen < want) {
    /* this is the most that the server sends, start again from here */
    ra->block = ra->datalen;
    ra->next = ra->pos + (curl_off_t)ra->datalen;
    ra->discard = ra->nreads;
    ra->nreads = 0;
  }
  return CURLE_OK;
}

static CURLcode radmin_recv(struct Curl_easy *data, char *buf, size_t len,
                            size_t *pnread)
{
  struct radmin_conn *rc =
    Curl_conn_meta_get(data->conn, CURL_META_RADMIN_CONN);
  struct radmin_easy *ra = Curl_meta_get(data, CURL_META_RADMIN_EASY);

  *pnread = 0;
  if(!rc || !ra)
    return CURLE_FAILED_INIT;

  for(;;) {
    CURLcode result;

    if(ra->datalen) {
      size_t n = CURLMIN(len, ra->datalen);
      memcpy(buf, ra->data, n);
      ra->data += n;
      ra->datalen -= n;
      ra->pos += (curl_off_t)n;
      *pnread = n;
      return CURLE_OK;
    }
    if(!ra->discard) {
      if(ra->pos == ra->end)
        return radmin_run_cmds(data, rc, ra, &ra->postcmds);
      result = radmin_request_data(data, rc, ra);
      if(result)
        return result;
    }
    /* there are replies to wait for even if not everything could be sent */
    result = radmin_flush(data, rc);
    if(!result || (result == CURLE_AGAIN))
      result = radmin_recv_block(data, rc, ra);
    if(result)
      return result;
  }
}

/* Add a write or hash request to the end of the list */
static CURLcode radmin_add_block(struct radmin_easy *ra, curl_off_t offset,
                                 size_t len, struct radmin_block **pb)
{
  struct radmin_block **pnext = &ra->blocks;
  struct radmin_block *b = curlx_calloc(1, sizeof(*b));
  if(!b)
    return CURLE_OUT_OF_MEMORY;
  b->offset = offset;
  b->len = len;
  while(*pnext)
    pnext = &(*pnext)->next;
  *pnext = b;
  ra->nblocks++;
  ra->unacked += len;
  *pb = b;
  return CURLE_OK;
}

static CURLcode radmin_upload_data(struct Curl_easy *data,
                                   struct radmin_conn *rc,
                                   struct radmin_easy *ra, const uint8_t *buf,
                                   size_t len)
{
  curl_off_t offset = ra->offset;
  struct radmin_block *b;
  CURLcode result = radmin_add_block(ra, offset, len, &b);
  if(result)
    return result;
  ra->offset += (curl_off_t)len;

  if(!ra->delta || (ra->offset > ra->st.size))
    return radmin_send_write(data, rc, ra, offset, buf, len);

  /* write it only if the server has something else there */
  result = radmin_md5(rc, buf, len, b->md5);
  if(result)
    return result;
  b->data = curlx_malloc(len);
  if(!b->data)
    return CURLE_OUT_OF_MEMORY;
  memcpy(b->data, buf, len);
  return radmin_send_md5(data, rc, ra, offset, len);
}

/* Receive the reply to the oldest write or hash request */
static CURLcode radmin_upload_reply(struct Curl_easy *data,
                                    struct radmin_conn *rc,
                                    struct radmin_easy *ra)
{
  struct radmin_block *b = ra->blocks;
  uint32_t code;
  CURLcode result = radmin_reply(data, rc, 0, &code);
  if(result)
    return result;
  if(code) {
    failf(data, "Radmin server failed to write '%s': %s", ra->path,
          radmin_strerror(code));
    return CURLE_UPLOAD_FAILED;
  }
  if(b->data) {
    if(radmin_same(rc, b->len, b->md5))
      ra->skipped += (curl_off_t)b->len;
    else {
      struct radmin_block *w;
      result = radmin_add_block(ra, b->offset, b->len, &w);
      if(!result)
        result = radmin_send_write(data, rc, ra, b->offset, b->data, b->len);
    }
  }
  ra->blocks = b->next;
  ra->nblocks--;
  ra->unacked -= b->len;
  radmin_free_block(b);
  return result;
}

/* All writes need to be confirmed by the server. The last bytes are not
   reported as sent before that has happened, as the upload would be considered
   done. */
static CURLcode radmin_send(struct Curl_easy *data, const uint8_t *buf,
                            size_t blen, bool eos, size_t *pnwritten)
{
  struct radmin_conn *rc =
    Curl_conn_meta_get(data->conn, CURL_META_RADMIN_CONN);
  struct radmin_easy *ra = Curl_meta_get(data, CURL_META_RADMIN_EASY);

  *pnwritten = 0;
  if(!rc || !ra)
    return CURLE_FAILED_INIT;

  for(;;) {
    const bool ending = eos && (ra->taken == blen);
    size_t len;
    CURLcode result = radmin_flush(data, rc);
    if(result)
      return result;

    if(ra->blocks && (ending || (ra->unacked >= RADMIN_UNACKED) ||
                      (ra->nblocks >= RADMIN_WRITES))) {
      result = radmin_upload_reply(data, rc, ra);
      if(result)
        return result;
      continue;
    }

    if(ending) {
      if(ra->truncate && (ra->st.size > ra->offset)) {
        /* an empty write sets the end of the file */
        struct radmin_block *b;
        ra->truncate = FALSE;
        result = radmin_add_block(ra, ra->offset, 0, &b);
        if(!result)
          result = radmin_send_write(data, rc, ra, ra->offset, NULL, 0);
        if(result)
          return result;
        continue;
      }
      result = radmin_run_cmds(data, rc, ra, &ra->postcmds);
      if(result)
        return result;
      if(ra->delta)
        infof(data, "Radmin server had %" FMT_OFF_T " of %" FMT_OFF_T
              " bytes already", ra->skipped, ra->offset);
      ra->taken = 0;
      *pnwritten = blen;
      return CURLE_OK;
    }

    if(!blen)
      return CURLE_OK;
    len = CURLMIN(blen, RADMIN_BLOCK);
    result = radmin_upload_data(data, rc, ra, buf, len);
    if(result)
      return result;
    if(eos && (len == blen)) {
      ra->taken = len;
      continue;
    }
    result = radmin_flush(data, rc);
    if(result && (result != CURLE_AGAIN))
      return result;
    *pnwritten = len;
    return CURLE_OK;
  }
}

static CURLcode radmin_perform_pollset(struct Curl_easy *data,
                                       struct easy_pollset *ps)
{
  struct radmin_conn *rc =
    Curl_conn_meta_get(data->conn, CURL_META_RADMIN_CONN);
  struct radmin_easy *ra = Curl_meta_get(data, CURL_META_RADMIN_EASY);
  curl_socket_t sock = data->conn->chain.sock;

  if(!rc || !ra || (sock == CURL_SOCKET_BAD))
    return CURLE_OK;
  if(Curl_req_want_recv(data))
    return Curl_pollset_set(data, ps, sock, TRUE, radmin_want_flush(rc));
  if(Curl_req_want_send(data)) {
    /* ready for more data unless there are enough requests in flight or this
       is the end */
    if(!radmin_want_flush(rc) && !ra->taken && !ra->cmdsent &&
       (ra->unacked < RADMIN_UNACKED) && (ra->nblocks < RADMIN_WRITES) &&
       !data->req.upload_done)
      return Curl_pollset_set_out_only(data, ps, sock);
    return radmin_pollset(data, ps);
  }
  return CURLE_OK;
}

/***************************************************************************
 * Setup
 **************************************************************************/

static CURLcode radmin_done(struct Curl_easy *data, CURLcode status,
                            bool premature)
{
  struct radmin_conn *rc =
    Curl_conn_meta_get(data->conn, CURL_META_RADMIN_CONN);
  (void)premature;

  /* the next transfer can use the connection if there is nothing left from
     this one */
  if(!rc || (rc->state != RADMIN_READY) || rc->pending || rc->headlen ||
     radmin_want_flush(rc))
    connclose(data->conn);
  Curl_meta_remove(data, CURL_META_RADMIN_EASY);
  return status;
}

/* Get the options from the query part of the URL, in the same format as for
   VNC: "name=value" pairs separated by '&' */
static CURLcode radmin_parse_query(struct Curl_easy *data,
                                   struct radmin_easy *ra)
{
  const char *p = data->state.up.query;

  while(p && *p) {
    size_t len = strcspn(p, "&");
    size_t namelen = strcspn(p, "=&");
    if((namelen == 5) && curl_strnequal(p, "delta", 5)) {
      if((len != 7) || ((p[6] != '0') && (p[6] != '1'))) {
        failf(data, "Bad value in Radmin URL, use delta=1");
        return CURLE_URL_MALFORMAT;
      }
      ra->delta = (p[6] == '1');
    }
    else if(namelen)
      /* do not show the value, it may be a password */
      infof(data, "Ignoring unknown Radmin URL parameter '%.*s'",
            (int)namelen, p);
    p += len;
    if(*p)
      p++;
  }
  return CURLE_OK;
}

static CURLcode radmin_setup_connection(struct Curl_easy *data,
                                        struct connectdata *conn)
{
  struct radmin_conn *rc = curlx_calloc(1, sizeof(*rc));
  struct radmin_easy *ra;
  if(!rc)
    return CURLE_OUT_OF_MEMORY;
  curlx_dyn_init(&rc->request, RADMIN_MAX_SEND);
  curlx_dyn_init(&rc->sendbuf, RADMIN_MAX_SEND);
  if(Curl_conn_meta_set(conn, CURL_META_RADMIN_CONN, rc, radmin_conn_dtor))
    return CURLE_OUT_OF_MEMORY;

  ra = curlx_calloc(1, sizeof(*ra));
  if(!ra ||
     Curl_meta_set(data, CURL_META_RADMIN_EASY, ra, radmin_easy_dtor))
    return CURLE_OUT_OF_MEMORY;
  return radmin_parse_query(data, ra);
}

const struct Curl_protocol Curl_protocol_radmin = {
  radmin_setup_connection,              /* setup_connection */
  ZERO_NULL,                            /* setup_filters */
  radmin_do,                            /* do_it */
  radmin_done,                          /* done */
  ZERO_NULL,                            /* do_more */
  radmin_connect,                       /* connect_it */
  radmin_connecting,                    /* connecting */
  radmin_doing,                         /* doing */
  radmin_pollset,                       /* proto_pollset */
  radmin_pollset,                       /* doing_pollset */
  ZERO_NULL,                            /* domore_pollset */
  radmin_perform_pollset,               /* perform_pollset */
  ZERO_NULL,                            /* disconnect */
  ZERO_NULL,                            /* write_resp */
  ZERO_NULL,                            /* write_resp_hd */
  ZERO_NULL,                            /* connection_is_dead */
  ZERO_NULL,                            /* attach */
  ZERO_NULL,                            /* follow */
};

#endif /* USE_RADMIN */
