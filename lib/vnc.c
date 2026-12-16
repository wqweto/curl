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

#ifndef CURL_DISABLE_VNC

#include "curl_trc.h"
#include "cfilters.h"
#include "creds.h"
#include "curl_range.h"
#include "escape.h"
#include "multiif.h"
#include "parsedate.h"
#include "progress.h"
#include "select.h"
#include "sendf.h"
#include "strcase.h"
#include "transfer.h"
#include "url.h"
#include "curlx/strdup.h"
#include "curlx/strparse.h"
#include "curlx/timeval.h"
#include "vnc.h"
#include "vnc_des.h"

/* meta key for storing protocol meta at connection */
#define CURL_META_VNC_CONN   "meta:proto:vnc:conn"

/* RFB security types */
#define VNC_SEC_NONE      1
#define VNC_SEC_VNCAUTH   2
#define VNC_SEC_TIGHT     16
#define VNC_SEC_ULTRA     17 /* only tells that this is an UltraVNC server */

/* RFB server messages */
#define RFB_FRAMEBUFFER_UPDATE 0
#define RFB_SET_COLOUR_MAP     1
#define RFB_BELL               2
#define RFB_SERVER_CUT_TEXT    3
#define RFB_KEEPALIVE          13
#define RFB_FILE_TRANSFER      7 /* Ultra, in both directions */
#define RFB_TIGHT              0xFC /* first byte of the TIGHT_* codes */

#define RFB_SET_ENCODINGS      2 /* client message */

#define RFB_RECT_LEN           12 /* header of a rectangle */
#define RFB_ENC_DESKTOP_SIZE   0xFFFFFF21 /* -223, has no data */

/* messages of the Tight file transfer */
#define TIGHT_LIST                 0xFC000102
#define TIGHT_LIST_REPLY           0xFC000103
#define TIGHT_UPLOAD_START         0xFC000106
#define TIGHT_UPLOAD_START_REPLY   0xFC000107
#define TIGHT_UPLOAD_DATA          0xFC000108
#define TIGHT_UPLOAD_DATA_REPLY    0xFC000109
#define TIGHT_UPLOAD_END           0xFC00010A
#define TIGHT_UPLOAD_END_REPLY     0xFC00010B
#define TIGHT_DOWNLOAD_START       0xFC00010C
#define TIGHT_DOWNLOAD_START_REPLY 0xFC00010D
#define TIGHT_DOWNLOAD_DATA        0xFC00010E
#define TIGHT_DOWNLOAD_DATA_REPLY  0xFC00010F
#define TIGHT_DOWNLOAD_END         0xFC000110
#define TIGHT_MKDIR                0xFC000111
#define TIGHT_MKDIR_REPLY          0xFC000112
#define TIGHT_REMOVE               0xFC000113
#define TIGHT_REMOVE_REPLY         0xFC000114
#define TIGHT_RENAME               0xFC000115
#define TIGHT_RENAME_REPLY         0xFC000116
#define TIGHT_FAILED               0xFC000119

#define TIGHT_DATA_LEN        9  /* compression level and two sizes */
#define TIGHT_ENTRY_LEN       22 /* directory entry without the name */
#define TIGHT_DOWNLOAD_BLOCK  (256 * 1024)

/* content types of the Ultra file transfer */
#define ULTRA_DIR_REQUEST     1
#define ULTRA_DIR_PACKET      2
#define ULTRA_FILE_REQUEST    3
#define ULTRA_FILE_HEADER     4
#define ULTRA_FILE_PACKET     5
#define ULTRA_FILE_END        6
#define ULTRA_ABORT           7
#define ULTRA_FILE_OFFER      8
#define ULTRA_FILE_ACCEPT     9
#define ULTRA_COMMAND         10
#define ULTRA_COMMAND_REPLY   11
#define ULTRA_CHECKSUMS       12
#define ULTRA_ACCESS          14
#define ULTRA_VERSION         17

/* content parameters of ULTRA_DIR_REQUEST and ULTRA_DIR_PACKET */
#define ULTRA_DIR_CONTENT     1
#define ULTRA_DIR_DRIVES      2
#define ULTRA_DIR_UNICODE     0x8000

/* content parameters of ULTRA_COMMAND */
#define ULTRA_CMD_MKDIR       1
#define ULTRA_CMD_REMOVE      4
#define ULTRA_CMD_RENAME      5

#define ULTRA_HEAD_LEN        12 /* message header */
#define ULTRA_PACKET          8192 /* servers ignore larger blocks */
#define ULTRA_TIME_LEN        17 /* ",MM/DD/YYYY HH:MM" */

/* the WIN32_FIND_DATA structure */
#define ULTRA_FIND_NAME       44 /* offset of the name */
#define ULTRA_ATTR_DIRECTORY  0x10
#define ULTRA_MAX_NAME        (2 * VNC_MAX_HEAD) /* as UTF-8 */

#define VNC_UPLOAD_BLOCK      (64 * 1024)

#define VNC_VERSION_LEN   12 /* "RFB 003.008\n" */
#define VNC_INIT_LEN      24 /* ServerInit without the name */
#define VNC_CAP_LEN       16 /* a Tight capability */

/* limits for what the server may send */
#define VNC_MAX_CAPS      1024
#define VNC_MAX_TEXT      1024 /* the rest of an error text is ignored */

#define VNC_MAX_PATH      (64 * 1024) /* in a command */
#define VNC_MAX_SKIP      100 /* messages to skip in one go */
#define VNC_MAX_LIST      (16 * 1024 * 1024) /* a directory listing */
#define VNC_MAX_LINE      (17 * 1024 * 1024) /* a line of output */

/* fits a list with 255 security types, a Windows directory entry and the
   name of a file */
#define VNC_MAX_HEAD      1024
#define VNC_MAX_SEND      (1024 * 1024)

typedef enum {
  VNC_STOP,         /* nothing in progress */
  VNC_VERSION,      /* protocol version of the server */
  VNC_SECTYPE33,    /* security type chosen by a 3.3 server */
  VNC_SECLIST,      /* security types offered by the server */
  VNC_TUNNELS,      /* Tight: number of tunnel types */
  VNC_AUTHS,        /* Tight: number of auth types */
  VNC_AUTHLIST,     /* Tight: the list of auth types */
  VNC_CHALLENGE,    /* VNC authentication challenge */
  VNC_SECRESULT,    /* result of the security handshake */
  VNC_REASONLEN,    /* length of the text that explains a failure */
  VNC_REASON,       /* the text that explains a failure */
  VNC_SERVERINIT,   /* ServerInit */
  VNC_CAPCOUNT,     /* Tight: number of capabilities */
  VNC_CAPS,         /* Tight: the list of capabilities */

  VNC_COMMANDS,     /* commands before the transfer */
  VNC_LIST,         /* wait for a directory listing */
  VNC_LISTHEAD,     /* size of the listing */
  VNC_LISTDATA,     /* the listing */
  VNC_DLSTART,      /* wait for a download to start */
  VNC_ULSTART,      /* wait for an upload to start */

  VNC_DATA,         /* download: wait for file data */
  VNC_DATAHEAD,     /* download: size of the file data */
  VNC_DATAEND,      /* download: end of the file */
  VNC_UPLOAD,       /* upload in progress */

  VNC_UACCESS,      /* Ultra: wait for permission */
  VNC_ULIST,        /* Ultra: wait for a directory listing */
  VNC_UNEXT,        /* Ultra: wait for a directory entry */
  VNC_UENTRY,       /* Ultra: a directory entry */
  VNC_UDRIVES,      /* Ultra: wait for a list of drives */
  VNC_UDRIVELIST,   /* Ultra: a list of drives */
  VNC_UFILE,        /* Ultra: wait for a download to start */
  VNC_UFILENAME,    /* Ultra: name, time and size of the download */
  VNC_UOFFER        /* Ultra: wait for an upload to start */
} vncstate;

/* the file transfer protocol */
typedef enum {
  VNC_FT_NONE,
  VNC_FT_TIGHT,
  VNC_FT_ULTRA
} vncft;

typedef enum {
  VNC_OP_MKDIR,
  VNC_OP_REMOVE,
  VNC_OP_RENAME
} vncop;

/* a command for the server, not a transfer */
struct vnc_cmd {
  struct vnc_cmd *next;
  char *path;
  char *target;              /* the new name for VNC_OP_RENAME */
  vncop op;
  BIT(acceptfail);           /* continue if it fails */
};

struct vnc_conn {
  vncstate state;
  vncft want_ft;             /* requested with ?ft= in the URL */
  vncft ft;                  /* the one in use */
  struct dynbuf sendbuf;     /* not yet sent */
  size_t sent;               /* number of bytes sent from sendbuf */
  uint8_t head[VNC_MAX_HEAD]; /* fixed size part of a message */
  size_t headlen;            /* number of bytes in head */
  curl_off_t skip;           /* bytes to read and throw away */
  char text[VNC_MAX_TEXT + 1]; /* error text from the server */
  size_t textlen;            /* number of bytes in text */
  size_t textsize;           /* number of bytes wanted in text */
  CURLcode failcode;         /* error to return after the reason */
  unsigned int minor;        /* protocol version in use is 3.minor */
  unsigned int ncaps;        /* Tight: capabilities left to read */
  unsigned int nsrvcaps;     /* Tight: number of server messages */
  unsigned int nclicaps;     /* Tight: number of client messages */
  unsigned int capno;        /* Tight: index of the next capability */
  unsigned int rects;        /* rectangles left in a framebuffer update */
  char *path;                /* decoded path without a slash at the end */
  char *winpath;             /* Ultra: the path in Windows format */
  struct vnc_cmd *precmds;   /* commands to run before the transfer */
  struct vnc_cmd *postcmds;  /* and after it */
  struct dynbuf list;        /* directory listing */
  size_t left;               /* bytes left in the current block */
  curl_off_t filesize;       /* size, when 'found' */
  time_t mtime;              /* modification time, when 'found' */
  curl_off_t received;       /* download: bytes of the file received */
  uint32_t requested;        /* download: size of the requested block */
  uint32_t ack;              /* upload: the message to wait for or zero */
  size_t taken;              /* upload: bytes sent, but not reported yet */
  unsigned int uparam;       /* Ultra: content parameter of the message */
  uint32_t usize;            /* Ultra: size field of the message */
  uint32_t ulen;             /* Ultra: length of the data in the message */
  BIT(tight);                /* Tight security type in use */
  BIT(ultra);                /* UltraVNC server */
  BIT(auth_none);            /* Tight: auth type "none" is offered */
  BIT(auth_vnc);             /* Tight: auth type "VNC" is offered */
  BIT(can_download);         /* Tight: the server allows downloads */
  BIT(can_upload);           /* Tight: the server allows uploads */
  BIT(can_mkdir);            /* Tight: the server can create directories */
  BIT(can_remove);           /* Tight: the server can remove files */
  BIT(can_rename);           /* Tight: the server can rename files */
  BIT(cmdsent);              /* the first command in the list was sent */
  BIT(failtext);             /* Tight: skip the text of an ignored failure */
  BIT(made_dirs);            /* created the directories for the upload */
  BIT(isdir);                /* the path in the URL ends with a slash */
  BIT(statting);             /* the listing is to find a single file */
  BIT(found);                /* the file was found */
  BIT(found_dir);            /* and it is a directory */
  BIT(transfer);             /* download has started */
  BIT(eos);                  /* got the end of the file */
  BIT(utf8);                 /* Ultra: the server uses UTF-8 names */
  BIT(listed);               /* Ultra: got the end of a listing */
  BIT(failed);               /* Ultra: there is no listing */
};

static void vnc_free_cmds(struct vnc_cmd *cmd)
{
  while(cmd) {
    struct vnc_cmd *next = cmd->next;
    curlx_free(cmd->path);
    curlx_free(cmd->target);
    curlx_free(cmd);
    cmd = next;
  }
}

static void vnc_conn_dtor(const void *key, size_t klen, void *entry)
{
  struct vnc_conn *vc = entry;
  (void)key;
  (void)klen;
  curlx_dyn_free(&vc->sendbuf);
  curlx_dyn_free(&vc->list);
  curlx_free(vc->path);
  curlx_free(vc->winpath);
  vnc_free_cmds(vc->precmds);
  vnc_free_cmds(vc->postcmds);
  curlx_free(vc);
}

static void vnc_state(struct vnc_conn *vc, vncstate state)
{
  vc->state = state;
  vc->headlen = 0;
}

/***************************************************************************
 * Low level I/O
 *
 * The transfer loop waits for activity on the socket. To never wait for
 * something that has arrived already, nothing is read from the connection
 * beyond what the current state needs.
 **************************************************************************/

static uint32_t vnc_get32(const uint8_t *p)
{
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
    ((uint32_t)p[2] << 8) | p[3];
}

static unsigned int vnc_get16(const uint8_t *p)
{
  return ((unsigned int)p[0] << 8) | p[1];
}

static uint32_t vnc_getle32(const uint8_t *p)
{
  return ((uint32_t)p[3] << 24) | ((uint32_t)p[2] << 16) |
    ((uint32_t)p[1] << 8) | p[0];
}

/* Returns -1 for a value that does not fit */
static curl_off_t vnc_get64(const uint8_t *p)
{
  if(p[0] & 0x80)
    return -1;
  return ((curl_off_t)vnc_get32(p) << 32) | (curl_off_t)vnc_get32(&p[4]);
}

static CURLcode vnc_add32(struct vnc_conn *vc, uint32_t v)
{
  uint8_t b[4];
  b[0] = (uint8_t)(v >> 24);
  b[1] = (uint8_t)((v >> 16) & 0xff);
  b[2] = (uint8_t)((v >> 8) & 0xff);
  b[3] = (uint8_t)(v & 0xff);
  return curlx_dyn_addn(&vc->sendbuf, b, sizeof(b));
}

static CURLcode vnc_add64(struct vnc_conn *vc, curl_off_t v)
{
  CURLcode result = vnc_add32(vc, (uint32_t)(v >> 32));
  if(!result)
    result = vnc_add32(vc, (uint32_t)(v & 0xffffffff));
  return result;
}

static CURLcode vnc_add8(struct vnc_conn *vc, uint8_t v)
{
  return curlx_dyn_addn(&vc->sendbuf, &v, 1);
}

/* Send what is left in the send buffer. Returns CURLE_AGAIN when the
   connection does not take all of it. */
static CURLcode vnc_flush(struct Curl_easy *data, struct vnc_conn *vc)
{
  size_t len = curlx_dyn_len(&vc->sendbuf);

  while(vc->sent < len) {
    size_t nwritten;
    CURLcode result =
      Curl_cf_send(data, curlx_dyn_uptr(&vc->sendbuf) + vc->sent,
                   len - vc->sent, FALSE, &nwritten);
    if(result)
      return result;
    vc->sent += nwritten;
  }
  curlx_dyn_reset(&vc->sendbuf);
  vc->sent = 0;
  return CURLE_OK;
}

static bool vnc_want_flush(struct vnc_conn *vc)
{
  return curlx_dyn_len(&vc->sendbuf) > vc->sent;
}

/* Read from the server, treats a closed connection as an error */
static CURLcode vnc_read(struct Curl_easy *data, struct vnc_conn *vc,
                         void *buf, size_t len, size_t *pnread)
{
  CURLcode result = Curl_cf_recv(data, buf, len, pnread);
  if(!result && !*pnread) {
    failf(data, "VNC server closed the connection");
    return vc->transfer ? CURLE_PARTIAL_FILE : CURLE_RECV_ERROR;
  }
  return result;
}

/* Read until there are 'len' bytes in the head buffer. Returns CURLE_AGAIN
   when there are not enough of them yet. */
static CURLcode vnc_head(struct Curl_easy *data, struct vnc_conn *vc,
                         size_t len)
{
  DEBUGASSERT(len <= sizeof(vc->head));
  while(vc->headlen < len) {
    size_t nread;
    CURLcode result = vnc_read(data, vc, &vc->head[vc->headlen],
                               len - vc->headlen, &nread);
    if(result)
      return result;
    vc->headlen += nread;
  }
  return CURLE_OK;
}

/* Throw away bytes from the server. Returns CURLE_AGAIN when not all of them
   have arrived yet. */
static CURLcode vnc_skip(struct Curl_easy *data, struct vnc_conn *vc)
{
  while(vc->skip) {
    char scratch[1024];
    size_t nread;
    size_t len = (vc->skip > (curl_off_t)sizeof(scratch)) ?
      sizeof(scratch) : (size_t)vc->skip;
    CURLcode result = vnc_read(data, vc, scratch, len, &nread);
    if(result)
      return result;
    vc->skip -= (curl_off_t)nread;
  }
  return CURLE_OK;
}

/* Make text from the server safe to show: one line, no control codes */
static void vnc_clean_text(struct vnc_conn *vc)
{
  size_t i;
  while(vc->textlen && ((unsigned char)vc->text[vc->textlen - 1] <= ' '))
    vc->textlen--;
  vc->text[vc->textlen] = 0;
  for(i = 0; i < vc->textlen; i++) {
    unsigned char c = (unsigned char)vc->text[i];
    if(c < ' ' || c == 0x7f)
      vc->text[i] = ' ';
  }
}

/***************************************************************************
 * Handshake
 **************************************************************************/

/* The security handshake ended with a failure that the server explains */
static CURLcode vnc_expect_reason(struct vnc_conn *vc, CURLcode failcode)
{
  vc->failcode = failcode;
  vnc_state(vc, VNC_REASONLEN);
  return CURLE_OK;
}

static CURLcode vnc_fail_reason(struct Curl_easy *data, struct vnc_conn *vc)
{
  const char *what = (vc->failcode == CURLE_LOGIN_DENIED) ?
    "VNC authentication failed" : "VNC server refused the connection";
  vnc_clean_text(vc);
  if(vc->textlen)
    failf(data, "%s: %s", what, vc->text);
  else
    failf(data, "%s", what);
  return vc->failcode;
}

static CURLcode vnc_st_version(struct Curl_easy *data, struct vnc_conn *vc)
{
  const uint8_t *h = vc->head;
  unsigned int major;
  size_t i;
  CURLcode result = vnc_head(data, vc, VNC_VERSION_LEN);
  if(result)
    return result;

  /* "RFB xxx.yyy\n" */
  for(i = 4; i < VNC_VERSION_LEN - 1; i++) {
    if((i != 7) && !ISDIGIT(h[i]))
      break;
  }
  if((i != VNC_VERSION_LEN - 1) || memcmp(h, "RFB ", 4) ||
     (h[7] != '.') || (h[11] != '\n')) {
    failf(data, "This is not a VNC server");
    return CURLE_WEIRD_SERVER_REPLY;
  }
  major = ((h[4] - '0') * 100) + ((h[5] - '0') * 10) + (h[6] - '0');
  vc->minor = ((h[8] - '0') * 100) + ((h[9] - '0') * 10) + (h[10] - '0');
  infof(data, "VNC server version %u.%u", major, vc->minor);

  if(major < 3) {
    failf(data, "Unsupported VNC server version %u.%u", major, vc->minor);
    return CURLE_WEIRD_SERVER_REPLY;
  }
  /* there are 3.3, 3.7 and 3.8, anything else is treated as the closest
     older one */
  if((major > 3) || (vc->minor > 8))
    vc->minor = 8;
  else if(vc->minor < 7)
    vc->minor = 3;

  result = curlx_dyn_addf(&vc->sendbuf, "RFB 003.%03u\n", vc->minor);
  if(!result)
    vnc_state(vc, (vc->minor == 3) ? VNC_SECTYPE33 : VNC_SECLIST);
  return result;
}

static CURLcode vnc_need_passwd(struct Curl_easy *data)
{
  if(!Curl_creds_has_passwd(data->conn->creds)) {
    failf(data, "VNC server requires a password");
    return CURLE_LOGIN_DENIED;
  }
  return CURLE_OK;
}

static CURLcode vnc_no_ft(struct Curl_easy *data)
{
  failf(data, "VNC server does not support file transfer");
  return CURLE_UNSUPPORTED_PROTOCOL;
}

static CURLcode vnc_no_auth(struct Curl_easy *data)
{
  failf(data, "VNC server offers no supported authentication method");
  return CURLE_AUTH_ERROR;
}

/* Continue with the given authentication, it has been agreed on already */
static CURLcode vnc_start_auth(struct Curl_easy *data, struct vnc_conn *vc,
                               unsigned int type)
{
  CURLcode result = CURLE_OK;
  switch(type) {
  case VNC_SEC_VNCAUTH:
    result = vnc_need_passwd(data);
    vnc_state(vc, VNC_CHALLENGE);
    break;
  case VNC_SEC_NONE:
    if(vc->minor >= 8)
      vnc_state(vc, VNC_SECRESULT);
    else {
      /* there is no result, send a ClientInit with the 'shared' flag. Without
         it the server disconnects all other clients. */
      result = vnc_add8(vc, 1);
      vnc_state(vc, VNC_SERVERINIT);
    }
    break;
  case VNC_SEC_TIGHT:
    vc->tight = TRUE;
    vnc_state(vc, VNC_TUNNELS);
    break;
  default:
    return vnc_no_auth(data);
  }
  return result;
}

static CURLcode vnc_st_sectype33(struct Curl_easy *data, struct vnc_conn *vc)
{
  uint32_t type;
  CURLcode result = vnc_head(data, vc, 4);
  if(result)
    return result;
  type = vnc_get32(vc->head);
  if(!type)
    return vnc_expect_reason(vc, CURLE_REMOTE_ACCESS_DENIED);
  if((type != VNC_SEC_NONE) && (type != VNC_SEC_VNCAUTH))
    return vnc_no_auth(data);
  if(vc->want_ft != VNC_FT_ULTRA)
    /* this version has no way to tell that there is file transfer */
    return vnc_no_ft(data);
  return vnc_start_auth(data, vc, type);
}

static CURLcode vnc_st_seclist(struct Curl_easy *data, struct vnc_conn *vc)
{
  bool none = FALSE, vncauth = FALSE, tight = FALSE;
  unsigned int type = 0;
  size_t num;
  size_t i;
  CURLcode result = vnc_head(data, vc, 1);
  if(result)
    return result;
  num = vc->head[0];
  if(!num)
    return vnc_expect_reason(vc, CURLE_REMOTE_ACCESS_DENIED);
  result = vnc_head(data, vc, 1 + num);
  if(result)
    return result;

  for(i = 1; i <= num; i++) {
    switch(vc->head[i]) {
    case VNC_SEC_NONE:
      none = TRUE;
      break;
    case VNC_SEC_VNCAUTH:
      vncauth = TRUE;
      break;
    case VNC_SEC_TIGHT:
      tight = TRUE;
      break;
    case VNC_SEC_ULTRA:
      vc->ultra = TRUE;
      break;
    default:
      break;
    }
  }
  if(!none && !vncauth && !tight)
    return vnc_no_auth(data);

  if(tight && (vc->want_ft != VNC_FT_ULTRA))
    type = VNC_SEC_TIGHT;
  else if((vc->want_ft == VNC_FT_TIGHT) ||
          (!vc->ultra && (vc->want_ft != VNC_FT_ULTRA)))
    return vnc_no_ft(data);
  else if(none && (!vncauth || !Curl_creds_has_passwd(data->conn->creds)))
    type = VNC_SEC_NONE;
  else if(vncauth)
    type = VNC_SEC_VNCAUTH;
  else
    type = VNC_SEC_TIGHT;

  result = vnc_add8(vc, (uint8_t)type);
  if(!result)
    result = vnc_start_auth(data, vc, type);
  return result;
}

static CURLcode vnc_st_tunnels(struct Curl_easy *data, struct vnc_conn *vc)
{
  uint32_t num;
  CURLcode result = vnc_head(data, vc, 4);
  if(result)
    return result;
  num = vnc_get32(vc->head);
  if(num > VNC_MAX_CAPS) {
    failf(data, "Bad number of VNC tunnel types: %u", (unsigned int)num);
    return CURLE_WEIRD_SERVER_REPLY;
  }
  if(num) {
    /* use no tunnel */
    vc->skip = (curl_off_t)num * VNC_CAP_LEN;
    result = vnc_add32(vc, 0);
  }
  vnc_state(vc, VNC_AUTHS);
  return result;
}

static CURLcode vnc_st_auths(struct Curl_easy *data, struct vnc_conn *vc)
{
  uint32_t num;
  CURLcode result = vnc_head(data, vc, 4);
  if(result)
    return result;
  num = vnc_get32(vc->head);
  if(num > VNC_MAX_CAPS) {
    failf(data, "Bad number of VNC authentication types: %u",
          (unsigned int)num);
    return CURLE_WEIRD_SERVER_REPLY;
  }
  if(!num)
    return vnc_start_auth(data, vc, VNC_SEC_NONE);
  vc->ncaps = num;
  vnc_state(vc, VNC_AUTHLIST);
  return CURLE_OK;
}

static CURLcode vnc_st_authlist(struct Curl_easy *data, struct vnc_conn *vc)
{
  unsigned int type;
  CURLcode result;

  while(vc->ncaps) {
    uint32_t code;
    result = vnc_head(data, vc, VNC_CAP_LEN);
    if(result)
      return result;
    code = vnc_get32(vc->head);
    if(code == VNC_SEC_NONE)
      vc->auth_none = TRUE;
    else if(code == VNC_SEC_VNCAUTH)
      vc->auth_vnc = TRUE;
    vc->headlen = 0;
    vc->ncaps--;
  }
  if(vc->auth_none &&
     (!vc->auth_vnc || !Curl_creds_has_passwd(data->conn->creds)))
    type = VNC_SEC_NONE;
  else if(vc->auth_vnc)
    type = VNC_SEC_VNCAUTH;
  else
    return vnc_no_auth(data);

  result = vnc_add32(vc, type);
  if(!result)
    result = vnc_start_auth(data, vc, type);
  return result;
}

static CURLcode vnc_st_challenge(struct Curl_easy *data, struct vnc_conn *vc)
{
  uint8_t response[VNC_CHALLENGE_LEN];
  CURLcode result = vnc_head(data, vc, VNC_CHALLENGE_LEN);
  if(result)
    return result;
  Curl_vnc_auth(Curl_creds_passwd(data->conn->creds), vc->head, response);
  result = curlx_dyn_addn(&vc->sendbuf, response, sizeof(response));
  vnc_state(vc, VNC_SECRESULT);
  return result;
}

static CURLcode vnc_st_secresult(struct Curl_easy *data, struct vnc_conn *vc)
{
  CURLcode result = vnc_head(data, vc, 4);
  if(result)
    return result;
  if(vnc_get32(vc->head)) {
    if(vc->minor >= 8)
      return vnc_expect_reason(vc, CURLE_LOGIN_DENIED);
    vc->failcode = CURLE_LOGIN_DENIED;
    return vnc_fail_reason(data, vc);
  }
  /* ClientInit with the 'shared' flag, see vnc_start_auth() */
  result = vnc_add8(vc, 1);
  vnc_state(vc, VNC_SERVERINIT);
  return result;
}

/* The failure is known already, nothing that goes wrong while reading the
   reason for it may hide that */
static CURLcode vnc_st_reason(struct Curl_easy *data, struct vnc_conn *vc)
{
  CURLcode result;
  size_t nread;

  if(vc->state == VNC_REASONLEN) {
    uint32_t len;
    while(vc->headlen < 4) {
      result = Curl_cf_recv(data, (char *)&vc->head[vc->headlen],
                            4 - vc->headlen, &nread);
      if(result == CURLE_AGAIN)
        return result;
      if(result || !nread)
        return vnc_fail_reason(data, vc);
      vc->headlen += nread;
    }
    len = vnc_get32(vc->head);
    vc->textlen = 0;
    vc->textsize = CURLMIN(len, VNC_MAX_TEXT);
    vnc_state(vc, VNC_REASON);
  }
  while(vc->textlen < vc->textsize) {
    result = Curl_cf_recv(data, &vc->text[vc->textlen],
                          vc->textsize - vc->textlen, &nread);
    if(result == CURLE_AGAIN)
      return result;
    if(result || !nread)
      break;
    vc->textlen += nread;
  }
  return vnc_fail_reason(data, vc);
}

static CURLcode vnc_st_serverinit(struct Curl_easy *data, struct vnc_conn *vc)
{
  CURLcode result = vnc_head(data, vc, VNC_INIT_LEN);
  if(result)
    return result;
  /* the desktop size, the pixel format and the name are of no interest */
  vc->skip = (curl_off_t)vnc_get32(&vc->head[20]);
  vnc_state(vc, vc->tight ? VNC_CAPCOUNT : VNC_STOP);
  return CURLE_OK;
}

static CURLcode vnc_st_capcount(struct Curl_easy *data, struct vnc_conn *vc)
{
  unsigned int nenc;
  CURLcode result = vnc_head(data, vc, 8);
  if(result)
    return result;
  vc->nsrvcaps = vnc_get16(&vc->head[0]);
  vc->nclicaps = vnc_get16(&vc->head[2]);
  nenc = vnc_get16(&vc->head[4]);
  if((vc->nsrvcaps > VNC_MAX_CAPS) || (vc->nclicaps > VNC_MAX_CAPS) ||
     (nenc > VNC_MAX_CAPS)) {
    failf(data, "Too many VNC server capabilities");
    return CURLE_WEIRD_SERVER_REPLY;
  }
  vc->ncaps = vc->nsrvcaps + vc->nclicaps + nenc;
  vc->capno = 0;
  vnc_state(vc, VNC_CAPS);
  return CURLE_OK;
}

static CURLcode vnc_st_caps(struct Curl_easy *data, struct vnc_conn *vc)
{
  while(vc->capno < vc->ncaps) {
    CURLcode result = vnc_head(data, vc, VNC_CAP_LEN);
    if(result)
      return result;
    if((vc->capno >= vc->nsrvcaps) &&
       (vc->capno < vc->nsrvcaps + vc->nclicaps)) {
      uint32_t code = vnc_get32(vc->head);
      if(code == TIGHT_DOWNLOAD_START)
        vc->can_download = TRUE;
      else if(code == TIGHT_UPLOAD_START)
        vc->can_upload = TRUE;
      else if(code == TIGHT_MKDIR)
        vc->can_mkdir = TRUE;
      else if(code == TIGHT_REMOVE)
        vc->can_remove = TRUE;
      else if(code == TIGHT_RENAME)
        vc->can_rename = TRUE;
    }
    vc->headlen = 0;
    vc->capno++;
  }
  vnc_state(vc, VNC_STOP);
  return CURLE_OK;
}

/* The connection is up, decide how to transfer files */
static CURLcode vnc_select_ft(struct Curl_easy *data, struct vnc_conn *vc)
{
  if((vc->want_ft != VNC_FT_ULTRA) &&
     (vc->can_download || vc->can_upload))
    vc->ft = VNC_FT_TIGHT;
  else if((vc->want_ft == VNC_FT_ULTRA) ||
          ((vc->want_ft != VNC_FT_TIGHT) && vc->ultra))
    vc->ft = VNC_FT_ULTRA;
  else
    return vnc_no_ft(data);

  infof(data, "VNC connection is ready, using %s file transfer",
        (vc->ft == VNC_FT_TIGHT) ? "Tight" : "Ultra");
  return CURLE_OK;
}

static CURLcode vnc_connecting(struct Curl_easy *data, bool *done)
{
  struct vnc_conn *vc = Curl_conn_meta_get(data->conn, CURL_META_VNC_CONN);
  CURLcode result = CURLE_OK;

  *done = FALSE;
  if(!vc)
    return CURLE_FAILED_INIT;

  while(!result) {
    result = vnc_flush(data, vc);
    if(!result)
      result = vnc_skip(data, vc);
    if(result)
      break;

    switch(vc->state) {
    case VNC_VERSION:
      result = vnc_st_version(data, vc);
      break;
    case VNC_SECTYPE33:
      result = vnc_st_sectype33(data, vc);
      break;
    case VNC_SECLIST:
      result = vnc_st_seclist(data, vc);
      break;
    case VNC_TUNNELS:
      result = vnc_st_tunnels(data, vc);
      break;
    case VNC_AUTHS:
      result = vnc_st_auths(data, vc);
      break;
    case VNC_AUTHLIST:
      result = vnc_st_authlist(data, vc);
      break;
    case VNC_CHALLENGE:
      result = vnc_st_challenge(data, vc);
      break;
    case VNC_SECRESULT:
      result = vnc_st_secresult(data, vc);
      break;
    case VNC_REASONLEN:
    case VNC_REASON:
      result = vnc_st_reason(data, vc);
      break;
    case VNC_SERVERINIT:
      result = vnc_st_serverinit(data, vc);
      break;
    case VNC_CAPCOUNT:
      result = vnc_st_capcount(data, vc);
      break;
    case VNC_CAPS:
      result = vnc_st_caps(data, vc);
      break;
    default:
      result = vnc_select_ft(data, vc);
      if(!result)
        *done = TRUE;
      return result;
    }
  }
  return (result == CURLE_AGAIN) ? CURLE_OK : result;
}

static CURLcode vnc_connect(struct Curl_easy *data, bool *done)
{
  struct vnc_conn *vc = Curl_conn_meta_get(data->conn, CURL_META_VNC_CONN);

  if(!vc)
    return CURLE_FAILED_INIT;
  if(Curl_creds_has_user(data->conn->creds))
    infof(data, "VNC has no usernames, ignoring the given one");

  vnc_state(vc, VNC_VERSION);
  return vnc_connecting(data, done);
}

static CURLcode vnc_pollset(struct Curl_easy *data, struct easy_pollset *ps)
{
  struct vnc_conn *vc = Curl_conn_meta_get(data->conn, CURL_META_VNC_CONN);
  curl_socket_t sock = data->conn->chain.sock;

  if(!vc || (sock == CURL_SOCKET_BAD))
    return CURLE_OK;
  if(vnc_want_flush(vc))
    return Curl_pollset_set_out_only(data, ps, sock);
  return Curl_pollset_set_in_only(data, ps, sock);
}

/***************************************************************************
 * Messages from the server
 **************************************************************************/

/* Read the start of the next file transfer message and return its 32-bit code
   for Tight and its content type for Ultra. Other messages that the server may
   send at any time are skipped. */
static CURLcode vnc_msg(struct Curl_easy *data, struct vnc_conn *vc,
                        uint32_t *pcode)
{
  const uint8_t *h = vc->head;
  int count = 0;
  for(;;) {
    uint32_t len;
    CURLcode result = vnc_skip(data, vc);
    if(result)
      return result;

    if(count++ == VNC_MAX_SKIP) {
      /* do not let a server keep us here */
      Curl_multi_mark_dirty(data);
      return CURLE_AGAIN;
    }

    if(vc->rects) {
      /* no update is ever requested, there must be no pixels in it */
      result = vnc_head(data, vc, RFB_RECT_LEN);
      if(result)
        return result;
      if(vnc_get32(&h[8]) != RFB_ENC_DESKTOP_SIZE) {
        failf(data, "Unexpected VNC framebuffer update");
        return CURLE_WEIRD_SERVER_REPLY;
      }
      vc->headlen = 0;
      vc->rects--;
      continue;
    }

    result = vnc_head(data, vc, 1);
    if(result)
      return result;

    if(vc->failtext) {
      /* A failure is followed by the length of a text, but there are servers
         that do not send it. A length always starts with zero here. */
      if(!h[0]) {
        result = vnc_head(data, vc, 4);
        if(result)
          return result;
        vc->skip = (curl_off_t)vnc_get32(h);
        vc->headlen = 0;
      }
      vc->failtext = FALSE;
      if(!vc->headlen)
        continue;
    }

    if(h[0] == ((vc->ft == VNC_FT_ULTRA) ? RFB_TIGHT : RFB_FILE_TRANSFER)) {
      failf(data, "Unexpected VNC file transfer message");
      return CURLE_WEIRD_SERVER_REPLY;
    }

    switch(h[0]) {
    case RFB_FRAMEBUFFER_UPDATE:
      result = vnc_head(data, vc, 4);
      if(result)
        return result;
      vc->rects = vnc_get16(&h[2]);
      break;
    case RFB_SET_COLOUR_MAP:
      result = vnc_head(data, vc, 6);
      if(result)
        return result;
      vc->skip = (curl_off_t)vnc_get16(&h[4]) * 6;
      break;
    case RFB_BELL:
    case RFB_KEEPALIVE:
      break;
    case RFB_SERVER_CUT_TEXT:
      result = vnc_head(data, vc, 8);
      if(result)
        return result;
      len = vnc_get32(&h[4]);
      if(len & 0x80000000)
        /* negative for the extended clipboard */
        len = ~len + 1;
      vc->skip = (curl_off_t)len;
      break;
    case RFB_FILE_TRANSFER:
      result = vnc_head(data, vc, ULTRA_HEAD_LEN);
      if(result)
        return result;
      vc->uparam = h[2] | ((unsigned int)h[3] << 8);
      vc->usize = vnc_get32(&h[4]);
      vc->ulen = vnc_get32(&h[8]);
      if(h[1] != ULTRA_VERSION) {
        *pcode = h[1];
        vc->headlen = 0;
        return CURLE_OK;
      }
      vc->skip = (curl_off_t)vc->ulen;
      if(vc->uparam >= 4)
        vc->utf8 = TRUE;
      break;
    case RFB_TIGHT:
      result = vnc_head(data, vc, 4);
      if(result)
        return result;
      *pcode = vnc_get32(h);
      vc->headlen = 0;
      return CURLE_OK;
    default:
      failf(data, "Unexpected VNC message type %u", (unsigned int)h[0]);
      return CURLE_WEIRD_SERVER_REPLY;
    }
    vc->headlen = 0;
  }
}

static CURLcode vnc_bad_reply(struct Curl_easy *data, uint32_t code)
{
  failf(data, "Unexpected VNC file transfer message 0x%x",
        (unsigned int)code);
  return CURLE_WEIRD_SERVER_REPLY;
}

/***************************************************************************
 * Tight file transfer
 **************************************************************************/

/* The server sent a LastRequestFailed. An error text should follow, but there
   are servers that do not send any. Therefore, only use what has arrived
   already and never wait for it. */
static CURLcode tight_failed(struct Curl_easy *data, struct vnc_conn *vc,
                             CURLcode failcode, const char *what,
                             const char *path)
{
  size_t nread;

  vc->headlen = 0;
  vc->textlen = 0;
  while(vc->headlen < 4) {
    if(Curl_cf_recv(data, (char *)&vc->head[vc->headlen], 4 - vc->headlen,
                    &nread) || !nread)
      break;
    vc->headlen += nread;
  }
  if(vc->headlen == 4) {
    uint32_t len = vnc_get32(vc->head);
    vc->textsize = CURLMIN(len, VNC_MAX_TEXT);
    while(vc->textlen < vc->textsize) {
      if(Curl_cf_recv(data, &vc->text[vc->textlen],
                      vc->textsize - vc->textlen, &nread) || !nread)
        break;
      vc->textlen += nread;
    }
  }
  vnc_clean_text(vc);
  failf(data, "VNC server failed to %s '%s'%s%s", what, path,
        vc->textlen ? ": " : "", vc->text);
  return failcode;
}

/* Add a string: the length and the terminating zero are both included */
static CURLcode tight_add_str(struct vnc_conn *vc, const char *str,
                              size_t len)
{
  CURLcode result = vnc_add32(vc, (uint32_t)(len + 1));
  if(!result)
    result = curlx_dyn_addn(&vc->sendbuf, str, len);
  if(!result)
    result = vnc_add8(vc, 0);
  return result;
}

/* Ask for the content of a directory */
static CURLcode tight_list(struct vnc_conn *vc, const char *path, size_t len)
{
  CURLcode result = vnc_add32(vc, TIGHT_LIST);
  if(!result)
    result = vnc_add8(vc, 0); /* no compression */
  if(!result)
    result = tight_add_str(vc, path, len);
  vnc_state(vc, VNC_LIST);
  return result;
}

/* There is no request for the properties of a single file, get them from the
   listing of the parent directory */
static CURLcode tight_stat(struct vnc_conn *vc)
{
  const char *slash = strrchr(vc->path, '/');
  size_t len = slash ? (size_t)(slash - vc->path) : 0;
  vc->statting = TRUE;
  return tight_list(vc, vc->path, len ? len : 1);
}

static CURLcode tight_download_start(struct Curl_easy *data,
                                     struct vnc_conn *vc)
{
  CURLcode result = vnc_add32(vc, TIGHT_DOWNLOAD_START);
  if(!result)
    result = tight_add_str(vc, vc->path, strlen(vc->path));
  if(!result)
    result = vnc_add64(vc, data->state.resume_from);
  vnc_state(vc, VNC_DLSTART);
  return result;
}

static CURLcode tight_upload_start(struct vnc_conn *vc, curl_off_t offset,
                                   bool create)
{
  CURLcode result = vnc_add32(vc, TIGHT_UPLOAD_START);
  if(!result)
    result = tight_add_str(vc, vc->path, strlen(vc->path));
  if(!result)
    result = vnc_add8(vc, create ? 1 : 0);
  if(!result)
    result = vnc_add64(vc, offset);
  vnc_state(vc, VNC_ULSTART);
  return result;
}

/* Ask for the next block of the file. There is never more than one request
   outstanding, since a request beyond the end of the file is an error. */
static CURLcode tight_download_next(struct Curl_easy *data,
                                    struct vnc_conn *vc)
{
  CURLcode result;
  curl_off_t size = TIGHT_DOWNLOAD_BLOCK;

  if(data->req.maxdownload >= 0) {
    curl_off_t left = data->req.maxdownload - vc->received;
    if(left <= 0) {
      /* got the requested range */
      vc->eos = TRUE;
      return CURLE_OK;
    }
    size = CURLMIN(size, left);
  }
  vc->requested = (uint32_t)size;
  result = vnc_add32(vc, TIGHT_DOWNLOAD_DATA);
  if(!result)
    result = vnc_add8(vc, 0); /* no compression */
  if(!result)
    result = vnc_add32(vc, vc->requested);
  vnc_state(vc, VNC_DATA);
  return result;
}

struct vnc_entry {
  curl_off_t size;
  time_t mtime;
  const char *name; /* not null-terminated */
  size_t namelen;
  bool dir;
};

static time_t tight_time(const uint8_t *p)
{
  curl_off_t secs = vnc_get64(p) / 1000;
#if SIZEOF_TIME_T < 8
  if(secs > TIME_T_MAX)
    return TIME_T_MAX;
#endif
  return (time_t)secs;
}

/* Get the next entry of a listing and advance the offset. Returns
   CURLE_WEIRD_SERVER_REPLY if it is malformed. */
static CURLcode tight_entry(const uint8_t *buf, size_t len, size_t *poffset,
                            struct vnc_entry *e)
{
  const uint8_t *p = &buf[*poffset];
  size_t left = len - *poffset;
  const void *nul;
  uint32_t slen;

  if(left < TIGHT_ENTRY_LEN)
    return CURLE_WEIRD_SERVER_REPLY;
  slen = vnc_get32(&p[18]);
  if(!slen || (slen > left - TIGHT_ENTRY_LEN))
    return CURLE_WEIRD_SERVER_REPLY;
  e->size = vnc_get64(&p[0]);
  if(e->size < 0)
    return CURLE_WEIRD_SERVER_REPLY;
  e->mtime = tight_time(&p[8]);
  e->dir = (vnc_get16(&p[16]) & 1) != 0;
  e->name = (const char *)&p[TIGHT_ENTRY_LEN];
  /* the last byte is a zero, but do not rely on that */
  e->namelen = slen - 1;
  nul = memchr(e->name, 0, e->namelen);
  if(nul)
    e->namelen = (size_t)((const char *)nul - e->name);
  *poffset += TIGHT_ENTRY_LEN + slen;
  return CURLE_OK;
}

/* Check if this is the file to find. The name matches regardless of case if
   there is no exact match, like on the server. */
static void vnc_match_entry(struct vnc_conn *vc, const struct vnc_entry *e,
                            const char *name)
{
  bool exact;
  if((e->namelen != strlen(name)) ||
     !curl_strnequal(e->name, name, e->namelen))
    return;
  exact = !memcmp(e->name, name, e->namelen);
  if(exact || !vc->found) {
    vc->found = TRUE;
    vc->found_dir = e->dir;
    vc->filesize = e->size;
    vc->mtime = e->mtime;
  }
}

/* Search the listing of the parent for the file in the URL */
static CURLcode tight_stat_search(struct Curl_easy *data, struct vnc_conn *vc)
{
  const uint8_t *buf = curlx_dyn_uptr(&vc->list);
  size_t len = curlx_dyn_len(&vc->list);
  size_t offset = 4;
  uint32_t count;

  for(count = vnc_get32(buf); count; count--) {
    struct vnc_entry e;
    CURLcode result = tight_entry(buf, len, &offset, &e);
    if(result) {
      failf(data, "Malformed VNC directory listing");
      return result;
    }
    vnc_match_entry(vc, &e, strrchr(vc->path, '/') + 1);
  }
  return CURLE_OK;
}

/***************************************************************************
 * Output
 **************************************************************************/

/* Write a directory entry in a format similar to "ls -l" */
static CURLcode vnc_write_entry(struct Curl_easy *data,
                                const struct vnc_entry *e, time_t now)
{
  struct dynbuf line;
  size_t namepos;
  CURLcode result = CURLE_OK;

  curlx_dyn_init(&line, VNC_MAX_LINE);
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
    result = curlx_dyn_addf(&line, "%s    1 vnc      vnc      %12" FMT_OFF_T
                            " %s %2d %s ",
                            e->dir ? "drwxrwxrwx" : "-rw-rw-rw-",
                            e->size, Curl_month[tm.tm_mon], tm.tm_mday, when);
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

static CURLcode tight_write_list(struct Curl_easy *data, struct vnc_conn *vc)
{
  const uint8_t *buf = curlx_dyn_uptr(&vc->list);
  size_t len = curlx_dyn_len(&vc->list);
  size_t offset = 4;
  uint32_t count;
  time_t now = time(NULL);

  for(count = vnc_get32(buf); count; count--) {
    struct vnc_entry e;
    CURLcode result = tight_entry(buf, len, &offset, &e);
    if(result)
      failf(data, "Malformed VNC directory listing");
    else
      result = vnc_write_entry(data, &e, now);
    if(result)
      return result;
  }
  return CURLE_OK;
}

/* As for FTP, headers are always part of the output */
static CURLcode vnc_write_header(struct Curl_easy *data, const char *buf,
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
static CURLcode vnc_write_headers(struct Curl_easy *data, struct vnc_conn *vc)
{
  CURLcode result = CURLE_OK;
  struct tm tm;
  char header[80];
  size_t len;

  if(!vc->found_dir) {
    len = curl_msnprintf(header, sizeof(header),
                         "Content-Length: %" FMT_OFF_T "\r\n", vc->filesize);
    result = vnc_write_header(data, header, len);
  }
  if(!result && vc->mtime && !curlx_gmtime(vc->mtime, &tm)) {
    /* format: "Tue, 15 Nov 1994 12:45:26 GMT" */
    len = curl_msnprintf(header, sizeof(header),
                         "Last-Modified: %s, %02d %s %4d %02d:%02d:%02d "
                         "GMT\r\n",
                         Curl_wkday[tm.tm_wday ? tm.tm_wday - 1 : 6],
                         tm.tm_mday, Curl_month[tm.tm_mon],
                         tm.tm_year + 1900, tm.tm_hour, tm.tm_min, tm.tm_sec);
    result = vnc_write_header(data, header, len);
  }
  return result;
}

/***************************************************************************
 * The DO phase: everything up to the first byte of the file
 **************************************************************************/

/* Nothing more to do for this transfer */
static void vnc_finish(struct Curl_easy *data, struct vnc_conn *vc)
{
  Curl_xfer_setup_nop(data);
  vnc_state(vc, VNC_STOP);
}

/* The file is not transferred as it does not meet the time condition. Commands
   like removing it are for after a transfer only. */
static void vnc_not_met(struct Curl_easy *data, struct vnc_conn *vc)
{
  if(vc->postcmds) {
    infof(data, "Skipping the VNC commands after the transfer");
    vnc_free_cmds(vc->postcmds);
    vc->postcmds = NULL;
  }
  vnc_finish(data, vc);
}

static void vnc_start_sending(struct Curl_easy *data, struct vnc_conn *vc,
                              Curl_send *do_send)
{
  if(data->state.infilesize > 0)
    Curl_pgrsSetUploadSize(data, data->state.infilesize);
  data->conn->do_send = do_send;
  Curl_xfer_setup_send(data);
  vnc_state(vc, VNC_UPLOAD);
  /* there is nothing to wait for */
  Curl_multi_mark_dirty(data);
}

/* Skip the first part of the data to upload */
static CURLcode vnc_seek_input(struct Curl_easy *data, curl_off_t offset)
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
      struct Curl_mapi_guard guard;
      char scratch[4 * 1024];
      size_t len = (offset > (curl_off_t)sizeof(scratch)) ?
        sizeof(scratch) : curlx_sotouz(offset);
      size_t nread;
      CURL_CBAPI_START(&guard, data, easy_fread_func);
      nread = data->state.fread_func(scratch, 1, len, data->state.in);
      CURL_CBAPI_END(&guard);
      if(!nread || (nread > len)) {
        /* the special return codes are larger than any valid size */
        failf(data, "Failed to skip the data that is uploaded already");
        return CURLE_READ_ERROR;
      }
      offset -= (curl_off_t)nread;
    }
  }
  else if(seekerr != CURL_SEEKFUNC_OK) {
    failf(data, "Could not seek stream");
    return CURLE_READ_ERROR;
  }
  return CURLE_OK;
}

static CURLcode tight_start_upload(struct Curl_easy *data, struct vnc_conn *vc)
{
  curl_off_t offset = 0;
  bool create = TRUE;

  if(vc->found && vc->found_dir) {
    failf(data, "VNC upload target '%s' is a directory", vc->path);
    return CURLE_UPLOAD_FAILED;
  }

  if(data->set.remote_append) {
    if(vc->found) {
      offset = vc->filesize;
      create = FALSE;
    }
  }
  else {
    if(data->state.resume_from < 0)
      data->state.resume_from = vc->found ? vc->filesize : 0;
    if(data->state.resume_from > 0) {
      CURLcode result;
      offset = data->state.resume_from;
      create = FALSE;
      if((data->state.infilesize >= 0) &&
         (offset >= data->state.infilesize)) {
        infof(data, "File already completely uploaded");
        vnc_finish(data, vc);
        return CURLE_OK;
      }
      result = vnc_seek_input(data, offset);
      if(result)
        return result;
      if(data->state.infilesize > 0)
        data->state.infilesize -= offset;
    }
  }
  return tight_upload_start(vc, offset, create);
}

static CURLcode tight_start_download(struct Curl_easy *data,
                                   struct vnc_conn *vc)
{
  if(vc->statting) {
    curl_off_t size;
    if(!vc->found) {
      failf(data, "VNC server has no file '%s'", vc->path);
      return CURLE_REMOTE_FILE_NOT_FOUND;
    }
    data->info.filetime = vc->mtime;
    if(!data->state.range && data->set.timecondition &&
       !Curl_meets_timecondition(data, vc->mtime)) {
      vnc_not_met(data, vc);
      return CURLE_OK;
    }
    if(data->req.no_body) {
      vnc_finish(data, vc);
      return vnc_write_headers(data, vc);
    }
    if(vc->found_dir) {
      failf(data, "'%s' is a directory, end the URL with a slash to list it",
            vc->path);
      return CURLE_REMOTE_FILE_NOT_FOUND;
    }
    if(data->state.resume_from < 0)
      data->state.resume_from += vc->filesize;
    if((data->state.resume_from < 0) ||
       (data->state.resume_from > vc->filesize)) {
      failf(data, "Offset was beyond file size (%" FMT_OFF_T ")",
            vc->filesize);
      return CURLE_BAD_DOWNLOAD_RESUME;
    }
    size = vc->filesize - data->state.resume_from;
    if((data->req.maxdownload >= 0) && (size > data->req.maxdownload))
      size = data->req.maxdownload;
    Curl_pgrsSetDownloadSize(data, size);
  }
  return tight_download_start(data, vc);
}

static CURLcode vnc_make_dirs(struct Curl_easy *data, struct vnc_conn *vc,
                              bool *again);

static CURLcode tight_st_list(struct Curl_easy *data, struct vnc_conn *vc)
{
  uint32_t code;
  uint32_t size;
  CURLcode result;

  if(vc->state == VNC_LIST) {
    result = vnc_msg(data, vc, &code);
    if(result)
      return result;
    if(code == TIGHT_FAILED) {
      if(data->state.upload) {
        bool again;
        result = vnc_make_dirs(data, vc, &again);
        if(result || again)
          return result;
      }
      return tight_failed(data, vc, data->state.upload ?
                          CURLE_UPLOAD_FAILED : CURLE_REMOTE_FILE_NOT_FOUND,
                          vc->statting ? "list the directory of" : "list",
                          vc->path);
    }
    if(code != TIGHT_LIST_REPLY)
      return vnc_bad_reply(data, code);
    vnc_state(vc, VNC_LISTHEAD);
  }
  if(vc->state == VNC_LISTHEAD) {
    result = vnc_head(data, vc, TIGHT_DATA_LEN);
    if(result)
      return result;
    size = vnc_get32(&vc->head[1]);
    if(vc->head[0] || (size != vnc_get32(&vc->head[5])) || (size < 4)) {
      failf(data, "Malformed VNC directory listing");
      return CURLE_WEIRD_SERVER_REPLY;
    }
    if(size > VNC_MAX_LIST) {
      failf(data, "Too large VNC directory listing");
      return CURLE_WEIRD_SERVER_REPLY;
    }
    vc->left = size;
    vnc_state(vc, VNC_LISTDATA);
  }
  while(vc->left) {
    char buf[4 * 1024];
    size_t nread;
    result = vnc_read(data, vc, buf, CURLMIN(vc->left, sizeof(buf)), &nread);
    if(!result)
      result = curlx_dyn_addn(&vc->list, buf, nread);
    if(result)
      return result;
    vc->left -= nread;
  }

  if(vc->statting) {
    result = tight_stat_search(data, vc);
    if(!result)
      result = data->state.upload ?
        tight_start_upload(data, vc) : tight_start_download(data, vc);
  }
  else {
    vnc_finish(data, vc);
    result = data->req.no_body ? CURLE_OK : tight_write_list(data, vc);
  }
  curlx_dyn_free(&vc->list);
  return result;
}

static CURLcode vnc_run_cmds(struct Curl_easy *data, struct vnc_conn *vc,
                             struct vnc_cmd **plist);
static CURLcode tight_recv(struct Curl_easy *data, char *buf, size_t len,
                           size_t *pnread);
static CURLcode tight_send(struct Curl_easy *data, const uint8_t *buf,
                           size_t blen, bool eos, size_t *pnwritten);

static CURLcode tight_st_dlstart(struct Curl_easy *data, struct vnc_conn *vc)
{
  uint32_t code;
  CURLcode result = vnc_msg(data, vc, &code);
  if(result)
    return result;
  if(code == TIGHT_FAILED)
    return tight_failed(data, vc, CURLE_REMOTE_FILE_NOT_FOUND, "open",
                        vc->path);
  if(code != TIGHT_DOWNLOAD_START_REPLY)
    return vnc_bad_reply(data, code);

  data->conn->do_recv = tight_recv;
  Curl_xfer_setup_recv(data, -1);
  vc->transfer = TRUE;
  return tight_download_next(data, vc);
}

static CURLcode tight_st_ulstart(struct Curl_easy *data, struct vnc_conn *vc)
{
  uint32_t code;
  CURLcode result = vnc_msg(data, vc, &code);
  if(result)
    return result;
  if(code == TIGHT_FAILED) {
    bool again;
    result = vnc_make_dirs(data, vc, &again);
    if(result || again)
      return result;
    return tight_failed(data, vc, CURLE_UPLOAD_FAILED, "create", vc->path);
  }
  if(code != TIGHT_UPLOAD_START_REPLY)
    return vnc_bad_reply(data, code);

  vnc_start_sending(data, vc, tight_send);
  return CURLE_OK;
}

/***************************************************************************
 * Ultra file transfer
 *
 * All messages have the same 12 byte header: the message type, the content
 * type, 16 bits of parameter in little-endian order, the size and the length
 * of the data that follows. Here, the server sends a file without being asked
 * for every block and there is no reply to uploaded data.
 **************************************************************************/

static CURLcode ultra_add(struct vnc_conn *vc, uint8_t type,
                          unsigned int param, uint32_t size,
                          const void *buf, size_t len)
{
  uint8_t h[4];
  CURLcode result;
  h[0] = RFB_FILE_TRANSFER;
  h[1] = type;
  h[2] = (uint8_t)(param & 0xff);
  h[3] = (uint8_t)((param >> 8) & 0xff);
  result = curlx_dyn_addn(&vc->sendbuf, h, sizeof(h));
  if(!result)
    result = vnc_add32(vc, size);
  if(!result)
    result = vnc_add32(vc, (uint32_t)len);
  if(!result && len)
    result = curlx_dyn_addn(&vc->sendbuf, buf, len);
  return result;
}

static CURLcode ultra_malformed(struct Curl_easy *data)
{
  failf(data, "Malformed VNC file transfer message");
  return CURLE_WEIRD_SERVER_REPLY;
}

static CURLcode ultra_write_failed(struct Curl_easy *data,
                                   struct vnc_conn *vc)
{
  failf(data, "VNC server failed to write '%s'", vc->path);
  return CURLE_UPLOAD_FAILED;
}

/* Convert to a Windows path, directories end with a backslash. The path is
   empty for the list of drives. */
static char *ultra_winpath(const char *src, bool isdir)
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

/* Ask for permission. Without it, the server silently ignores everything. */
static CURLcode ultra_start(struct Curl_easy *data, struct vnc_conn *vc)
{
  static const uint8_t encodings[] = {
    RFB_SET_ENCODINGS, 0, 0, 2, /* number of encodings */
    0, 0, 0, 0,                 /* raw */
    0xff, 0xff, 0x80, 0x02      /* file transfer protocol version */
  };
  CURLcode result;

  if(data->state.upload) {
    if(data->set.remote_append || data->state.resume_from) {
      failf(data, "Ultra file transfer cannot append to or resume an upload");
      return CURLE_BAD_DOWNLOAD_RESUME;
    }
    if(data->state.infilesize < 0) {
      failf(data, "Ultra file transfer needs to know the upload size "
            "in advance");
      return CURLE_UPLOAD_FAILED;
    }
  }
  else if(data->state.resume_from && !vc->isdir) {
    failf(data, "Ultra file transfer can only start at the beginning "
          "of a file");
    return CURLE_BAD_DOWNLOAD_RESUME;
  }

  vc->winpath = ultra_winpath(vc->path, (bool)vc->isdir);
  if(!vc->winpath)
    return CURLE_OUT_OF_MEMORY;
  /* A server that knows this encoding replies with the version of the file
     transfer protocol. Starting with version 4 all names are UTF-8. */
  result = curlx_dyn_addn(&vc->sendbuf, encodings, sizeof(encodings));
  if(!result)
    result = ultra_add(vc, ULTRA_ABORT, 3, 0, NULL, 0);
  vnc_state(vc, VNC_UACCESS);
  return result;
}

static CURLcode ultra_list(struct vnc_conn *vc, size_t pathlen)
{
  vnc_state(vc, VNC_ULIST);
  return ultra_add(vc, ULTRA_DIR_REQUEST,
                   vc->utf8 ? (ULTRA_DIR_CONTENT | ULTRA_DIR_UNICODE) :
                   ULTRA_DIR_CONTENT, 0, vc->winpath, pathlen);
}

/* Ask for the directory of the file, to find the file in it */
static CURLcode ultra_list_parent(struct vnc_conn *vc)
{
  const char *slash = strrchr(vc->winpath, '\\');
  vc->statting = TRUE;
  return ultra_list(vc, slash ? (size_t)(slash - vc->winpath) + 1 : 0);
}

static CURLcode ultra_offer(struct Curl_easy *data, struct vnc_conn *vc)
{
  struct dynbuf name;
  struct tm tm;
  curl_off_t size = data->state.infilesize;
  CURLcode result = curlx_gmtime(time(NULL), &tm);

  curlx_dyn_init(&name, VNC_MAX_SEND);
  if(!result)
    /* the server sets this as the modification time of the file */
    result = curlx_dyn_addf(&name, "%s,%02d/%02d/%04d %02d:%02d",
                            vc->winpath, tm.tm_mon + 1, tm.tm_mday,
                            tm.tm_year + 1900, tm.tm_hour, tm.tm_min);
  if(!result)
    result = ultra_add(vc, ULTRA_FILE_OFFER, 0, (uint32_t)(size & 0xffffffff),
                       curlx_dyn_ptr(&name), curlx_dyn_len(&name));
  if(!result)
    /* not included in the length */
    result = vnc_add32(vc, (uint32_t)(size >> 32));
  curlx_dyn_free(&name);
  vnc_state(vc, VNC_UOFFER);
  return result;
}

static CURLcode ultra_st_access(struct Curl_easy *data, struct vnc_conn *vc)
{
  uint32_t code;
  CURLcode result = vnc_msg(data, vc, &code);
  if(result)
    return result;
  if((code != ULTRA_ACCESS) && (code != ULTRA_ABORT))
    return vnc_bad_reply(data, code);
  vc->skip = (curl_off_t)vc->ulen;
  if((code != ULTRA_ACCESS) || (vc->usize != 1)) {
    failf(data, "VNC server does not allow file transfer");
    return CURLE_REMOTE_ACCESS_DENIED;
  }
  vnc_state(vc, VNC_COMMANDS);
  return CURLE_OK;
}

static CURLcode ultra_begin(struct Curl_easy *data, struct vnc_conn *vc)
{
  if(data->state.upload)
    return ultra_offer(data, vc);
  if(!vc->isdir) {
    vnc_state(vc, VNC_UFILE);
    return ultra_add(vc, ULTRA_FILE_REQUEST, 0, 0 /* no compression */,
                     vc->winpath, strlen(vc->winpath));
  }
  if(vc->winpath[0])
    return ultra_list(vc, strlen(vc->winpath));
  vnc_state(vc, VNC_UDRIVES);
  return ultra_add(vc, ULTRA_DIR_REQUEST, ULTRA_DIR_DRIVES, 0, NULL, 0);
}

/* Convert UTF-16 in little-endian order to UTF-8. The output is three bytes
   for each 16-bit unit at most. Returns its length. */
static size_t ultra_utf8(const uint8_t *p, size_t units, char *out)
{
  unsigned char *o = (unsigned char *)out;
  size_t i;
  for(i = 0; i < units; i++) {
    uint32_t c = p[i * 2] | ((uint32_t)p[(i * 2) + 1] << 8);
    if(!c)
      break;
    if((c >= 0xD800) && (c < 0xE000)) {
      uint32_t low = 0;
      if((c < 0xDC00) && (i + 1 < units))
        low = p[(i * 2) + 2] | ((uint32_t)p[(i * 2) + 3] << 8);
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
static time_t ultra_filetime(const uint8_t *p)
{
  curl_off_t secs = (curl_off_t)(((uint64_t)vnc_getle32(&p[4]) << 32 |
                                  vnc_getle32(p)) / 10000000);
  secs -= 11644473600LL;
  if(secs < 0)
    return 0;
#if SIZEOF_TIME_T < 8
  if(secs > TIME_T_MAX)
    return TIME_T_MAX;
#endif
  return (time_t)secs;
}

/* Parse a WIN32_FIND_DATA, which is truncated after the name. 'name' must have
   room for ULTRA_MAX_NAME bytes. */
static void ultra_entry(const uint8_t *buf, size_t len, bool unicode,
                        char *name, struct vnc_entry *e)
{
  size_t namelen = len - ULTRA_FIND_NAME;
  const uint8_t *p = &buf[ULTRA_FIND_NAME];

  e->dir = (buf[0] & ULTRA_ATTR_DIRECTORY) != 0;
  e->mtime = ultra_filetime(&buf[20]);
  e->size = (curl_off_t)(vnc_getle32(&buf[28]) & 0x7fffffff) << 32 |
    (curl_off_t)vnc_getle32(&buf[32]);
  e->name = name;
  if(unicode)
    e->namelen = ultra_utf8(p, namelen / 2, name);
  else {
    const uint8_t *nul = memchr(p, 0, namelen);
    if(nul)
      namelen = (size_t)(nul - p);
    memcpy(name, p, namelen);
    e->namelen = namelen;
  }
}

static bool ultra_is_dots(const struct vnc_entry *e)
{
  return ((e->namelen == 1) && (e->name[0] == '.')) ||
    ((e->namelen == 2) && (e->name[0] == '.') && (e->name[1] == '.'));
}

/* Go through the listing of a directory. It is either the output or, after an
   upload, searched for the file. Sets 'vc->listed' at the end and 'vc->failed'
   if there is no listing. */
static CURLcode ultra_st_list(struct Curl_easy *data, struct vnc_conn *vc)
{
  uint32_t code;
  CURLcode result;

  if(vc->state != VNC_UENTRY) {
    result = vnc_msg(data, vc, &code);
    if(result)
      return result;
    if((code == ULTRA_ABORT) && data->state.upload)
      return ultra_write_failed(data, vc);
    if(code != ULTRA_DIR_PACKET)
      return vnc_bad_reply(data, code);
    if(vc->state == VNC_ULIST) {
      /* the name of the directory, it is empty for a failure and there is no
         end then */
      if(!vc->ulen) {
        vc->failed = TRUE;
        vc->listed = TRUE;
      }
      vc->skip = (curl_off_t)vc->ulen;
      vnc_state(vc, VNC_UNEXT);
      return CURLE_OK;
    }
    if(!vc->ulen) {
      vc->listed = TRUE;
      return CURLE_OK;
    }
    if((vc->ulen <= ULTRA_FIND_NAME) || (vc->ulen > sizeof(vc->head)))
      return ultra_malformed(data);
    vnc_state(vc, VNC_UENTRY);
  }

  result = vnc_head(data, vc, vc->ulen);
  if(!result) {
    char name[ULTRA_MAX_NAME];
    struct vnc_entry e;
    ultra_entry(vc->head, vc->ulen, (vc->uparam & ULTRA_DIR_UNICODE) != 0,
                name, &e);
    if(ultra_is_dots(&e))
      ;
    else if(vc->statting)
      vnc_match_entry(vc, &e, strrchr(vc->path, '/') + 1);
    else if(!data->req.no_body)
      result = vnc_write_entry(data, &e, time(NULL));
    vnc_state(vc, VNC_UNEXT);
  }
  return result;
}

/* Show the properties of a directory, files are handled in ultra_st_file() */
static CURLcode ultra_show_dir(struct Curl_easy *data, struct vnc_conn *vc)
{
  if(!vc->found) {
    failf(data, "VNC server has no file '%s'", vc->path);
    return CURLE_REMOTE_FILE_NOT_FOUND;
  }
  data->info.filetime = vc->mtime;
  if(data->set.timecondition && !Curl_meets_timecondition(data, vc->mtime)) {
    vnc_not_met(data, vc);
    return CURLE_OK;
  }
  vnc_finish(data, vc);
  return vnc_write_headers(data, vc);
}

static CURLcode ultra_st_output(struct Curl_easy *data, struct vnc_conn *vc)
{
  CURLcode result = ultra_st_list(data, vc);
  if(!result && vc->listed) {
    if(vc->failed) {
      failf(data, "VNC server failed to list '%s'", vc->path);
      return CURLE_REMOTE_FILE_NOT_FOUND;
    }
    if(vc->statting)
      return ultra_show_dir(data, vc);
    vnc_finish(data, vc);
  }
  return result;
}

/* The drives are strings like "C:l", where the last letter is the type */
static CURLcode ultra_st_drives(struct Curl_easy *data, struct vnc_conn *vc)
{
  CURLcode result;
  size_t i;

  if(vc->state == VNC_UDRIVES) {
    uint32_t code;
    result = vnc_msg(data, vc, &code);
    if(result)
      return result;
    if(code != ULTRA_DIR_PACKET)
      return vnc_bad_reply(data, code);
    if(vc->ulen > sizeof(vc->head))
      return ultra_malformed(data);
    vnc_state(vc, VNC_UDRIVELIST);
  }
  result = vnc_head(data, vc, vc->ulen);
  if(result)
    return result;
  for(i = 0; !result && !data->req.no_body && (i + 3 < vc->ulen); i += 4) {
    struct vnc_entry e;
    memset(&e, 0, sizeof(e));
    e.dir = TRUE;
    e.name = (const char *)&vc->head[i];
    e.namelen = 2;
    if(e.name[1] != ':')
      break;
    result = vnc_write_entry(data, &e, time(NULL));
  }
  vnc_finish(data, vc);
  return result;
}

/* Get the number from decimal digits, -1 for anything else */
static int ultra_digits(const uint8_t *p, size_t len)
{
  int num = 0;
  while(len--) {
    if(!ISDIGIT(*p))
      return -1;
    num = (num * 10) + (*p++ - '0');
  }
  return num;
}

/* Get the time from the end of a name: "path,MM/DD/YYYY HH:MM". Returns zero
   if there is none. */
static time_t ultra_time(const uint8_t *buf, size_t len)
{
  const uint8_t *p;
  int year, month, day, hour, minute;
  curl_off_t days;

  if(len < ULTRA_TIME_LEN)
    return 0;
  p = &buf[len - ULTRA_TIME_LEN];
  if(p[0] != ',')
    return 0;
  month = ultra_digits(&p[1], 2);
  day = ultra_digits(&p[4], 2);
  year = ultra_digits(&p[7], 4);
  hour = ultra_digits(&p[12], 2);
  minute = ultra_digits(&p[15], 2);
  if((month < 1) || (month > 12) || (day < 1) || (day > 31) ||
     (year < 1970) || (hour < 0) || (hour > 23) || (minute < 0) ||
     (minute > 59))
    return 0;
  /* count from March, to have the leap day at the end of the year */
  if(month < 3) {
    month += 12;
    year--;
  }
  days = ((curl_off_t)year * 365) + (year / 4) - (year / 100) + (year / 400) +
    ((((month - 3) * 153) + 2) / 5) + day - 1 - 719468;
  days = (((days * 24) + hour) * 60 + minute) * 60;
#if SIZEOF_TIME_T < 8
  if(days > TIME_T_MAX)
    return TIME_T_MAX;
#endif
  return (time_t)days;
}

static CURLcode ultra_recv(struct Curl_easy *data, char *buf, size_t len,
                           size_t *pnread);
static CURLcode ultra_send(struct Curl_easy *data, const uint8_t *buf,
                           size_t blen, bool eos, size_t *pnwritten);

/* The reply to a file request, it has the size and time of the file */
static CURLcode ultra_st_file(struct Curl_easy *data, struct vnc_conn *vc)
{
  CURLcode result;
  uint32_t high;
  curl_off_t size;

  if(vc->state == VNC_UFILE) {
    uint32_t code;
    result = vnc_msg(data, vc, &code);
    if(result)
      return result;
    if(code != ULTRA_FILE_HEADER)
      return vnc_bad_reply(data, code);
    if(vc->ulen > sizeof(vc->head) - 4)
      return ultra_malformed(data);
    vnc_state(vc, VNC_UFILENAME);
  }
  /* the high part of the size is not included in the length */
  result = vnc_head(data, vc, (size_t)vc->ulen + 4);
  if(result)
    return result;
  high = vnc_get32(&vc->head[vc->ulen]);
  if((high == 0xffffffff) && (vc->usize == 0xffffffff)) {
    if(data->req.no_body && strchr(vc->winpath, '\\'))
      /* it may be a directory */
      return ultra_list_parent(vc);
    failf(data, "VNC server failed to open '%s'", vc->path);
    return CURLE_REMOTE_FILE_NOT_FOUND;
  }
  if(high & 0x80000000)
    return ultra_malformed(data);

  vc->filesize = ((curl_off_t)high << 32) | (curl_off_t)vc->usize;
  vc->mtime = ultra_time(vc->head, vc->ulen);
  data->info.filetime = vc->mtime;
  if(!data->state.range && data->set.timecondition &&
     !Curl_meets_timecondition(data, vc->mtime)) {
    vnc_not_met(data, vc);
    return CURLE_OK;
  }
  if(data->req.no_body) {
    vnc_finish(data, vc);
    return vnc_write_headers(data, vc);
  }
  size = vc->filesize;
  if((data->req.maxdownload >= 0) && (size > data->req.maxdownload))
    size = data->req.maxdownload;
  Curl_pgrsSetDownloadSize(data, size);

  data->conn->do_recv = ultra_recv;
  Curl_xfer_setup_recv(data, -1);
  vc->transfer = TRUE;
  vnc_state(vc, VNC_DATA);
  /* go ahead */
  return ultra_add(vc, ULTRA_FILE_HEADER, 0, 0, NULL, 0);
}

static CURLcode ultra_st_offer(struct Curl_easy *data, struct vnc_conn *vc)
{
  uint32_t code;
  CURLcode result = vnc_msg(data, vc, &code);
  if(result)
    return result;
  if((code != ULTRA_CHECKSUMS) && (code != ULTRA_FILE_ACCEPT))
    return vnc_bad_reply(data, code);
  vc->skip = (curl_off_t)vc->ulen;
  if(code == ULTRA_CHECKSUMS)
    /* of the existing file, for sending only the differences */
    return CURLE_OK;
  if(vc->usize == 0xffffffff) {
    bool again;
    result = vnc_make_dirs(data, vc, &again);
    if(result || again)
      return result;
    failf(data, "VNC server failed to create '%s'", vc->path);
    return CURLE_UPLOAD_FAILED;
  }
  vnc_start_sending(data, vc, ultra_send);
  return CURLE_OK;
}

static CURLcode ultra_recv(struct Curl_easy *data, char *buf, size_t len,
                           size_t *pnread)
{
  struct vnc_conn *vc = Curl_conn_meta_get(data->conn, CURL_META_VNC_CONN);
  CURLcode result;

  *pnread = 0;
  if(!vc)
    return CURLE_FAILED_INIT;

  result = vnc_flush(data, vc);
  if(result)
    return result;
  if(vc->eos)
    return vnc_run_cmds(data, vc, &vc->postcmds);

  if(!vc->left) {
    uint32_t code;
    result = vnc_msg(data, vc, &code);
    if(result)
      return result;
    switch(code) {
    case ULTRA_FILE_PACKET:
      if(vc->usize || !vc->ulen)
        /* no compression was requested and there are no empty blocks */
        return ultra_malformed(data);
      vc->left = vc->ulen;
      break;
    case ULTRA_FILE_END:
      if(vc->received < vc->filesize) {
        failf(data, "VNC file transfer ended with %" FMT_OFF_T
              " bytes missing", vc->filesize - vc->received);
        return CURLE_PARTIAL_FILE;
      }
      vc->eos = TRUE;
      return vnc_run_cmds(data, vc, &vc->postcmds);
    case ULTRA_ABORT:
      failf(data, "VNC server aborted the file transfer");
      return CURLE_PARTIAL_FILE;
    default:
      return vnc_bad_reply(data, code);
    }
  }
  result = vnc_read(data, vc, buf, CURLMIN(len, vc->left), pnread);
  if(!result) {
    vc->left -= *pnread;
    vc->received += (curl_off_t)*pnread;
  }
  return result;
}

/* There is no reply to the end of an upload. Ask for a listing of the
   directory: it arrives when the server is done with the file and then shows
   if all of it was stored. */
static CURLcode ultra_upload_end(struct vnc_conn *vc)
{
  CURLcode result = ultra_add(vc, ULTRA_FILE_END, 0, 0, NULL, 0);
  if(!result)
    result = ultra_list_parent(vc);
  vc->ack = ULTRA_DIR_PACKET;
  return result;
}

static CURLcode ultra_verify(struct Curl_easy *data, struct vnc_conn *vc)
{
  const char *p;

  if(vc->found && (vc->filesize == data->req.writebytecount +
                   (curl_off_t)vc->taken)) {
    infof(data, "VNC upload is verified");
    return CURLE_OK;
  }
  if(vc->failed) {
    infof(data, "Cannot verify the VNC upload without a directory listing");
    return CURLE_OK;
  }
  if(vc->found) {
    failf(data, "VNC server stored %" FMT_OFF_T " bytes only", vc->filesize);
    return CURLE_UPLOAD_FAILED;
  }
  for(p = strrchr(vc->path, '/'); p && *p; p++) {
    if(*p & 0x80) {
      /* it may be there in another encoding or with other case */
      infof(data, "Cannot verify the VNC upload with this file name");
      return CURLE_OK;
    }
  }
  failf(data, "VNC server did not store '%s'", vc->path);
  return CURLE_UPLOAD_FAILED;
}

/* Like in tight_send(), the last bytes are not reported as sent before the
   upload has been verified */
static CURLcode ultra_send(struct Curl_easy *data, const uint8_t *buf,
                           size_t blen, bool eos, size_t *pnwritten)
{
  struct vnc_conn *vc = Curl_conn_meta_get(data->conn, CURL_META_VNC_CONN);
  CURLcode result;

  *pnwritten = 0;
  if(!vc)
    return CURLE_FAILED_INIT;

  for(;;) {
    size_t len;
    size_t i;

    result = vnc_flush(data, vc);
    if(result)
      return result;

    if(vc->ack) {
      result = ultra_st_list(data, vc);
      if(result)
        return result;
      if(!vc->listed)
        continue;
      result = ultra_verify(data, vc);
      if(result)
        return result;
      vc->ack = 0;
      vc->eos = TRUE;
    }
    else if(!vc->eos) {
      /* nothing is expected here except for an error */
      uint32_t code;
      result = vnc_msg(data, vc, &code);
      if(!result) {
        if(code != ULTRA_ABORT)
          return vnc_bad_reply(data, code);
        return ultra_write_failed(data, vc);
      }
      if(result != CURLE_AGAIN)
        return result;
    }

    if(vc->eos) {
      result = vnc_run_cmds(data, vc, &vc->postcmds);
      if(result)
        return result;
    }

    DEBUGASSERT(vc->taken <= blen);
    if(vc->taken == blen) {
      if(eos && !vc->eos) {
        result = ultra_upload_end(vc);
        if(result)
          return result;
        continue;
      }
      vc->taken = 0;
      *pnwritten = blen;
      return CURLE_OK;
    }
    if(vc->taken) {
      *pnwritten = vc->taken;
      vc->taken = 0;
      return CURLE_OK;
    }

    len = CURLMIN(blen, VNC_UPLOAD_BLOCK);
    for(i = 0; i < len; i += ULTRA_PACKET) {
      result = ultra_add(vc, ULTRA_FILE_PACKET, 0, 0, &buf[i],
                         CURLMIN(len - i, ULTRA_PACKET));
      if(result)
        return result;
    }
    if(eos && (len == blen)) {
      vc->taken = len;
      continue;
    }
    result = vnc_flush(data, vc);
    if(result && (result != CURLE_AGAIN))
      return result;
    *pnwritten = len;
    return CURLE_OK;
  }
}

/***************************************************************************
 * Commands
 *
 * The quote commands have the names and the syntax of the SFTP ones. What they
 * do exactly depends on the server: there is a single request to remove both
 * files and directories.
 **************************************************************************/

/* Get the path of a command in the format of the path in the URL: with forward
   slashes, one of them at the start. The escapes in quotes are those of the
   SFTP commands. */
static CURLcode vnc_cmd_path(const char **pp, char **ppath)
{
  const char *p = *pp;
  char quot = 0;
  struct dynbuf out;
  size_t len;
  char *path;

  curlx_str_passblanks(&p);
  if((*p == '\"') || (*p == '\''))
    quot = *p++;

  curlx_dyn_init(&out, VNC_MAX_PATH);
  for(; *p && (quot ? (*p != quot) : !ISBLANK(*p)); p++) {
    CURLcode result = CURLE_OK;
    char c = *p;
    if(quot && (c == '\\')) {
      c = *++p;
      if((c != '\'') && (c != '\"') && (c != '\\'))
        goto fail;
    }
    if(ISCNTRL(c))
      goto fail;
    if(c == '\\')
      c = '/';
    if(!curlx_dyn_len(&out) && (c != '/')) {
      /* without a slash it has to start with a drive, for an absolute path */
      if(!ISALPHA(c) || (p[1] != ':') || ((p[2] != '/') && (p[2] != '\\')))
        goto fail;
      result = curlx_dyn_addn(&out, "/", 1);
    }
    if(!result)
      result = curlx_dyn_addn(&out, &c, 1);
    if(result)
      return result;
  }
  if(quot && (*p++ != quot))
    goto fail;
  if(*p && !ISBLANK(*p))
    goto fail;
  curlx_str_passblanks(&p);
  *pp = p;

  len = curlx_dyn_len(&out);
  path = curlx_dyn_ptr(&out);
  while((len > 1) && (path[len - 1] == '/'))
    len--;
  /* not for a drive or the root */
  if((len < 2) || (path[len - 1] == ':'))
    goto fail;
  curlx_dyn_setlen(&out, len);
  *ppath = curlx_dyn_ptr(&out);
  return CURLE_OK;
fail:
  curlx_dyn_free(&out);
  return CURLE_QUOTE_ERROR;
}

/* Add to the end of a list. Takes over the paths. */
static CURLcode vnc_add_cmd(struct vnc_cmd **plist, vncop op, char *path,
                            char *target, bool acceptfail)
{
  struct vnc_cmd *cmd = curlx_calloc(1, sizeof(*cmd));
  if(!cmd) {
    curlx_free(path);
    curlx_free(target);
    return CURLE_OUT_OF_MEMORY;
  }
  cmd->op = op;
  cmd->path = path;
  cmd->target = target;
  cmd->acceptfail = acceptfail;
  while(*plist)
    plist = &(*plist)->next;
  *plist = cmd;
  return CURLE_OK;
}

/* Parse the commands that the user wants. All of them are verified before the
   first one is sent. */
static CURLcode vnc_parse_cmds(struct Curl_easy *data, struct vnc_conn *vc,
                               struct Curl_frzn_strs *strs,
                               struct vnc_cmd **plist)
{
  static const struct {
    const char *name;
    vncop op;
  } ops[] = {
    { "mkdir", VNC_OP_MKDIR },
    { "rename", VNC_OP_RENAME },
    { "rm", VNC_OP_REMOVE },
    { "rmdir", VNC_OP_REMOVE }
  };
  size_t i;

  for(i = 0; i < Curl_frzn_strs_count(strs); i++) {
    const char *cmd = Curl_frzn_strs_get_str(strs, i);
    const char *p;
    char *path = NULL;
    char *target = NULL;
    bool acceptfail = FALSE;
    size_t len;
    size_t n;
    CURLcode result;

    if(*cmd == '*') {
      acceptfail = TRUE;
      cmd++;
    }
    len = strcspn(cmd, " \t");
    for(n = 0; n < CURL_ARRAYSIZE(ops); n++) {
      if((strlen(ops[n].name) == len) && !memcmp(cmd, ops[n].name, len))
        break;
    }
    if(n == CURL_ARRAYSIZE(ops)) {
      failf(data, "Unknown VNC command '%s'", cmd);
      return CURLE_QUOTE_ERROR;
    }
    if((vc->ft == VNC_FT_TIGHT) &&
       !((ops[n].op == VNC_OP_MKDIR) ? vc->can_mkdir :
         (ops[n].op == VNC_OP_RENAME) ? vc->can_rename : vc->can_remove)) {
      failf(data, "VNC server does not support '%s'", ops[n].name);
      return CURLE_QUOTE_ERROR;
    }

    p = cmd + len;
    result = vnc_cmd_path(&p, &path);
    if(!result && (ops[n].op == VNC_OP_RENAME))
      result = vnc_cmd_path(&p, &target);
    if(!result && *p)
      result = CURLE_QUOTE_ERROR;
    if(!result && target && (vc->ft == VNC_FT_ULTRA) &&
       (strchr(path, '*') || strchr(target, '*')))
      /* this separates the two names in the request */
      result = CURLE_QUOTE_ERROR;
    if(result) {
      if(result == CURLE_QUOTE_ERROR)
        failf(data, "Bad parameters of VNC command '%s', "
              "absolute paths are required", cmd);
      curlx_free(path);
      curlx_free(target);
      return result;
    }
    result = vnc_add_cmd(plist, ops[n].op, path, target, acceptfail);
    if(result)
      return result;
  }
  return CURLE_OK;
}

static CURLcode tight_send_cmd(struct vnc_conn *vc, const struct vnc_cmd *cmd)
{
  CURLcode result =
    vnc_add32(vc, (cmd->op == VNC_OP_MKDIR) ? TIGHT_MKDIR :
              (cmd->op == VNC_OP_RENAME) ? TIGHT_RENAME : TIGHT_REMOVE);
  if(!result)
    result = tight_add_str(vc, cmd->path, strlen(cmd->path));
  if(!result && cmd->target)
    result = tight_add_str(vc, cmd->target, strlen(cmd->target));
  return result;
}

static CURLcode ultra_send_cmd(struct vnc_conn *vc, const struct vnc_cmd *cmd)
{
  char *name = ultra_winpath(cmd->path, FALSE);
  CURLcode result = CURLE_OUT_OF_MEMORY;

  if(name && cmd->target) {
    char *source = name;
    char *target = ultra_winpath(cmd->target, FALSE);
    name = target ? curl_maprintf("%s*%s", source, target) : NULL;
    curlx_free(source);
    curlx_free(target);
  }
  if(name)
    result = ultra_add(vc, ULTRA_COMMAND,
                       (cmd->op == VNC_OP_MKDIR) ? ULTRA_CMD_MKDIR :
                       (cmd->op == VNC_OP_RENAME) ? ULTRA_CMD_RENAME :
                       ULTRA_CMD_REMOVE, 0, name, strlen(name));
  curlx_free(name);
  return result;
}

/* Wait for the reply to a command */
static CURLcode vnc_cmd_reply(struct Curl_easy *data, struct vnc_conn *vc,
                              const struct vnc_cmd *cmd)
{
  const char *what = (cmd->op == VNC_OP_MKDIR) ? "create" :
    (cmd->op == VNC_OP_RENAME) ? "rename" : "remove";
  uint32_t code;
  bool failed;
  CURLcode result = vnc_msg(data, vc, &code);
  if(result)
    return result;

  if(vc->ft == VNC_FT_ULTRA) {
    if(code != ULTRA_COMMAND_REPLY)
      return vnc_bad_reply(data, code);
    vc->skip = (curl_off_t)vc->ulen;
    failed = (vc->usize == 0xffffffff);
  }
  else {
    failed = (code == TIGHT_FAILED);
    if(!failed && (code != ((cmd->op == VNC_OP_MKDIR) ? TIGHT_MKDIR_REPLY :
                            (cmd->op == VNC_OP_RENAME) ? TIGHT_RENAME_REPLY :
                            TIGHT_REMOVE_REPLY)))
      return vnc_bad_reply(data, code);
  }

  if(!failed)
    infof(data, "VNC command to %s '%s' succeeded", what, cmd->path);
  else if(cmd->acceptfail) {
    infof(data, "VNC server failed to %s '%s', ignored", what, cmd->path);
    vc->failtext = (vc->ft == VNC_FT_TIGHT);
  }
  else if(vc->ft == VNC_FT_TIGHT)
    return tight_failed(data, vc, CURLE_QUOTE_ERROR, what, cmd->path);
  else {
    failf(data, "VNC server failed to %s '%s'", what, cmd->path);
    return CURLE_QUOTE_ERROR;
  }
  return CURLE_OK;
}

/* Run a list of commands. Returns CURLE_AGAIN until all of them are done. */
static CURLcode vnc_run_cmds(struct Curl_easy *data, struct vnc_conn *vc,
                             struct vnc_cmd **plist)
{
  while(*plist) {
    struct vnc_cmd *cmd = *plist;
    CURLcode result = CURLE_OK;
    if(!vc->cmdsent) {
      result = (vc->ft == VNC_FT_ULTRA) ? ultra_send_cmd(vc, cmd) :
        tight_send_cmd(vc, cmd);
      if(result)
        return result;
      vc->cmdsent = TRUE;
    }
    result = vnc_flush(data, vc);
    if(!result)
      result = vnc_cmd_reply(data, vc, cmd);
    if(result)
      return result;
    vc->cmdsent = FALSE;
    *plist = cmd->next;
    cmd->next = NULL;
    vnc_free_cmds(cmd);
  }
  return CURLE_OK;
}

/* The server refused to start an upload. If the user wants that, create the
   directories in the path and try once more. 'again' is set if so. */
static CURLcode vnc_make_dirs(struct Curl_easy *data, struct vnc_conn *vc,
                              bool *again)
{
  const char *p = vc->path + 1;

  *again = FALSE;
  if(!data->set.ftp_create_missing_dirs || vc->made_dirs ||
     (data->state.resume_from > 0) ||
     ((vc->ft == VNC_FT_TIGHT) && !vc->can_mkdir))
    return CURLE_OK;
  vc->made_dirs = TRUE;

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
      char *dir = curlx_memdup0(vc->path, (size_t)(p - vc->path));
      /* it fails for those that exist */
      CURLcode result = dir ?
        vnc_add_cmd(&vc->precmds, VNC_OP_MKDIR, dir, NULL, TRUE) :
        CURLE_OUT_OF_MEMORY;
      if(result)
        return result;
    }
  }
  if(vc->precmds) {
    infof(data, "Creating the directories for '%s'", vc->path);
    vc->failtext = (vc->ft == VNC_FT_TIGHT);
    vnc_state(vc, VNC_COMMANDS);
    *again = TRUE;
  }
  return CURLE_OK;
}

static CURLcode tight_begin(struct Curl_easy *data, struct vnc_conn *vc)
{
  if(data->state.upload) {
    if(data->set.remote_append || (data->state.resume_from < 0))
      return tight_stat(vc);
    return tight_start_upload(data, vc);
  }
  if(vc->isdir)
    return tight_list(vc, vc->path, strlen(vc->path));
  if(data->req.no_body || data->set.timecondition ||
     (data->state.resume_from < 0))
    return tight_stat(vc);
  return tight_start_download(data, vc);
}

static CURLcode vnc_doing(struct Curl_easy *data, bool *done)
{
  struct vnc_conn *vc = Curl_conn_meta_get(data->conn, CURL_META_VNC_CONN);
  CURLcode result = CURLE_OK;

  *done = FALSE;
  if(!vc)
    return CURLE_FAILED_INIT;

  while(!result) {
    result = vnc_flush(data, vc);
    if(result)
      break;

    switch(vc->state) {
    case VNC_COMMANDS:
      result = vnc_run_cmds(data, vc, &vc->precmds);
      if(!result)
        result = (vc->ft == VNC_FT_ULTRA) ? ultra_begin(data, vc) :
          tight_begin(data, vc);
      break;
    case VNC_LIST:
    case VNC_LISTHEAD:
    case VNC_LISTDATA:
      result = tight_st_list(data, vc);
      break;
    case VNC_DLSTART:
      result = tight_st_dlstart(data, vc);
      break;
    case VNC_ULSTART:
      result = tight_st_ulstart(data, vc);
      break;
    case VNC_UACCESS:
      result = ultra_st_access(data, vc);
      break;
    case VNC_ULIST:
    case VNC_UNEXT:
    case VNC_UENTRY:
      result = ultra_st_output(data, vc);
      break;
    case VNC_UDRIVES:
    case VNC_UDRIVELIST:
      result = ultra_st_drives(data, vc);
      break;
    case VNC_UFILE:
    case VNC_UFILENAME:
      result = ultra_st_file(data, vc);
      break;
    case VNC_UOFFER:
      result = ultra_st_offer(data, vc);
      break;
    case VNC_STOP:
      /* there is nothing more to transfer */
      result = vnc_run_cmds(data, vc, &vc->postcmds);
      if(result)
        break;
      FALLTHROUGH();
    default:
      *done = TRUE;
      return CURLE_OK;
    }
  }
  return (result == CURLE_AGAIN) ? CURLE_OK : result;
}

/* Get the file name out of the URL */
static CURLcode vnc_parse_path(struct Curl_easy *data, struct vnc_conn *vc)
{
  size_t len = 0;
  CURLcode result = Curl_urldecode(data->state.up.path, 0, &vc->path, &len,
                                   REJECT_CTRL);
  if(result) {
    failf(data, "Bad path in VNC URL");
    return result;
  }
  if(!len || (vc->path[0] != '/')) {
    failf(data, "Bad path in VNC URL");
    return CURLE_URL_MALFORMAT;
  }
  /* a directory has a slash at the end, which is not sent */
  if(vc->path[len - 1] == '/') {
    vc->isdir = TRUE;
    while((len > 1) && (vc->path[len - 1] == '/'))
      vc->path[--len] = 0;
  }
  return CURLE_OK;
}

static CURLcode vnc_do(struct Curl_easy *data, bool *done)
{
  struct vnc_conn *vc = Curl_conn_meta_get(data->conn, CURL_META_VNC_CONN);
  CURLcode result;

  *done = FALSE;
  if(!vc)
    return CURLE_FAILED_INIT;

  result = vnc_parse_path(data, vc);
  if(result)
    return result;

  if(data->state.upload) {
    if(vc->isdir) {
      failf(data, "VNC upload needs a file name at the end of the URL");
      return CURLE_URL_MALFORMAT;
    }
  }
  else {
    result = Curl_range(data);
    if(result)
      return result;
    if(vc->isdir)
      data->req.maxdownload = -1; /* ranges are for files */
  }

  result = vnc_parse_cmds(data, vc, data->set.a.quote, &vc->precmds);
  if(!result)
    result = vnc_parse_cmds(data, vc, data->set.a.prequote, &vc->precmds);
  if(!result)
    result = vnc_parse_cmds(data, vc, data->set.a.postquote, &vc->postcmds);
  if(result)
    return result;
  if(vc->postcmds && (data->req.maxdownload >= 0) && !data->req.no_body) {
    /* the connection is not usable after a part of the file */
    failf(data, "VNC commands are not possible after a partial download");
    return CURLE_QUOTE_ERROR;
  }

  if(vc->ft == VNC_FT_ULTRA)
    result = ultra_start(data, vc);
  else if(data->state.upload ? !vc->can_upload : !vc->can_download) {
    failf(data, "VNC server does not allow %s",
          data->state.upload ? "uploads" : "downloads");
    return CURLE_REMOTE_ACCESS_DENIED;
  }
  else
    vnc_state(vc, VNC_COMMANDS);
  if(!result)
    result = vnc_doing(data, done);
  return result;
}

/***************************************************************************
 * The PERFORMING phase: the content of the file
 **************************************************************************/

static CURLcode tight_recv(struct Curl_easy *data, char *buf, size_t len,
                           size_t *pnread)
{
  struct vnc_conn *vc = Curl_conn_meta_get(data->conn, CURL_META_VNC_CONN);
  CURLcode result;

  *pnread = 0;
  if(!vc)
    return CURLE_FAILED_INIT;

  for(;;) {
    uint32_t code;
    uint32_t size;

    result = vnc_flush(data, vc);
    if(result)
      return result;
    if(vc->eos)
      return vnc_run_cmds(data, vc, &vc->postcmds);

    if(vc->left) {
      size_t nread;
      result = vnc_read(data, vc, buf, CURLMIN(len, vc->left), &nread);
      if(result)
        return result;
      vc->left -= nread;
      vc->received += (curl_off_t)nread;
      if(!vc->left) {
        /* ask for more right away, there must always be a reply to wait for
           when this function is not called until it blocks */
        result = tight_download_next(data, vc);
        if(!result)
          result = vnc_flush(data, vc);
        if(result && (result != CURLE_AGAIN))
          return result;
      }
      *pnread = nread;
      return CURLE_OK;
    }

    switch(vc->state) {
    case VNC_DATA:
      result = vnc_msg(data, vc, &code);
      if(result)
        return result;
      if(code == TIGHT_DOWNLOAD_DATA_REPLY)
        vnc_state(vc, VNC_DATAHEAD);
      else if(code == TIGHT_DOWNLOAD_END)
        vnc_state(vc, VNC_DATAEND);
      else if(code == TIGHT_FAILED)
        return tight_failed(data, vc, CURLE_PARTIAL_FILE, "read",
                            vc->path);
      else
        return vnc_bad_reply(data, code);
      break;
    case VNC_DATAHEAD:
      result = vnc_head(data, vc, TIGHT_DATA_LEN);
      if(result)
        return result;
      size = vnc_get32(&vc->head[1]);
      if(vc->head[0] || (size != vnc_get32(&vc->head[5])) || !size ||
         (size > vc->requested)) {
        failf(data, "Malformed VNC file data");
        return CURLE_WEIRD_SERVER_REPLY;
      }
      vc->left = size;
      break;
    case VNC_DATAEND:
      /* flags and modification time */
      result = vnc_head(data, vc, 9);
      if(result)
        return result;
      data->info.filetime = tight_time(&vc->head[1]);
      vc->eos = TRUE;
      vc->headlen = 0;
      break;
    default:
      DEBUGASSERT(0);
      return CURLE_FAILED_INIT;
    }
  }
}

static CURLcode tight_upload_end(struct vnc_conn *vc)
{
  CURLcode result = vnc_add32(vc, TIGHT_UPLOAD_END);
  if(!result)
    result = vnc_add8(vc, 0); /* 16 bits of flags */
  if(!result)
    result = vnc_add8(vc, 0);
  if(!result)
    /* the server sets this as the modification time of the file */
    result = vnc_add64(vc, (curl_off_t)time(NULL) * 1000);
  vc->ack = TIGHT_UPLOAD_END_REPLY;
  return result;
}

static CURLcode tight_upload_data(struct vnc_conn *vc, const uint8_t *buf,
                                  size_t len)
{
  CURLcode result = vnc_add32(vc, TIGHT_UPLOAD_DATA);
  if(!result)
    result = vnc_add8(vc, 0); /* no compression */
  if(!result)
    result = vnc_add32(vc, (uint32_t)len);
  if(!result)
    result = vnc_add32(vc, (uint32_t)len);
  if(!result)
    result = curlx_dyn_addn(&vc->sendbuf, buf, len);
  vc->ack = TIGHT_UPLOAD_DATA_REPLY;
  return result;
}

/* All blocks need to be acknowledged by the server, as does the end of the
   file. The last bytes are not reported as sent before that has happened, as
   the upload would be considered done. */
static CURLcode tight_send(struct Curl_easy *data, const uint8_t *buf,
                           size_t blen, bool eos, size_t *pnwritten)
{
  struct vnc_conn *vc = Curl_conn_meta_get(data->conn, CURL_META_VNC_CONN);
  CURLcode result;

  *pnwritten = 0;
  if(!vc)
    return CURLE_FAILED_INIT;

  for(;;) {
    size_t len;

    result = vnc_flush(data, vc);
    if(result)
      return result;

    if(vc->ack) {
      uint32_t code;
      result = vnc_msg(data, vc, &code);
      if(result)
        return result;
      if(code == TIGHT_FAILED)
        return tight_failed(data, vc, CURLE_UPLOAD_FAILED, "write",
                            vc->path);
      if(code != vc->ack)
        return vnc_bad_reply(data, code);
      if(code == TIGHT_UPLOAD_END_REPLY)
        vc->eos = TRUE;
      vc->ack = 0;
    }

    if(vc->eos) {
      result = vnc_run_cmds(data, vc, &vc->postcmds);
      if(result)
        return result;
    }

    DEBUGASSERT(vc->taken <= blen);
    if(vc->taken == blen) {
      /* all the data has been delivered */
      if(eos && !vc->eos) {
        result = tight_upload_end(vc);
        if(result)
          return result;
        continue;
      }
      vc->taken = 0;
      *pnwritten = blen;
      return CURLE_OK;
    }
    if(vc->taken) {
      *pnwritten = vc->taken;
      vc->taken = 0;
      return CURLE_OK;
    }

    len = CURLMIN(blen, VNC_UPLOAD_BLOCK);
    result = tight_upload_data(vc, buf, len);
    if(result)
      return result;
    if(eos && (len == blen)) {
      vc->taken = len;
      continue;
    }
    result = vnc_flush(data, vc);
    if(result && (result != CURLE_AGAIN))
      return result;
    *pnwritten = len;
    return CURLE_OK;
  }
}

/* An upload mostly waits for the server to acknowledge and a download may wait
   for a request to be sent */
static CURLcode vnc_perform_pollset(struct Curl_easy *data,
                                    struct easy_pollset *ps)
{
  struct vnc_conn *vc = Curl_conn_meta_get(data->conn, CURL_META_VNC_CONN);
  curl_socket_t sock = data->conn->chain.sock;

  if(!vc || (sock == CURL_SOCKET_BAD))
    return CURLE_OK;
  if(Curl_req_want_recv(data))
    return vnc_pollset(data, ps);
  if(Curl_req_want_send(data)) {
    if(!vnc_want_flush(vc) && !vc->ack && !vc->eos)
      return Curl_pollset_set_out_only(data, ps, sock);
    return vnc_pollset(data, ps);
  }
  return CURLE_OK;
}

/***************************************************************************
 * Setup
 **************************************************************************/

/* Get the options from the query part of the URL. It has the format from RFC
   7869: "name=value" pairs separated by '&'. */
static CURLcode vnc_parse_query(struct Curl_easy *data, struct vnc_conn *vc)
{
  const char *p = data->state.up.query;

  while(p && *p) {
    size_t len = strcspn(p, "&");
    size_t namelen = strcspn(p, "=&");
    if((namelen == 2) && curl_strnequal(p, "ft", 2)) {
      const char *value = &p[namelen];
      size_t vlen = len - namelen;
      if(vlen == 6 && !memcmp(value, "=tight", 6))
        vc->want_ft = VNC_FT_TIGHT;
      else if(vlen == 6 && !memcmp(value, "=ultra", 6))
        vc->want_ft = VNC_FT_ULTRA;
      else {
        failf(data, "Bad file transfer type in VNC URL, "
              "use ft=tight or ft=ultra");
        return CURLE_URL_MALFORMAT;
      }
    }
    else if(namelen)
      /* do not show the value, it may be a password */
      infof(data, "Ignoring unknown VNC URL parameter '%.*s'",
            (int)namelen, p);
    p += len;
    if(*p)
      p++;
  }
  return CURLE_OK;
}

static CURLcode vnc_setup_connection(struct Curl_easy *data,
                                     struct connectdata *conn)
{
  struct vnc_conn *vc = curlx_calloc(1, sizeof(*vc));
  if(!vc)
    return CURLE_OUT_OF_MEMORY;
  curlx_dyn_init(&vc->sendbuf, VNC_MAX_SEND);
  curlx_dyn_init(&vc->list, VNC_MAX_LIST + 1);
  if(Curl_conn_meta_set(conn, CURL_META_VNC_CONN, vc, vnc_conn_dtor))
    return CURLE_OUT_OF_MEMORY;
  return vnc_parse_query(data, vc);
}

const struct Curl_protocol Curl_protocol_vnc = {
  vnc_setup_connection,                 /* setup_connection */
  ZERO_NULL,                            /* setup_filters */
  vnc_do,                               /* do_it */
  ZERO_NULL,                            /* done */
  ZERO_NULL,                            /* do_more */
  vnc_connect,                          /* connect_it */
  vnc_connecting,                       /* connecting */
  vnc_doing,                            /* doing */
  vnc_pollset,                          /* proto_pollset */
  vnc_pollset,                          /* doing_pollset */
  ZERO_NULL,                            /* domore_pollset */
  vnc_perform_pollset,                  /* perform_pollset */
  ZERO_NULL,                            /* disconnect */
  ZERO_NULL,                            /* write_resp */
  ZERO_NULL,                            /* write_resp_hd */
  ZERO_NULL,                            /* connection_is_dead */
  ZERO_NULL,                            /* attach */
  ZERO_NULL,                            /* follow */
};

#endif /* CURL_DISABLE_VNC */
