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
#include "select.h"
#include "sendf.h"
#include "strcase.h"
#include "url.h"
#include "vnc.h"
#include "vnc_des.h"

/* meta key for storing protocol meta at connection */
#define CURL_META_VNC_CONN   "meta:proto:vnc:conn"

/* RFB security types */
#define VNC_SEC_NONE      1
#define VNC_SEC_VNCAUTH   2
#define VNC_SEC_TIGHT     16
#define VNC_SEC_ULTRA     17 /* only tells that this is an UltraVNC server */

/* client messages of the Tight file transfer, as listed in the capabilities */
#define TIGHT_UPLOAD_START        0xFC000106
#define TIGHT_DOWNLOAD_START      0xFC00010C

#define VNC_VERSION_LEN   12 /* "RFB 003.008\n" */
#define VNC_INIT_LEN      24 /* ServerInit without the name */
#define VNC_CAP_LEN       16 /* a Tight capability */

/* limits for what the server may send */
#define VNC_MAX_CAPS      1024
#define VNC_MAX_TEXT      1024 /* the rest of an error text is ignored */

#define VNC_MAX_HEAD      256 /* fits a list with 255 security types */
#define VNC_MAX_SEND      (128 * 1024)

typedef enum {
  VNC_STOP,         /* no handshake in progress */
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
  VNC_CAPS          /* Tight: the list of capabilities */
} vncstate;

/* the file transfer protocol */
typedef enum {
  VNC_FT_NONE,
  VNC_FT_TIGHT,
  VNC_FT_ULTRA
} vncft;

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
  BIT(tight);                /* Tight security type in use */
  BIT(ultra);                /* UltraVNC server */
  BIT(auth_none);            /* Tight: auth type "none" is offered */
  BIT(auth_vnc);             /* Tight: auth type "VNC" is offered */
  BIT(can_download);         /* Tight: the server allows downloads */
  BIT(can_upload);           /* Tight: the server allows uploads */
};

static void vnc_conn_dtor(const void *key, size_t klen, void *entry)
{
  struct vnc_conn *vc = entry;
  (void)key;
  (void)klen;
  curlx_dyn_free(&vc->sendbuf);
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

static CURLcode vnc_add32(struct vnc_conn *vc, uint32_t v)
{
  uint8_t b[4];
  b[0] = (uint8_t)(v >> 24);
  b[1] = (uint8_t)((v >> 16) & 0xff);
  b[2] = (uint8_t)((v >> 8) & 0xff);
  b[3] = (uint8_t)(v & 0xff);
  return curlx_dyn_addn(&vc->sendbuf, b, sizeof(b));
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
static CURLcode vnc_read(struct Curl_easy *data, void *buf, size_t len,
                         size_t *pnread)
{
  CURLcode result = Curl_cf_recv(data, buf, len, pnread);
  if(!result && !*pnread) {
    failf(data, "VNC server closed the connection");
    return CURLE_RECV_ERROR;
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
    CURLcode result = vnc_read(data, &vc->head[vc->headlen],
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
    CURLcode result = vnc_read(data, scratch, len, &nread);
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
    case VNC_STOP:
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
  if(Curl_conn_meta_set(conn, CURL_META_VNC_CONN, vc, vnc_conn_dtor))
    return CURLE_OUT_OF_MEMORY;
  return vnc_parse_query(data, vc);
}

static CURLcode vnc_do(struct Curl_easy *data, bool *done)
{
  *done = TRUE;
  failf(data, "VNC file transfer is not implemented yet");
  return CURLE_NOT_BUILT_IN;
}

const struct Curl_protocol Curl_protocol_vnc = {
  vnc_setup_connection,                 /* setup_connection */
  ZERO_NULL,                            /* setup_filters */
  vnc_do,                               /* do_it */
  ZERO_NULL,                            /* done */
  ZERO_NULL,                            /* do_more */
  vnc_connect,                          /* connect_it */
  vnc_connecting,                       /* connecting */
  ZERO_NULL,                            /* doing */
  vnc_pollset,                          /* proto_pollset */
  ZERO_NULL,                            /* doing_pollset */
  ZERO_NULL,                            /* domore_pollset */
  ZERO_NULL,                            /* perform_pollset */
  ZERO_NULL,                            /* disconnect */
  ZERO_NULL,                            /* write_resp */
  ZERO_NULL,                            /* write_resp_hd */
  ZERO_NULL,                            /* connection_is_dead */
  ZERO_NULL,                            /* attach */
  ZERO_NULL,                            /* follow */
};

#endif /* CURL_DISABLE_VNC */
