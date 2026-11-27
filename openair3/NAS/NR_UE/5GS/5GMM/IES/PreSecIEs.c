/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/*
 * PreSecIEs.c - presec (V13) NAS IE encode / Authentication Request scan.
 */
#include "PreSecIEs.h"

#include <string.h>

int presec_nas_encode_tlve(uint8_t iei, const uint8_t *val, uint16_t val_len, uint8_t *buf, uint32_t cap)
{
  if (!buf || (!val && val_len) || cap < (uint32_t)PRESEC_NAS_TLVE_HDR_LEN + val_len)
    return -1;
  buf[0] = iei;
  buf[1] = (uint8_t)(val_len >> 8);
  buf[2] = (uint8_t)val_len;
  if (val_len)
    memcpy(buf + PRESEC_NAS_TLVE_HDR_LEN, val, val_len);
  return PRESEC_NAS_TLVE_HDR_LEN + val_len;
}

#define FGS_AUTH_REQ_MSG_TYPE 0x56
#define AUTH_REQ_IEI_RAND 0x21 /* TV, 16 B value */
#define AUTH_REQ_IEI_AUTN 0x20 /* TLV */

/* one presec TLV-E: exact length, not seen before */
static int take(bool *seen, size_t vlen, size_t want, const uint8_t *v, const uint8_t **dst)
{
  if (*seen || vlen != want)
    return -1;
  *seen = true;
  *dst = v;
  return 0;
}

int presec_nas_scan_authreq(const uint8_t *pdu, size_t len, presec_nas_authreq_t *out)
{
  size_t off;
  memset(out, 0, sizeof(*out));
  /* EPD, security header type (plain), message type, ngKSI + spare, ABBA (LV) */
  if (!pdu || len < 5 || pdu[0] != 0x7e || pdu[1] != 0x00 || pdu[2] != FGS_AUTH_REQ_MSG_TYPE)
    return -1;
  off = 4;
  if (off + 1 + pdu[off] > len)
    return -1;
  off += 1 + pdu[off];

  while (off < len) {
    const uint8_t iei = pdu[off];
    size_t hdr, vlen;
    const uint8_t *v;
    if (out->has_sig)
      return -1; /* 0x7F must be the last IE */
    if (iei == AUTH_REQ_IEI_RAND) {
      if (off + 17 > len)
        return -1;
      out->has_rand = true;
      off += 17;
      continue;
    }
    if (iei & 0x80) { /* type 1: IEI + value in one octet */
      off += 1;
      continue;
    }
    if ((iei & 0xf0) == 0x70) { /* TLV-E */
      if (off + 3 > len)
        return -1;
      hdr = 3;
      vlen = ((size_t)pdu[off + 1] << 8) | pdu[off + 2];
    } else { /* TLV */
      if (off + 2 > len)
        return -1;
      hdr = 2;
      vlen = pdu[off + 1];
    }
    if (off + hdr + vlen > len)
      return -1;
    v = pdu + off + hdr;
    switch (iei) {
      case AUTH_REQ_IEI_AUTN:
        out->has_autn = true;
        break;
      case PRESEC_NAS_IEI_MODE: {
        const uint8_t *m = NULL;
        if (take(&out->has_mode, vlen, 1, v, &m) != 0)
          return -1;
        out->mode = m[0];
        break;
      }
      case PRESEC_NAS_IEI_PK:
        if (take(&out->has_pk, vlen, PRESEC_ECDH_PK_LEN, v, &out->pk) != 0)
          return -1;
        break;
      case PRESEC_NAS_IEI_NONCE:
        if (take(&out->has_nonce, vlen, PRESEC_NONCE_LEN, v, &out->nonce) != 0)
          return -1;
        break;
      case PRESEC_NAS_IEI_TH0: /* not allowed in Authentication Request */
        return -1;
      case PRESEC_NAS_IEI_CRYPTO:
        if (take(&out->has_sig, vlen, PRESEC_SIG_LEN, v, &out->sig) != 0)
          return -1;
        out->m1_len = off;
        break;
      default:
        break; /* standard / unknown optional IE: skip */
    }
    off += hdr + vlen;
  }
  if (!out->has_sig)
    out->m1_len = len;
  return 0;
}

int presec_nas_split_last(const uint8_t *pdu, size_t len, size_t want_len, size_t *r_len, const uint8_t **val)
{
  const size_t ie = PRESEC_NAS_TLVE_HDR_LEN + want_len;
  *r_len = len;
  *val = NULL;
  if (!pdu || want_len == 0 || want_len > 0xffff || len < 3 + ie)
    return 0;
  if (pdu[len - ie] != PRESEC_NAS_IEI_CRYPTO || pdu[len - ie + 1] != (want_len >> 8)
      || pdu[len - ie + 2] != (want_len & 0xff))
    return 0;
  *r_len = len - ie;
  *val = pdu + len - want_len;
  return 1;
}
