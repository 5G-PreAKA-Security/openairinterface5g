/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/*
 * PreSecIEs.h - presec (V13) NAS IEs, not part of TS 24.501.
 * All are TLV-E (IEI 1 B, length 2 B big-endian, value), IEIs 0x7A/0x7C/0x7D/0x7E/0x7F
 * (presec_proto.h). Encoders put them after all standard IEs; 0x7F (signature/tag) is last.
 */
#ifndef PRESEC_IES_H_
#define PRESEC_IES_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "presec_proto.h"

#define PRESEC_NAS_TLVE_HDR_LEN 3

/* Encode one TLV-E IE. Returns bytes written, or -1 if it does not fit. */
int presec_nas_encode_tlve(uint8_t iei, const uint8_t *val, uint16_t val_len, uint8_t *buf, uint32_t cap);

/* presec content of a plain Authentication Request (TS 24.501 8.2.1) */
typedef struct {
  bool has_mode, has_pk, has_nonce, has_sig;
  uint8_t mode;
  const uint8_t *pk;    /* PRESEC_ECDH_PK_LEN, points into the PDU */
  const uint8_t *nonce; /* PRESEC_NONCE_LEN */
  const uint8_t *sig;   /* PRESEC_SIG_LEN */
  size_t m1_len;        /* bytes of the PDU before the 0x7F IE (= M1_bytes); whole PDU if no 0x7F */
  bool has_rand, has_autn;
} presec_nas_authreq_t;

/* Scan a plain 5GMM Authentication Request PDU (starting at the EPD).
 * Returns 0 if well formed, -1 otherwise. Strict for the presec IEs: each at most once,
 * exact value length, and 0x7F must be the last IE. Unknown IEs are skipped per TS 24.007 11.2.4. */
int presec_nas_scan_authreq(const uint8_t *pdu, size_t len, presec_nas_authreq_t *out);

/* D10: split a trailing 0x7F IE with a value of exactly want_len bytes from a reject PDU.
 * Returns 1 and sets *r_len (PDU without the IE) and *val if present, 0 if absent. */
int presec_nas_split_last(const uint8_t *pdu, size_t len, size_t want_len, size_t *r_len, const uint8_t **val);

#endif /* PRESEC_IES_H_ */
