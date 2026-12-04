/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/* nr_aka_autn.c - see nr_aka_autn.h. Uses the MILENAGE functions of usim_lib (aka_functions.c). */
#include "nr_aka_autn.h"

#include <string.h>

#include "aka_functions.h"

/* SQN freshness (TS 33.102 Annex C, simplified to a single SQN_MS without the IND array):
 * accept SQN > SQN_MS, within DELTA. */
#define NR_AKA_SQN_DELTA (1ULL << 28)

static uint64_t sqn_u64(const uint8_t s[6])
{
  uint64_t v = 0;
  for (int i = 0; i < 6; i++)
    v = (v << 8) | s[i];
  return v;
}

nr_aka_autn_result_t nr_aka_check_autn(const uint8_t k[16],
                                       const uint8_t opc[16],
                                       const uint8_t rand[16],
                                       const uint8_t autn[16],
                                       uint8_t sqn_ms[6],
                                       uint8_t auts[NR_AKA_AUTS_LEN])
{
  u8 kk[16], rr[16], res[8], ck[16], ik[16], ak[6], sqn[6], amf[2], xmac[8];
  memcpy(kk, k, 16);
  memcpy(rr, rand, 16);

  /* AK = f5(RAND), SQN = (SQN xor AK) xor AK */
  f2345(kk, rr, res, ck, ik, ak, opc);
  for (int i = 0; i < 6; i++)
    sqn[i] = autn[i] ^ ak[i];
  memcpy(amf, autn + 6, 2);

  /* XMAC = f1(SQN, RAND, AMF) must equal MAC */
  f1(kk, rr, sqn, amf, xmac, opc);
  uint8_t d = 0;
  for (int i = 0; i < 8; i++)
    d |= xmac[i] ^ autn[8 + i];
  if (d != 0)
    return NR_AKA_AUTN_MAC_FAILURE;

  /* 5G: the "separation bit" (bit 0 of the AMF field = MSB of its first octet) must be 1 */
  if ((amf[0] & 0x80) == 0)
    return NR_AKA_AUTN_NON_5G;

  /* freshness */
  uint64_t s = sqn_u64(sqn), ms = sqn_u64(sqn_ms);
  if (s <= ms || s - ms > NR_AKA_SQN_DELTA) {
    /* AUTS = (SQN_MS xor AK*) || MAC-S, AK* = f5*(RAND), MAC-S = f1*(SQN_MS, RAND, AMF = 0x0000) */
    u8 akstar[6], macs[8], ms6[6], amf0[2] = {0, 0};
    memcpy(ms6, sqn_ms, 6);
    f5star(kk, rr, akstar, opc);
    f1star(kk, rr, ms6, amf0, macs, opc);
    for (int i = 0; i < 6; i++)
      auts[i] = sqn_ms[i] ^ akstar[i];
    memcpy(auts + 6, macs, 8);
    return NR_AKA_AUTN_SYNC_FAILURE;
  }
  memcpy(sqn_ms, sqn, 6);
  return NR_AKA_AUTN_OK;
}

const char *nr_aka_autn_result_str(nr_aka_autn_result_t r)
{
  switch (r) {
    case NR_AKA_AUTN_OK: return "OK";
    case NR_AKA_AUTN_MAC_FAILURE: return "MAC failure";
    case NR_AKA_AUTN_NON_5G: return "non-5G authentication unacceptable (AMF separation bit 0)";
    case NR_AKA_AUTN_SYNC_FAILURE: return "synch failure (SQN not fresh)";
  }
  return "?";
}
