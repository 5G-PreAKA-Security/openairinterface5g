/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/* nr_aka_autn.h - USIM-side verification of AUTN in 5G AKA (TS 33.102 6.3.3, TS 33.501 6.1.3.2,
 * TS 24.501 5.4.1.3.5), missing in upstream OAI, which answered every Authentication Request.
 * Added for the presec Part B baseline (same code in baseline and presec mode). */
#ifndef NR_AKA_AUTN_H
#define NR_AKA_AUTN_H

#include <stdint.h>

typedef enum {
  NR_AKA_AUTN_OK = 0,
  NR_AKA_AUTN_MAC_FAILURE,  /* XMAC != MAC                      -> 5GMM cause #20 MAC failure */
  NR_AKA_AUTN_NON_5G,       /* AMF separation bit is 0          -> #26 non-5G authentication unacceptable */
  NR_AKA_AUTN_SYNC_FAILURE, /* SQN not fresh (SQN <= SQN_MS)    -> #21 synch failure, with AUTS */
} nr_aka_autn_result_t;

#define NR_AKA_AUTS_LEN 14

/* Checks AUTN = (SQN xor AK) || AMF || MAC against RAND with the subscriber key k and OPc.
 * sqn_ms is the highest SQN accepted so far (the USIM's SQN_MS); it is updated on success.
 * On NR_AKA_AUTN_SYNC_FAILURE, auts receives AUTS = (SQN_MS xor AK*) || MAC-S (TS 33.102 6.3.3). */
nr_aka_autn_result_t nr_aka_check_autn(const uint8_t k[16],
                                       const uint8_t opc[16],
                                       const uint8_t rand[16],
                                       const uint8_t autn[16],
                                       uint8_t sqn_ms[6],
                                       uint8_t auts[NR_AKA_AUTS_LEN]);

const char *nr_aka_autn_result_str(nr_aka_autn_result_t r);
#endif
