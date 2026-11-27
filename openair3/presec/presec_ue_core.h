/*
 * presec_ue_core.h - UE-side presec (V13) RRC logic, spec 4.2, 4.5, 4.10.
 * OAI-specific but free of OAI dependencies (only presec_proto), so it can be
 * unit-tested against the shared vectors. Not synced from the presec repo.
 * Return 0 / 1 / lengths as documented; on failure *why names the reason.
 */
#ifndef PRESEC_UE_CORE_H
#define PRESEC_UE_CORE_H

#include "presec_proto.h"

#ifdef __cplusplus
extern "C" {
#endif

/* One key store entry: pk_gNB_sig and the cell it belongs to (Phase 1). */
typedef struct presec_ue_gnb_entry_s {
  uint8_t pk_sig[PRESEC_SIG_PK_LEN];
  presec_cell_t cell; /* gnb_id already set */
  unsigned gnb_id_len;
} presec_ue_gnb_entry_t;

/* Key-store entry for a cell seen in SIB1 (PLMN, TAC, NCI); NULL if none.
 * Fills *cell (incl. gNB_ID from the entry's gNB-ID length). */
const presec_ue_gnb_entry_t *presec_ue_find_gnb(const presec_ue_gnb_entry_t *entries,
                                                int n,
                                                const uint8_t plmn[PRESEC_W_PLMN],
                                                uint32_t tac,
                                                uint64_t nci,
                                                presec_cell_t *cell);

/* 4.2: verify Sig_sib from SIB1's lateNonCriticalExtension. 1 = valid. */
int presec_ue_sib1_check(const presec_ue_gnb_entry_t *gnb, const uint8_t *ext, size_t ext_len, const char **why);

/* Per-connection RRC keys / transcript state (UE side). */
typedef struct presec_ue_rrc_keys_s {
  uint8_t pk_gnb_eph[PRESEC_ECDH_PK_LEN];
  uint8_t nonce_gnb[PRESEC_NONCE_LEN];
  uint8_t pk_ue_eph[PRESEC_ECDH_PK_LEN];
  uint8_t nonce_ue[PRESEC_NONCE_LEN];
  uint8_t kpreas[PRESEC_KEY_LEN];
  uint8_t th0[PRESEC_HASH_LEN];
} presec_ue_rrc_keys_t;

/* 4.5: verify Sig_gNB_rrc, derive KpreAS (with the caller's sk_ue/nonce_ue) and TH0.
 * Returns 0 on success. The caller generates and then erases sk_ue. */
int presec_ue_rrcsetup(const presec_ue_gnb_entry_t *gnb,
                       uint16_t rnti,
                       uint64_t ue_rrc_id,
                       const uint8_t *ext,
                       size_t ext_len,
                       const uint8_t sk_ue[PRESEC_ECDH_SK_LEN],
                       const uint8_t nonce_ue[PRESEC_NONCE_LEN],
                       presec_ue_rrc_keys_t *out,
                       const char **why);

/* 4.5: RRCSetupComplete lateNonCriticalExtension (pk_ue, nonce_ue, AuthTag_RRC_Complete)
 * over M0 = the dedicatedNAS-Message bytes. Returns the length, 0 on error. */
size_t presec_ue_rrc_complete_ext(const presec_ue_rrc_keys_t *k,
                                  uint16_t rnti,
                                  uint64_t ue_rrc_id,
                                  const uint8_t plmn[PRESEC_W_PLMN],
                                  const uint8_t *m0,
                                  size_t m0_len,
                                  uint8_t *out,
                                  size_t cap);

/* 4.10 DL: verify rrc_mac of a DLInformationTransfer. 1 = valid. */
int presec_ue_dl_info_check(const uint8_t kpreas[PRESEC_KEY_LEN],
                            uint16_t rnti,
                            uint64_t ue_rrc_id,
                            const uint8_t *nas,
                            size_t nas_len,
                            const uint8_t *ext,
                            size_t ext_len,
                            const char **why);

/* 4.10 UL: ULInformationTransfer lateNonCriticalExtension. Returns the length, 0 on error. */
size_t presec_ue_ul_info_ext(const uint8_t kpreas[PRESEC_KEY_LEN],
                             uint16_t rnti,
                             uint64_t ue_rrc_id,
                             const uint8_t *nas,
                             size_t nas_len,
                             uint8_t *out,
                             size_t cap);

/* 39-bit randomValue as sent in RRCSetupRequest (5 bytes, 1 unused bit at the end). */
uint64_t presec_ue_rrc_id_from_bits(const uint8_t buf[5]);

#ifdef __cplusplus
}
#endif

#endif /* PRESEC_UE_CORE_H */
