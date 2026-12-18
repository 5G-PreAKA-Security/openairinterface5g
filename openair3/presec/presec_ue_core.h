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

/* ---------------- T9 test hooks (presec.test_hook, never set in normal operation) ---------------- */
#define PRESEC_TH_CORRUPT_RRC_COMPLETE_TAG (1u << 0) /* flip a bit of AuthTag_RRC_Complete */
#define PRESEC_TH_TH0_WRONG_RNTI (1u << 1) /* TH0 computed with RNTI ^ 1 */
#define PRESEC_TH_CORRUPT_AUTHRESP_TAG (1u << 2) /* flip a bit of AuthTag_UE_2 */
#define PRESEC_TH_AUTH_FAILURE (1u << 3) /* answer the AuthReq with Authentication Failure (MAC failure) */
#define PRESEC_TH_SMC_REJECT (1u << 4) /* answer the SMC with Security Mode Reject */
#define PRESEC_TH_RRCSETUP_TWICE (1u << 5) /* apply each received RRCSetup twice (a lower-layer duplicate) */
/* comma-separated hook names -> bits; unknown names set *bad (fail closed: refuse to start) */
unsigned presec_ue_test_hooks_parse(const char *list, const char **bad);

/* ---------------- UE NAS (spec 4.7, 4.11, 4.13, 4.14) ---------------- */

/* Stages of the presec NAS bootstrap; each step requires the previous one. */
typedef enum {
  PRESEC_UE_NAS_OFF = 0, /* presec not active for this registration */
  PRESEC_UE_NAS_STARTED, /* TH0 handed over by RRC */
  PRESEC_UE_NAS_M0_KEYS, /* eph NAS key pair + nonce created, RegReq IEs ready */
  PRESEC_UE_NAS_M0_SENT, /* M0 encoded: TH1 */
  PRESEC_UE_NAS_AUTH_OK, /* AuthReq signature verified: TH2, KpreNAS */
  PRESEC_UE_NAS_M2_SENT, /* AuthResp tag: TH3 */
  PRESEC_UE_NAS_M3, /* SecurityModeCommand: TH4 */
  PRESEC_UE_NAS_M4, /* SecurityModeComplete: TH5 */
  PRESEC_UE_NAS_DONE, /* RegistrationAccept: TH6, CK_NAS_0; KpreNAS erased */
  PRESEC_UE_NAS_FAILED, /* a presec check failed: secrets erased, every later presec step is refused
                           (no fallback to standard) until the next RRC hand-off */
} presec_ue_nas_stage_t;

typedef struct {
  presec_ue_nas_stage_t stage;
  uint32_t tac; /* serving cell TAC (AKA_Binding) */
  uint8_t pk_amf_sig[PRESEC_SIG_PK_LEN]; /* from the key store */
  uint8_t th0[PRESEC_HASH_LEN];
  uint8_t sk_ue[PRESEC_ECDH_SK_LEN], pk_ue[PRESEC_ECDH_PK_LEN], nonce_ue[PRESEC_NONCE_LEN];
  uint8_t pk_amf[PRESEC_ECDH_PK_LEN], nonce_amf[PRESEC_NONCE_LEN];
  uint8_t kprenas[PRESEC_KEY_LEN];
  uint8_t th[PRESEC_HASH_LEN]; /* latest TH_i */
  uint8_t th1[PRESEC_HASH_LEN], th2[PRESEC_HASH_LEN]; /* D10: reject binding */
  uint8_t ck_nas0[PRESEC_KEY_LEN]; /* memory only, never sent */
  char ck_fp[PRESEC_FP_HEX_LEN + 1];
} presec_ue_nas_t;

/* RRC -> NAS hand-off: reset the state and store TH0, the TAC and pk_AMF_sig. */
void presec_ue_nas_start(presec_ue_nas_t *s,
                         const uint8_t th0[PRESEC_HASH_LEN],
                         uint32_t tac,
                         const uint8_t pk_amf_sig[PRESEC_SIG_PK_LEN]);
/* 4.7: create (sk, pk)_ue_eph_nas and nonce_ue_nas. sk/nonce non-NULL = given values (tests). */
int presec_ue_nas_m0_keys(presec_ue_nas_t *s, const uint8_t *sk, const uint8_t *nonce);
/* 4.5: TH1 = H(enc(M0_bytes, TH0)) over the encoded Registration Request. */
int presec_ue_nas_m0_sent(presec_ue_nas_t *s, const uint8_t *m0, size_t m0_len);
/* 4.11: TH2 over M1_bytes, verify Sig_AMF_NAS, DH_NAS, KpreNAS; erase sk_ue_eph_nas. Returns 0 if OK,
 * -1 if the request is rejected (out of sequence, TH2 / Sig_AMF_NAS invalid): the state is unchanged, so the
 * caller ignores it and a genuine (re)transmission can still be accepted; -2 on an internal failure after a valid
 * signature (DH_NAS / KpreNAS): the ephemeral key is erased and the caller must fail the attempt. */
int presec_ue_nas_authreq(presec_ue_nas_t *s,
                          const uint8_t *m1,
                          size_t m1_len,
                          const uint8_t pk_amf[PRESEC_ECDH_PK_LEN],
                          const uint8_t nonce_amf[PRESEC_NONCE_LEN],
                          const uint8_t sig[PRESEC_SIG_LEN],
                          const char **why);
/* 4.11: TH3 over M2_bytes (AuthResp without the tag IE), AuthTag_UE_2 = MAC(KpreNAS, TH3). */
int presec_ue_nas_authresp(presec_ue_nas_t *s, const uint8_t *m2, size_t m2_len, uint8_t tag[PRESEC_TAG_LEN]);
/* 4.13: TH4 (expect M2_SENT, M3 = plain SMC) and TH5 (expect M3, M4 = plain SMC Complete). */
int presec_ue_nas_smc(presec_ue_nas_t *s, const uint8_t *m3, size_t m3_len);
int presec_ue_nas_smc_complete(presec_ue_nas_t *s, const uint8_t *m4, size_t m4_len);
/* 4.13/4.14: TH6 over M5 (plain RegistrationAccept), CK_NAS_0 from K_SEAF and TAC; erase KpreNAS. */
int presec_ue_nas_reg_accept(presec_ue_nas_t *s, const uint8_t *m5, size_t m5_len, const uint8_t kseaf[PRESEC_KEY_LEN]);
/* D10: verify a DL pre-security reject (Registration / Authentication Reject).
 * r = PDU without the 0x7F IE, val = its value. Before KpreNAS (stage M0_SENT): Sig_Rej_DL
 * (64 B) over TH1; with KpreNAS (AUTH_OK..M4): Tag_Rej_DL (16 B) over TH2. 1 = valid.
 * The expected value length for the current stage is returned in *want (0 = none possible). */
int presec_ue_nas_verify_dl_reject(const presec_ue_nas_t *s, const uint8_t *r, size_t r_len, const uint8_t *val,
                                   size_t val_len, const char **why);
size_t presec_ue_nas_dl_reject_len(const presec_ue_nas_t *s);
/* D10: Tag_Rej_UL for Authentication Failure / Security Mode Reject. -1 if no KpreNAS. */
int presec_ue_nas_ul_reject_tag(const presec_ue_nas_t *s, const uint8_t *r, size_t r_len, uint8_t tag[PRESEC_TAG_LEN]);

/* D10 RRC: RRCReject (Sig_RRCRej) and RRCRelease before AS security (Tag_RRCRel with KpreAS,
 * or Sig_RRCRel). r = UPER message with the lateNonCriticalExtension absent, ext = that extension.
 * kpreas may be NULL (then only a signature is accepted). 1 = valid. */
int presec_ue_rrc_reject_check(const presec_ue_gnb_entry_t *gnb,
                               uint16_t rnti,
                               uint64_t ue_rrc_id,
                               const uint8_t *r,
                               size_t r_len,
                               const uint8_t *ext,
                               size_t ext_len,
                               const char **why);
int presec_ue_rrc_release_check(const presec_ue_gnb_entry_t *gnb,
                                const uint8_t *kpreas,
                                uint16_t rnti,
                                uint64_t ue_rrc_id,
                                const uint8_t *r,
                                size_t r_len,
                                const uint8_t *ext,
                                size_t ext_len,
                                const char **why);

/* Crypto warm-up: run every presec primitive once on throw-away keys (random,
 * X25519 keygen / ECDH, Ed25519 sign / verify, hash, HKDF, HMAC), so the
 * one-time OpenSSL set-up (algorithm fetch, per-thread DRBG) is not paid during
 * the first attach. Call on each thread that later runs presec crypto. 0 = ok. */
int presec_ue_crypto_warmup(void);

/* erase all secrets and go to OFF (presec not used for this registration) */
void presec_ue_nas_erase(presec_ue_nas_t *s);
/* erase all secrets and go to FAILED (fail closed) */
void presec_ue_nas_fail(presec_ue_nas_t *s);

#ifdef __cplusplus
}
#endif

#endif /* PRESEC_UE_CORE_H */
