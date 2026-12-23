/*
 * presec_ue_core.c - UE-side presec (V13) RRC logic, spec 4.2, 4.5, 4.10.
 */
#include "presec_ue_core.h"

#include <string.h>

const presec_ue_gnb_entry_t *presec_ue_find_gnb(const presec_ue_gnb_entry_t *entries,
                                                int n,
                                                const uint8_t plmn[PRESEC_W_PLMN],
                                                uint32_t tac,
                                                uint64_t nci,
                                                presec_cell_t *cell)
{
  int i;
  for (i = 0; i < n; i++) {
    const presec_ue_gnb_entry_t *e = &entries[i];
    if (memcmp(e->cell.plmn, plmn, PRESEC_W_PLMN) == 0 && e->cell.tac == tac && e->cell.nci == nci
        && e->gnb_id_len >= 22 && e->gnb_id_len <= 32 && (uint32_t)(nci >> (36 - e->gnb_id_len)) == e->cell.gnb_id) {
      memcpy(cell->plmn, plmn, PRESEC_W_PLMN);
      cell->tac = tac;
      cell->nci = nci;
      cell->gnb_id = e->cell.gnb_id;
      return e;
    }
  }
  return NULL;
}

int presec_ue_sib1_check(const presec_ue_gnb_entry_t *gnb, const uint8_t *ext, size_t ext_len, const char **why)
{
  presec_rrc_fields_t f;
  if (!ext || ext_len == 0) {
    *why = "no signature in SIB1";
    return 0;
  }
  if (presec_rrc_tlv_parse(ext, ext_len, &f) != 0 || !f.sig || f.pk || f.nonce || f.tag) {
    *why = "malformed SIB1 extension";
    return 0;
  }
  if (presec_sib1_verify(gnb->pk_sig, &gnb->cell, f.sig) != 1) {
    *why = "Sig_sib invalid";
    return 0;
  }
  return 1;
}

int presec_ue_rrcsetup(const presec_ue_gnb_entry_t *gnb,
                       uint16_t rnti,
                       uint64_t ue_rrc_id,
                       const uint8_t *ext,
                       size_t ext_len,
                       const uint8_t sk_ue[PRESEC_ECDH_SK_LEN],
                       const uint8_t nonce_ue[PRESEC_NONCE_LEN],
                       presec_ue_rrc_keys_t *out,
                       const char **why)
{
  presec_rrc_fields_t f;
  uint8_t dh[PRESEC_KEY_LEN];
  int ok;

  memset(out, 0, sizeof(*out));
  if (!ext || ext_len == 0) {
    *why = "no presec fields in RRCSetup";
    return -1;
  }
  if (presec_rrc_tlv_parse(ext, ext_len, &f) != 0 || !f.pk || !f.nonce || !f.sig || f.tag) {
    *why = "malformed RRCSetup extension";
    return -1;
  }
  if (presec_rrcsetup_verify(gnb->pk_sig, rnti, ue_rrc_id, f.pk, f.nonce, f.sig) != 1) {
    *why = "Sig_gNB_rrc invalid";
    return -1;
  }
  memcpy(out->pk_gnb_eph, f.pk, PRESEC_ECDH_PK_LEN);
  memcpy(out->nonce_gnb, f.nonce, PRESEC_NONCE_LEN);
  memcpy(out->nonce_ue, nonce_ue, PRESEC_NONCE_LEN);
  ok = presec_ecdh_pub_from_priv(sk_ue, out->pk_ue_eph) == 0 && presec_ecdh(sk_ue, out->pk_gnb_eph, dh) == 0
       && presec_kpreas(dh, out->pk_ue_eph, out->nonce_ue, out->pk_gnb_eph, out->nonce_gnb, out->kpreas) == 0
       && presec_th0(&gnb->cell, rnti, ue_rrc_id, out->th0) == 0;
  presec_cleanse(dh, sizeof(dh));
  if (!ok) {
    presec_cleanse(out, sizeof(*out));
    *why = "crypto failure";
    return -1;
  }
  return 0;
}

size_t presec_ue_rrc_complete_ext(const presec_ue_rrc_keys_t *k,
                                  uint16_t rnti,
                                  uint64_t ue_rrc_id,
                                  const uint8_t plmn[PRESEC_W_PLMN],
                                  const uint8_t *m0,
                                  size_t m0_len,
                                  uint8_t *out,
                                  size_t cap)
{
  uint8_t th1[PRESEC_HASH_LEN], tag[PRESEC_TAG_LEN];
  presec_rrc_fields_t f;

  if (presec_th_next(m0, m0_len, k->th0, th1) != 0)
    return 0;
  presec_evidence_value("TH1_RRC", th1, PRESEC_HASH_LEN); /* evidence line (PDU-logging runs only) */
  if (presec_rrc_complete_tag(k->kpreas, rnti, ue_rrc_id, plmn, m0, m0_len, k->pk_ue_eph, k->nonce_ue, th1, tag) != 0)
    return 0;
  memset(&f, 0, sizeof(f));
  f.pk = k->pk_ue_eph;
  f.nonce = k->nonce_ue;
  f.tag = tag;
  return presec_rrc_tlv_encode(&f, out, cap);
}

int presec_ue_dl_info_check(const uint8_t kpreas[PRESEC_KEY_LEN],
                            uint16_t rnti,
                            uint64_t ue_rrc_id,
                            const uint8_t *nas,
                            size_t nas_len,
                            const uint8_t *ext,
                            size_t ext_len,
                            const char **why)
{
  presec_rrc_fields_t f;
  uint8_t tag[PRESEC_TAG_LEN];
  if (!ext || ext_len == 0) {
    *why = "missing rrc_mac";
    return 0;
  }
  if (presec_rrc_tlv_parse(ext, ext_len, &f) != 0 || !f.tag || f.pk || f.nonce || f.sig) {
    *why = "malformed DLInformationTransfer extension";
    return 0;
  }
  if (presec_info_transfer_tag(kpreas, 0, rnti, ue_rrc_id, nas, nas_len, tag) != 0) {
    *why = "crypto failure";
    return 0;
  }
  if (!presec_ct_equal(tag, f.tag, PRESEC_TAG_LEN)) {
    *why = "rrc_mac mismatch";
    return 0;
  }
  return 1;
}

size_t presec_ue_ul_info_ext(const uint8_t kpreas[PRESEC_KEY_LEN],
                             uint16_t rnti,
                             uint64_t ue_rrc_id,
                             const uint8_t *nas,
                             size_t nas_len,
                             uint8_t *out,
                             size_t cap)
{
  uint8_t tag[PRESEC_TAG_LEN];
  presec_rrc_fields_t f;
  if (presec_info_transfer_tag(kpreas, 1, rnti, ue_rrc_id, nas, nas_len, tag) != 0)
    return 0;
  memset(&f, 0, sizeof(f));
  f.tag = tag;
  return presec_rrc_tlv_encode(&f, out, cap);
}

uint64_t presec_ue_rrc_id_from_bits(const uint8_t buf[5])
{
  uint64_t v = 0;
  int i;
  for (i = 0; i < 5; i++)
    v = (v << 8) | buf[i];
  return v >> 1;
}

/* ---------------- UE NAS ---------------- */

void presec_ue_nas_erase(presec_ue_nas_t *s)
{
  presec_cleanse(s, sizeof(*s));
  s->stage = PRESEC_UE_NAS_OFF;
}

void presec_ue_nas_fail(presec_ue_nas_t *s)
{
  presec_cleanse(s, sizeof(*s));
  s->stage = PRESEC_UE_NAS_FAILED;
}

void presec_ue_nas_start(presec_ue_nas_t *s,
                         const uint8_t th0[PRESEC_HASH_LEN],
                         uint32_t tac,
                         const uint8_t pk_amf_sig[PRESEC_SIG_PK_LEN])
{
  presec_ue_nas_erase(s);
  memcpy(s->th0, th0, PRESEC_HASH_LEN);
  memcpy(s->pk_amf_sig, pk_amf_sig, PRESEC_SIG_PK_LEN);
  s->tac = tac;
  s->stage = PRESEC_UE_NAS_STARTED;
}

int presec_ue_nas_m0_keys(presec_ue_nas_t *s, const uint8_t *sk, const uint8_t *nonce)
{
  int rc;
  if (s->stage != PRESEC_UE_NAS_STARTED)
    return -1;
  if (sk) {
    memcpy(s->sk_ue, sk, PRESEC_ECDH_SK_LEN);
    rc = presec_ecdh_pub_from_priv(s->sk_ue, s->pk_ue);
  } else {
    rc = presec_ecdh_keygen(s->sk_ue, s->pk_ue);
  }
  if (rc == 0) {
    if (nonce)
      memcpy(s->nonce_ue, nonce, PRESEC_NONCE_LEN);
    else
      rc = presec_random(s->nonce_ue, PRESEC_NONCE_LEN);
  }
  if (rc != 0) {
    presec_ue_nas_fail(s);
    return -1;
  }
  s->stage = PRESEC_UE_NAS_M0_KEYS;
  return 0;
}

int presec_ue_nas_m0_sent(presec_ue_nas_t *s, const uint8_t *m0, size_t m0_len)
{
  if (s->stage != PRESEC_UE_NAS_M0_KEYS || presec_th_next(m0, m0_len, s->th0, s->th) != 0)
    return -1;
  presec_evidence_value("TH1", s->th, PRESEC_HASH_LEN);
  memcpy(s->th1, s->th, PRESEC_HASH_LEN);
  s->stage = PRESEC_UE_NAS_M0_SENT;
  return 0;
}

int presec_ue_nas_authreq(presec_ue_nas_t *s,
                          const uint8_t *m1,
                          size_t m1_len,
                          const uint8_t pk_amf[PRESEC_ECDH_PK_LEN],
                          const uint8_t nonce_amf[PRESEC_NONCE_LEN],
                          const uint8_t sig[PRESEC_SIG_LEN],
                          const char **why)
{
  uint8_t th2[PRESEC_HASH_LEN], dh[PRESEC_KEY_LEN];
  int ok;
  if (s->stage != PRESEC_UE_NAS_M0_SENT) {
    *why = "unexpected Authentication Request (no presec Registration Request pending)";
    return -1;
  }
  if (presec_th_next(m1, m1_len, s->th, th2) != 0) {
    *why = "crypto failure";
    return -1;
  }
  presec_evidence_value("TH2", th2, PRESEC_HASH_LEN);
  if (presec_authreq_verify(s->pk_amf_sig, s->pk_ue, s->nonce_ue, pk_amf, nonce_amf, th2, sig) != 1) {
    *why = "Sig_AMF_NAS invalid";
    return -1;
  }
  memcpy(s->pk_amf, pk_amf, PRESEC_ECDH_PK_LEN);
  memcpy(s->nonce_amf, nonce_amf, PRESEC_NONCE_LEN);
  ok = presec_ecdh(s->sk_ue, s->pk_amf, dh) == 0
       && presec_kprenas(dh, s->th, s->pk_ue, s->nonce_ue, s->pk_amf, s->nonce_amf, s->kprenas) == 0;
  presec_cleanse(dh, sizeof(dh));
  presec_cleanse(s->sk_ue, sizeof(s->sk_ue)); /* single use (4.11) */
  if (!ok) {
    *why = "crypto failure (DH_NAS / KpreNAS)";
    return -2; /* the ephemeral key is erased: this registration attempt cannot continue */
  }
  memcpy(s->th, th2, PRESEC_HASH_LEN);
  memcpy(s->th2, th2, PRESEC_HASH_LEN);
  s->stage = PRESEC_UE_NAS_AUTH_OK;
  return 0;
}

int presec_ue_nas_authresp(presec_ue_nas_t *s, const uint8_t *m2, size_t m2_len, uint8_t tag[PRESEC_TAG_LEN])
{
  uint8_t th3[PRESEC_HASH_LEN];
  if (s->stage != PRESEC_UE_NAS_AUTH_OK || presec_th_next(m2, m2_len, s->th, th3) != 0)
    return -1;
  presec_evidence_value("TH3", th3, PRESEC_HASH_LEN);
  if (presec_authresp_tag(s->kprenas, th3, tag) != 0)
    return -1;
  memcpy(s->th, th3, PRESEC_HASH_LEN);
  s->stage = PRESEC_UE_NAS_M2_SENT;
  return 0;
}

static int nas_next(presec_ue_nas_t *s, presec_ue_nas_stage_t expect, const uint8_t *m, size_t m_len)
{
  uint8_t th[PRESEC_HASH_LEN];
  if (s->stage != expect || presec_th_next(m, m_len, s->th, th) != 0)
    return -1;
  presec_evidence_value(expect == PRESEC_UE_NAS_M2_SENT ? "TH4" : expect == PRESEC_UE_NAS_M3 ? "TH5" : "TH6", th,
                        PRESEC_HASH_LEN);
  memcpy(s->th, th, PRESEC_HASH_LEN);
  s->stage = (presec_ue_nas_stage_t)(expect + 1);
  return 0;
}

int presec_ue_nas_smc(presec_ue_nas_t *s, const uint8_t *m3, size_t m3_len)
{
  return nas_next(s, PRESEC_UE_NAS_M2_SENT, m3, m3_len);
}

int presec_ue_nas_smc_complete(presec_ue_nas_t *s, const uint8_t *m4, size_t m4_len)
{
  return nas_next(s, PRESEC_UE_NAS_M3, m4, m4_len);
}

int presec_ue_nas_reg_accept(presec_ue_nas_t *s, const uint8_t *m5, size_t m5_len, const uint8_t kseaf[PRESEC_KEY_LEN])
{
  uint8_t binding[PRESEC_KEY_LEN];
  int ok;
  if (nas_next(s, PRESEC_UE_NAS_M4, m5, m5_len) != 0)
    return -1;
  ok = presec_aka_binding(kseaf, s->tac, binding) == 0 && presec_ck_nas0(s->kprenas, binding, s->th, s->ck_nas0) == 0
       && presec_fingerprint(s->ck_nas0, s->ck_fp) == 0;
  presec_cleanse(binding, sizeof(binding));
  presec_cleanse(s->kprenas, sizeof(s->kprenas)); /* 4.14: erase KpreNAS */
  if (!ok) {
    presec_ue_nas_fail(s);
    return -1;
  }
  return 0; /* stage DONE (set by nas_next) */
}

/* ---------------- D10 pre-security rejects ---------------- */

static int has_kprenas(const presec_ue_nas_t *s)
{
  return s->stage >= PRESEC_UE_NAS_AUTH_OK && s->stage <= PRESEC_UE_NAS_M4;
}

size_t presec_ue_nas_dl_reject_len(const presec_ue_nas_t *s)
{
  if (s->stage == PRESEC_UE_NAS_M0_SENT)
    return PRESEC_SIG_LEN;
  if (has_kprenas(s))
    return PRESEC_TAG_LEN;
  return 0;
}

int presec_ue_nas_verify_dl_reject(const presec_ue_nas_t *s, const uint8_t *r, size_t r_len, const uint8_t *val,
                                   size_t val_len, const char **why)
{
  uint8_t tag[PRESEC_TAG_LEN];
  int ok;
  const size_t want = presec_ue_nas_dl_reject_len(s);
  if (want == 0) {
    *why = "no presec context to verify a reject (FAILED or out of sequence)";
    return 0;
  }
  if (!val || val_len != want) {
    *why = want == PRESEC_SIG_LEN ? "missing Sig_Rej_DL" : "missing Tag_Rej_DL";
    return 0;
  }
  if (want == PRESEC_SIG_LEN) {
    ok = presec_nas_reject_verify(s->pk_amf_sig, s->th1, r, r_len, val) == 1;
    if (!ok)
      *why = "Sig_Rej_DL invalid";
    return ok;
  }
  if (presec_nas_reject_mac(s->kprenas, 0, s->th2, r, r_len, tag) != 0) {
    *why = "crypto failure";
    return 0;
  }
  ok = presec_ct_equal(tag, val, PRESEC_TAG_LEN);
  presec_cleanse(tag, sizeof(tag));
  if (!ok)
    *why = "Tag_Rej_DL invalid";
  return ok;
}

int presec_ue_nas_ul_reject_tag(const presec_ue_nas_t *s, const uint8_t *r, size_t r_len, uint8_t tag[PRESEC_TAG_LEN])
{
  if (!has_kprenas(s))
    return -1;
  return presec_nas_reject_mac(s->kprenas, 1, s->th2, r, r_len, tag);
}

int presec_ue_rrc_reject_check(const presec_ue_gnb_entry_t *gnb,
                               uint16_t rnti,
                               uint64_t ue_rrc_id,
                               const uint8_t *r,
                               size_t r_len,
                               const uint8_t *ext,
                               size_t ext_len,
                               const char **why)
{
  presec_rrc_fields_t f;
  if (!gnb) {
    *why = "no verified cell";
    return 0;
  }
  if (!ext || ext_len == 0) {
    *why = "no Sig_RRCRej";
    return 0;
  }
  if (presec_rrc_tlv_parse(ext, ext_len, &f) != 0 || !f.sig || f.pk || f.nonce || f.tag) {
    *why = "malformed RRCReject extension";
    return 0;
  }
  if (presec_rrc_reject_verify(gnb->pk_sig, rnti, ue_rrc_id, r, r_len, f.sig) != 1) {
    *why = "Sig_RRCRej invalid";
    return 0;
  }
  return 1;
}

int presec_ue_rrc_release_check(const presec_ue_gnb_entry_t *gnb,
                                const uint8_t *kpreas,
                                uint16_t rnti,
                                uint64_t ue_rrc_id,
                                const uint8_t *r,
                                size_t r_len,
                                const uint8_t *ext,
                                size_t ext_len,
                                const char **why)
{
  presec_rrc_fields_t f;
  uint8_t tag[PRESEC_TAG_LEN];
  int ok;
  if (!ext || ext_len == 0) {
    *why = "no Tag_RRCRel / Sig_RRCRel";
    return 0;
  }
  if (presec_rrc_tlv_parse(ext, ext_len, &f) != 0 || f.pk || f.nonce || (!f.sig == !f.tag)) {
    *why = "malformed RRCRelease extension";
    return 0;
  }
  if (f.sig) {
    if (!gnb || presec_rrc_release_verify(gnb->pk_sig, rnti, ue_rrc_id, r, r_len, f.sig) != 1) {
      *why = "Sig_RRCRel invalid";
      return 0;
    }
    return 1;
  }
  if (!kpreas) {
    *why = "Tag_RRCRel but no KpreAS";
    return 0;
  }
  if (presec_rrc_release_mac(kpreas, rnti, ue_rrc_id, r, r_len, tag) != 0) {
    *why = "crypto failure";
    return 0;
  }
  ok = presec_ct_equal(tag, f.tag, PRESEC_TAG_LEN);
  presec_cleanse(tag, sizeof(tag));
  if (!ok)
    *why = "Tag_RRCRel invalid";
  return ok;
}

/* ---------------- T9 test hooks ---------------- */
unsigned presec_ue_test_hooks_parse(const char *list, const char **bad)
{
  static const struct {
    const char *name;
    unsigned bit;
  } hooks[] = {
      {"corrupt_rrc_complete_tag", PRESEC_TH_CORRUPT_RRC_COMPLETE_TAG},
      {"th0_wrong_rnti", PRESEC_TH_TH0_WRONG_RNTI},
      {"corrupt_authresp_tag", PRESEC_TH_CORRUPT_AUTHRESP_TAG},
      {"auth_failure", PRESEC_TH_AUTH_FAILURE},
      {"smc_reject", PRESEC_TH_SMC_REJECT},
      {"rrcsetup_twice", PRESEC_TH_RRCSETUP_TWICE},
  };
  unsigned bits = 0;
  const char *p = list;
  *bad = NULL;
  while (p && *p) {
    const char *e = strchr(p, ',');
    size_t n = e ? (size_t)(e - p) : strlen(p);
    size_t i;
    int found = 0;
    for (i = 0; i < sizeof(hooks) / sizeof(hooks[0]); i++)
      if (strlen(hooks[i].name) == n && strncmp(hooks[i].name, p, n) == 0) {
        bits |= hooks[i].bit;
        found = 1;
      }
    if (!found && n > 0) {
      *bad = p;
      return 0;
    }
    p = e ? e + 1 : NULL;
  }
  return bits;
}

int presec_ue_crypto_warmup(void)
{
  uint8_t sk[PRESEC_ECDH_SK_LEN], pk[PRESEC_ECDH_PK_LEN], sk2[PRESEC_ECDH_SK_LEN], pk2[PRESEC_ECDH_PK_LEN];
  uint8_t key[PRESEC_KEY_LEN], seed[PRESEC_SIG_SK_LEN], pk_sig[PRESEC_SIG_PK_LEN], sig[PRESEC_SIG_LEN];
  uint8_t h[PRESEC_HASH_LEN], tag[PRESEC_TAG_LEN];
  static const uint8_t msg[] = "presec warm-up";
  int ok = presec_ecdh_keygen(sk, pk) == 0 && presec_ecdh_keygen(sk2, pk2) == 0 && presec_ecdh(sk, pk2, key) == 0
           && presec_random(seed, sizeof(seed)) == 0 && presec_sign_pub_from_priv(seed, pk_sig) == 0
           && presec_sign(seed, msg, sizeof(msg), sig) == 0 && presec_verify(pk_sig, msg, sizeof(msg), sig) == 1
           && presec_hash(msg, sizeof(msg), h) == 0 && presec_kdf(key, sizeof(key), msg, sizeof(msg), h) == 0
           && presec_mac(key, msg, sizeof(msg), tag) == 0;
  presec_cleanse(sk, sizeof(sk));
  presec_cleanse(sk2, sizeof(sk2));
  presec_cleanse(key, sizeof(key));
  presec_cleanse(seed, sizeof(seed));
  return ok ? 0 : -1;
}
