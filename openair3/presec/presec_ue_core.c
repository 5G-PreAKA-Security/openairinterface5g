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

  if (presec_th_next(m0, m0_len, k->th0, th1) != 0
      || presec_rrc_complete_tag(k->kpreas, rnti, ue_rrc_id, plmn, m0, m0_len, k->pk_ue_eph, k->nonce_ue, th1, tag)
             != 0)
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
