/*
 * presec_ue_core_test.c - the UE-side RRC logic reproduces the shared vectors
 * (the same vectors the gNB side is tested against). Exit code 0 = pass.
 */
#include <stdio.h>
#include <string.h>

#include "presec_ue_core.h"
#include "presec_vectors.h"

static int failures, checks;

#define CHECK(name, cond)                \
  do {                                   \
    checks++;                            \
    if (cond) {                          \
      printf("ok   %s\n", name);         \
    } else {                             \
      printf("FAIL %s\n", name);         \
      failures++;                        \
    }                                    \
  } while (0)

int main(void)
{
  presec_ue_gnb_entry_t store[2];
  const presec_ue_gnb_entry_t *gnb;
  presec_cell_t cell;
  presec_ue_rrc_keys_t keys;
  const char *why = "";
  uint8_t ext[PRESEC_RRC_TLV_MAX_LEN], bad[PRESEC_RRC_TLV_MAX_LEN], rv[5], nas[512];
  size_t n;
  uint64_t id;

  /* key store: one unrelated entry, then the vector cell */
  memset(store, 0, sizeof(store));
  memcpy(store[0].pk_sig, PV_pk_amf_sig, 32);
  memcpy(store[0].cell.plmn, PV_plmn, 3);
  store[0].cell.tac = 2;
  store[0].cell.nci = PV_NCI;
  store[0].cell.gnb_id = PV_GNB_ID;
  store[0].gnb_id_len = 22;
  memcpy(store[1].pk_sig, PV_pk_gnb_sig, 32);
  memcpy(store[1].cell.plmn, PV_plmn, 3);
  store[1].cell.tac = PV_TAC;
  store[1].cell.nci = PV_NCI;
  store[1].cell.gnb_id = PV_GNB_ID;
  store[1].gnb_id_len = 22;

  gnb = presec_ue_find_gnb(store, 2, PV_plmn, PV_TAC, PV_NCI, &cell);
  CHECK("find_gnb picks matching cell", gnb == &store[1] && cell.gnb_id == PV_GNB_ID);
  CHECK("find_gnb unknown NCI -> none", presec_ue_find_gnb(store, 2, PV_plmn, PV_TAC, PV_NCI + 1, &cell) == NULL);

  /* 4.2 SIB1 */
  CHECK("sib1 valid", presec_ue_sib1_check(gnb, PV_ext_sib1, sizeof(PV_ext_sib1), &why) == 1);
  CHECK("sib1 missing ext rejected", presec_ue_sib1_check(gnb, NULL, 0, &why) == 0);
  CHECK("sib1 wrong pk rejected", presec_ue_sib1_check(&store[0], PV_ext_sib1, sizeof(PV_ext_sib1), &why) == 0);
  memcpy(bad, PV_ext_sib1, sizeof(PV_ext_sib1));
  bad[20] ^= 1;
  CHECK("sib1 corrupted sig rejected", presec_ue_sib1_check(gnb, bad, sizeof(PV_ext_sib1), &why) == 0);

  /* 4.5 RRCSetup -> KpreAS, TH0 */
  CHECK("rrcsetup accepted",
        presec_ue_rrcsetup(gnb, (uint16_t)PV_RNTI, PV_UE_RRC_ID, PV_ext_rrcsetup, sizeof(PV_ext_rrcsetup),
                           PV_sk_ue_eph_rrc, PV_nonce_ue_rrc, &keys, &why)
            == 0);
  CHECK("pk_ue_eph_rrc", memcmp(keys.pk_ue_eph, PV_pk_ue_eph_rrc, 32) == 0);
  CHECK("kpreas == gNB vector", memcmp(keys.kpreas, PV_kpreas, 32) == 0);
  CHECK("th0 == gNB vector", memcmp(keys.th0, PV_th0, 32) == 0);
  CHECK("rrcsetup wrong RNTI rejected",
        presec_ue_rrcsetup(gnb, (uint16_t)(PV_RNTI ^ 1), PV_UE_RRC_ID, PV_ext_rrcsetup, sizeof(PV_ext_rrcsetup),
                           PV_sk_ue_eph_rrc, PV_nonce_ue_rrc, &keys, &why)
            != 0);
  CHECK("rrcsetup without ext rejected",
        presec_ue_rrcsetup(gnb, (uint16_t)PV_RNTI, PV_UE_RRC_ID, NULL, 0, PV_sk_ue_eph_rrc, PV_nonce_ue_rrc, &keys,
                           &why)
            != 0);
  /* restore good keys */
  presec_ue_rrcsetup(gnb, (uint16_t)PV_RNTI, PV_UE_RRC_ID, PV_ext_rrcsetup, sizeof(PV_ext_rrcsetup),
                     PV_sk_ue_eph_rrc, PV_nonce_ue_rrc, &keys, &why);

  /* 4.5 RRCSetupComplete extension */
  n = presec_ue_rrc_complete_ext(&keys, (uint16_t)PV_RNTI, PV_UE_RRC_ID, PV_plmn, PV_m0, sizeof(PV_m0), ext,
                                 sizeof(ext));
  CHECK("rrcsetup_complete ext == gNB vector",
        n == sizeof(PV_ext_rrcsetup_complete) && memcmp(ext, PV_ext_rrcsetup_complete, n) == 0);

  /* 4.10 DL / UL */
  CHECK("dl info valid", presec_ue_dl_info_check(keys.kpreas, (uint16_t)PV_RNTI, PV_UE_RRC_ID, PV_m1_full,
                                                 sizeof(PV_m1_full), PV_ext_dl_info, sizeof(PV_ext_dl_info), &why)
                             == 1);
  memcpy(nas, PV_m1_full, sizeof(PV_m1_full));
  nas[5] ^= 1;
  CHECK("dl info tampered NAS rejected",
        presec_ue_dl_info_check(keys.kpreas, (uint16_t)PV_RNTI, PV_UE_RRC_ID, nas, sizeof(PV_m1_full),
                                PV_ext_dl_info, sizeof(PV_ext_dl_info), &why)
            == 0);
  CHECK("dl info missing tag rejected", presec_ue_dl_info_check(keys.kpreas, (uint16_t)PV_RNTI, PV_UE_RRC_ID,
                                                                PV_m1_full, sizeof(PV_m1_full), NULL, 0, &why)
                                            == 0);
  n = presec_ue_ul_info_ext(keys.kpreas, (uint16_t)PV_RNTI, PV_UE_RRC_ID, PV_m2_full, sizeof(PV_m2_full), ext,
                            sizeof(ext));
  CHECK("ul info ext == gNB vector", n == sizeof(PV_ext_ul_info) && memcmp(ext, PV_ext_ul_info, n) == 0);

  /* UE_RRC_ID from the 5-byte BIT STRING (39 bits + 1 unused) */
  id = PV_UE_RRC_ID << 1;
  rv[0] = (uint8_t)(id >> 32);
  rv[1] = (uint8_t)(id >> 24);
  rv[2] = (uint8_t)(id >> 16);
  rv[3] = (uint8_t)(id >> 8);
  rv[4] = (uint8_t)id;
  CHECK("ue_rrc_id from bits", presec_ue_rrc_id_from_bits(rv) == PV_UE_RRC_ID);

  printf("%d/%d checks passed\n", checks - failures, checks);
  (void)why;
  return failures == 0 ? 0 : 1;
}
