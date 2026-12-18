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


  /* ---------------- NAS (4.7, 4.11, 4.13, 4.14) ---------------- */
  {
    presec_ue_nas_t ns;
    uint8_t tag2[PRESEC_TAG_LEN];
    const size_t m1_len = sizeof(PV_m1); /* M1_full minus the 0x7F IE */

    presec_ue_nas_start(&ns, PV_th0, PV_TAC, PV_pk_amf_sig);
    CHECK("nas: AuthReq before M0 rejected",
          presec_ue_nas_authreq(&ns, PV_m1_full, m1_len, PV_pk_amf_eph_nas, PV_nonce_amf_nas, PV_sig_amf_nas, &why)
              != 0);
    CHECK("nas: m0 keys", presec_ue_nas_m0_keys(&ns, PV_sk_ue_eph_nas, PV_nonce_ue_nas) == 0);
    CHECK("nas: pk_ue_eph_nas == vector", memcmp(ns.pk_ue, PV_pk_ue_eph_nas, 32) == 0);
    CHECK("nas: TH1 from M0 == vector", presec_ue_nas_m0_sent(&ns, PV_m0, sizeof(PV_m0)) == 0 && memcmp(ns.th, PV_th1, 32) == 0);

    /* negative AuthReq cases on a copy of the state */
    {
      presec_ue_nas_t c = ns;
      uint8_t sigbad[64];
      memcpy(sigbad, PV_sig_amf_nas, 64);
      sigbad[10] ^= 1;
      CHECK("nas: AuthReq bad signature rejected",
            presec_ue_nas_authreq(&c, PV_m1_full, m1_len, PV_pk_amf_eph_nas, PV_nonce_amf_nas, sigbad, &why) != 0);
      c = ns;
      memcpy(c.pk_amf_sig, PV_pk_gnb_sig, 32); /* key store holds another key */
      CHECK("nas: AuthReq signed by gNB key rejected",
            presec_ue_nas_authreq(&c, PV_m1_full, m1_len, PV_pk_amf_eph_nas, PV_nonce_amf_nas, PV_sig_amf_nas, &why)
                != 0);
      c = ns;
      memcpy(nas, PV_m1_full, m1_len);
      nas[8] ^= 1; /* tampered RAND */
      CHECK("nas: AuthReq tampered M1 rejected",
            presec_ue_nas_authreq(&c, nas, m1_len, PV_pk_amf_eph_nas, PV_nonce_amf_nas, PV_sig_amf_nas, &why) != 0);
      c = ns;
      CHECK("nas: AuthReq other AMF eph key rejected",
            presec_ue_nas_authreq(&c, PV_m1_full, m1_len, PV_pk_ue_eph_nas, PV_nonce_amf_nas, PV_sig_amf_nas, &why)
                != 0);
      /* a rejected request leaves the state unchanged: the genuine one is still accepted afterwards */
      c = ns;
      CHECK("nas: forged AuthReq -> -1 (ignored)",
            presec_ue_nas_authreq(&c, PV_m1_full, m1_len, PV_pk_amf_eph_nas, PV_nonce_amf_nas, sigbad, &why) == -1);
      CHECK("nas: state unchanged after the forged AuthReq", memcmp(&c, &ns, sizeof(c)) == 0);
      CHECK("nas: genuine AuthReq accepted after the forged one",
            presec_ue_nas_authreq(&c, PV_m1_full, m1_len, PV_pk_amf_eph_nas, PV_nonce_amf_nas, PV_sig_amf_nas, &why)
                == 0 && memcmp(c.kprenas, PV_kprenas, 32) == 0);
      presec_cleanse(&c, sizeof(c));
    }

    CHECK("nas: AuthReq valid",
          presec_ue_nas_authreq(&ns, PV_m1_full, m1_len, PV_pk_amf_eph_nas, PV_nonce_amf_nas, PV_sig_amf_nas, &why)
              == 0);
    CHECK("nas: TH2 == vector", memcmp(ns.th, PV_th2, 32) == 0);
    CHECK("nas: KpreNAS == vector", memcmp(ns.kprenas, PV_kprenas, 32) == 0);
    {
      static const uint8_t zero[32];
      CHECK("nas: sk_ue_eph_nas erased", memcmp(ns.sk_ue, zero, 32) == 0);
    }
    CHECK("nas: AuthReq replay rejected (stage) -> -1 (ignored)",
          presec_ue_nas_authreq(&ns, PV_m1_full, m1_len, PV_pk_amf_eph_nas, PV_nonce_amf_nas, PV_sig_amf_nas, &why)
              == -1);
    CHECK("nas: replay leaves stage and TH2 unchanged", ns.stage == PRESEC_UE_NAS_AUTH_OK && memcmp(ns.th, PV_th2, 32) == 0);
    CHECK("nas: AuthTag_UE_2 == vector",
          presec_ue_nas_authresp(&ns, PV_m2, sizeof(PV_m2), tag2) == 0 && memcmp(tag2, PV_auth_tag_ue_2, 16) == 0
              && memcmp(ns.th, PV_th3, 32) == 0);
    CHECK("nas: Registration Accept before SMC rejected", presec_ue_nas_reg_accept(&ns, PV_m5, sizeof(PV_m5), PV_kseaf) != 0);
    CHECK("nas: TH4 == vector", presec_ue_nas_smc(&ns, PV_m3, sizeof(PV_m3)) == 0 && memcmp(ns.th, PV_th4, 32) == 0);
    CHECK("nas: TH5 == vector", presec_ue_nas_smc_complete(&ns, PV_m4, sizeof(PV_m4)) == 0 && memcmp(ns.th, PV_th5, 32) == 0);
    CHECK("nas: TH6 + CK_NAS_0 == vector",
          presec_ue_nas_reg_accept(&ns, PV_m5, sizeof(PV_m5), PV_kseaf) == 0 && memcmp(ns.th, PV_th6, 32) == 0
              && memcmp(ns.ck_nas0, PV_ck_nas_0, 32) == 0 && ns.stage == PRESEC_UE_NAS_DONE);
    CHECK("nas: CK_NAS_0 fingerprint == vector", strcmp(ns.ck_fp, PV_ck_nas_0_fp) == 0);
    {
      static const uint8_t zero[32];
      CHECK("nas: KpreNAS erased after CK_NAS_0", memcmp(ns.kprenas, zero, 32) == 0);
    }
    presec_ue_nas_erase(&ns);
    CHECK("nas: erase -> OFF", ns.stage == PRESEC_UE_NAS_OFF);

    /* D10 pre-security rejects */
    {
      presec_ue_nas_t r;
      uint8_t t16[16], bad[64];
      presec_ue_nas_start(&r, PV_th0, PV_TAC, PV_pk_amf_sig);
      presec_ue_nas_m0_keys(&r, PV_sk_ue_eph_nas, PV_nonce_ue_nas);
      presec_ue_nas_m0_sent(&r, PV_m0, sizeof(PV_m0));
      CHECK("rej: before AuthReq expects a 64 B signature", presec_ue_nas_dl_reject_len(&r) == 64);
      CHECK("rej: RegReject Sig_Rej_DL (TH1) accepted",
            presec_ue_nas_verify_dl_reject(&r, PV_rej_reg_r, sizeof(PV_rej_reg_r), PV_sig_rej_reg_dl, 64, &why) == 1);
      CHECK("rej: unsigned RegReject ignored",
            presec_ue_nas_verify_dl_reject(&r, PV_rej_reg_r, sizeof(PV_rej_reg_r), NULL, 0, &why) == 0);
      memcpy(bad, PV_sig_rej_reg_dl, 64);
      bad[5] ^= 1;
      CHECK("rej: bad Sig_Rej_DL ignored",
            presec_ue_nas_verify_dl_reject(&r, PV_rej_reg_r, sizeof(PV_rej_reg_r), bad, 64, &why) == 0);
      CHECK("rej: no UL tag before KpreNAS", presec_ue_nas_ul_reject_tag(&r, PV_rej_smr_r, sizeof(PV_rej_smr_r), t16) != 0);
      presec_ue_nas_authreq(&r, PV_m1_full, sizeof(PV_m1), PV_pk_amf_eph_nas, PV_nonce_amf_nas, PV_sig_amf_nas, &why);
      CHECK("rej: with KpreNAS expects a 16 B tag", presec_ue_nas_dl_reject_len(&r) == 16);
      CHECK("rej: AuthReject Tag_Rej_DL (TH2) accepted",
            presec_ue_nas_verify_dl_reject(&r, PV_rej_auth_r, sizeof(PV_rej_auth_r), PV_tag_rej_auth_dl, 16, &why) == 1);
      CHECK("rej: old-session signature not accepted any more",
            presec_ue_nas_verify_dl_reject(&r, PV_rej_reg_r, sizeof(PV_rej_reg_r), PV_sig_rej_reg_dl, 64, &why) == 0);
      CHECK("rej: AuthFailure Tag_Rej_UL == vector",
            presec_ue_nas_ul_reject_tag(&r, PV_rej_authfail_r, sizeof(PV_rej_authfail_r), t16) == 0
                && memcmp(t16, PV_tag_rej_authfail_ul, 16) == 0);
      presec_ue_nas_authresp(&r, PV_m2, sizeof(PV_m2), t16);
      presec_ue_nas_smc(&r, PV_m3, sizeof(PV_m3));
      CHECK("rej: SMR Tag_Rej_UL (still TH2) == vector",
            presec_ue_nas_ul_reject_tag(&r, PV_rej_smr_r, sizeof(PV_rej_smr_r), t16) == 0
                && memcmp(t16, PV_tag_rej_smr_ul, 16) == 0);
      presec_ue_nas_fail(&r);
      CHECK("rej: FAILED -> every reject ignored",
            presec_ue_nas_dl_reject_len(&r) == 0
                && presec_ue_nas_verify_dl_reject(&r, PV_rej_auth_r, sizeof(PV_rej_auth_r), PV_tag_rej_auth_dl, 16, &why) == 0);
      presec_ue_nas_erase(&r);

      /* RRC */
      CHECK("rej: RRCReject Sig_RRCRej accepted",
            presec_ue_rrc_reject_check(gnb, (uint16_t)PV_RNTI, PV_UE_RRC_ID, PV_rrc_reject_r, sizeof(PV_rrc_reject_r),
                                       PV_ext_rrc_reject, sizeof(PV_ext_rrc_reject), &why) == 1);
      CHECK("rej: RRCReject for another UE_RRC_ID ignored",
            presec_ue_rrc_reject_check(gnb, (uint16_t)PV_RNTI, PV_UE_RRC_ID ^ 2, PV_rrc_reject_r, sizeof(PV_rrc_reject_r),
                                       PV_ext_rrc_reject, sizeof(PV_ext_rrc_reject), &why) == 0);
      CHECK("rej: unsigned RRCReject ignored",
            presec_ue_rrc_reject_check(gnb, (uint16_t)PV_RNTI, PV_UE_RRC_ID, PV_rrc_reject_r, sizeof(PV_rrc_reject_r), NULL,
                                       0, &why) == 0);
      CHECK("rej: RRCRelease Tag_RRCRel (KpreAS) accepted",
            presec_ue_rrc_release_check(gnb, PV_kpreas, (uint16_t)PV_RNTI, PV_UE_RRC_ID, PV_rrc_release_r,
                                        sizeof(PV_rrc_release_r), PV_ext_rrc_release_tag, sizeof(PV_ext_rrc_release_tag),
                                        &why) == 1);
      CHECK("rej: RRCRelease Sig_RRCRel accepted without KpreAS",
            presec_ue_rrc_release_check(gnb, NULL, (uint16_t)PV_RNTI, PV_UE_RRC_ID, PV_rrc_release_r,
                                        sizeof(PV_rrc_release_r), PV_ext_rrc_release_sig, sizeof(PV_ext_rrc_release_sig),
                                        &why) == 1);
      CHECK("rej: RRCRelease tag without KpreAS ignored",
            presec_ue_rrc_release_check(gnb, NULL, (uint16_t)PV_RNTI, PV_UE_RRC_ID, PV_rrc_release_r,
                                        sizeof(PV_rrc_release_r), PV_ext_rrc_release_tag, sizeof(PV_ext_rrc_release_tag),
                                        &why) == 0);
      CHECK("rej: RRCRelease signed as RRCReject ignored",
            presec_ue_rrc_release_check(gnb, PV_kpreas, (uint16_t)PV_RNTI, PV_UE_RRC_ID, PV_rrc_reject_r,
                                        sizeof(PV_rrc_reject_r), PV_ext_rrc_reject, sizeof(PV_ext_rrc_reject), &why) == 0);
      CHECK("rej: unprotected RRCRelease ignored",
            presec_ue_rrc_release_check(gnb, PV_kpreas, (uint16_t)PV_RNTI, PV_UE_RRC_ID, PV_rrc_release_r,
                                        sizeof(PV_rrc_release_r), NULL, 0, &why) == 0);
    }

    /* fail closed: after a failure every presec step is refused until the next start() */
    presec_ue_nas_start(&ns, PV_th0, PV_TAC, PV_pk_amf_sig);
    presec_ue_nas_m0_keys(&ns, PV_sk_ue_eph_nas, PV_nonce_ue_nas);
    presec_ue_nas_m0_sent(&ns, PV_m0, sizeof(PV_m0));
    presec_ue_nas_fail(&ns);
    CHECK("nas: after fail, valid AuthReq still refused (no fallback)",
          ns.stage == PRESEC_UE_NAS_FAILED
              && presec_ue_nas_authreq(&ns, PV_m1_full, m1_len, PV_pk_amf_eph_nas, PV_nonce_amf_nas, PV_sig_amf_nas, &why) != 0
              && ns.stage == PRESEC_UE_NAS_FAILED);
    CHECK("nas: after fail, SMC refused", presec_ue_nas_smc(&ns, PV_m3, sizeof(PV_m3)) != 0);
    presec_ue_nas_start(&ns, PV_th0, PV_TAC, PV_pk_amf_sig);
    CHECK("nas: start() after fail resets", ns.stage == PRESEC_UE_NAS_STARTED);
    presec_ue_nas_erase(&ns);

    /* random keys path */
    presec_ue_nas_start(&ns, PV_th0, PV_TAC, PV_pk_amf_sig);
    CHECK("nas: random keys", presec_ue_nas_m0_keys(&ns, NULL, NULL) == 0 && memcmp(ns.pk_ue, PV_pk_ue_eph_nas, 32) != 0);
    presec_ue_nas_erase(&ns);
  }

  /* T9 test hook parser */
  {
    const char *bad = NULL;
    CHECK("hooks: empty -> 0", presec_ue_test_hooks_parse("", &bad) == 0 && !bad);
    CHECK("hooks: NULL -> 0", presec_ue_test_hooks_parse(NULL, &bad) == 0 && !bad);
    CHECK("hooks: list", presec_ue_test_hooks_parse("th0_wrong_rnti,smc_reject", &bad)
                             == (PRESEC_TH_TH0_WRONG_RNTI | PRESEC_TH_SMC_REJECT) && !bad);
    CHECK("hooks: rrcsetup_twice", presec_ue_test_hooks_parse("rrcsetup_twice", &bad) == PRESEC_TH_RRCSETUP_TWICE && !bad);
    CHECK("hooks: unknown name refused", presec_ue_test_hooks_parse("th0_wrong_rnti,typo", &bad) == 0 && bad);
  }

  CHECK("crypto warm-up runs every primitive", presec_ue_crypto_warmup() == 0);
  CHECK("crypto warm-up repeatable", presec_ue_crypto_warmup() == 0);

  printf("%d/%d checks passed\n", checks - failures, checks);
  (void)why;
  return failures == 0 ? 0 : 1;
}
