/*
 * presec_rrc_reencode_test.c - presec (V13) T7b / D10 cross-implementation check:
 * RRCReject / RRCRelease encoded and protected by the OCUDU gNB
 * (tests/unittests/asn1/asn1_rrc_presec_test.cpp) are decoded by OAI's asn1c, re-encoded
 * without the lateNonCriticalExtension (R) and verified. Exit code 0 = pass.
 */
#include <stdio.h>
#include <string.h>

#include "NR_DL-CCCH-Message.h"
#include "NR_DL-DCCH-Message.h"
#include "presec_ue_core.h"
#include "presec_vectors.h"

static int failures, checks;

#define CHECK(name, cond)          \
  do {                             \
    checks++;                      \
    if (cond) {                    \
      printf("ok   %s\n", name);   \
    } else {                       \
      printf("FAIL %s\n", name);   \
      failures++;                  \
    }                              \
  } while (0)

/* produced by OCUDU asn1_rrc_presec_test (RNTI/UE_RRC_ID/keys = shared vectors) */
static const char *reject_full =
    "0d286060081ac7d0529a53efb2acceaa25dcb9cf0391377098a6ffae35c3b682757dd58607ae4c7fd69300ad2ae639594c905dabc5c72b2561f85a7da127eaf34f9b45ea21c0";
static const char *reject_r = "0920";
static const char *release_full = "120c4c1000413db50bfa9d7004bb0235cc66622765ea40";
static const char *release_r = "120640";

static size_t unhex(const char *h, uint8_t *out, size_t cap)
{
  size_t n = strlen(h) / 2;
  if (n > cap)
    return 0;
  for (size_t i = 0; i < n; i++) {
    unsigned v;
    sscanf(h + 2 * i, "%2x", &v);
    out[i] = (uint8_t)v;
  }
  return n;
}

static int reencode(const asn_TYPE_descriptor_t *td, void *msg, OCTET_STRING_t **slot, uint8_t *buf, size_t cap,
                    const uint8_t **ext, size_t *ext_len)
{
  OCTET_STRING_t *e = *slot;
  *ext = e ? e->buf : NULL;
  *ext_len = e ? e->size : 0;
  *slot = NULL;
  asn_enc_rval_t r = uper_encode_to_buffer(td, NULL, msg, buf, cap);
  *slot = e;
  return r.encoded < 0 ? -1 : (int)((r.encoded + 7) / 8);
}

int main(void)
{
  uint8_t in[256], exp[64], r[256];
  const uint8_t *ext;
  size_t ext_len, n, nexp;
  int rl;
  const char *why = "";
  presec_ue_gnb_entry_t gnb;
  memset(&gnb, 0, sizeof(gnb));
  memcpy(gnb.pk_sig, PV_pk_gnb_sig, 32);

  /* RRCReject */
  NR_DL_CCCH_Message_t *ccch = NULL;
  n = unhex(reject_full, in, sizeof(in));
  asn_dec_rval_t d = uper_decode(NULL, &asn_DEF_NR_DL_CCCH_Message, (void **)&ccch, in, n, 0, 0);
  CHECK("RRCReject (OCUDU) decodes", d.code == RC_OK && ccch && ccch->message.present == NR_DL_CCCH_MessageType_PR_c1
                                         && ccch->message.choice.c1->present == NR_DL_CCCH_MessageType__c1_PR_rrcReject);
  if (d.code == RC_OK && ccch) {
    NR_RRCReject_IEs_t *ies = ccch->message.choice.c1->choice.rrcReject->criticalExtensions.choice.rrcReject;
    CHECK("RRCReject waitTime 10", ies->waitTime && *ies->waitTime == 10);
    rl = reencode(&asn_DEF_NR_DL_CCCH_Message, ccch, &ies->lateNonCriticalExtension, r, sizeof(r), &ext, &ext_len);
    nexp = unhex(reject_r, exp, sizeof(exp));
    CHECK("RRCReject R (asn1c re-encode) == OCUDU R", rl == (int)nexp && memcmp(r, exp, nexp) == 0);
    CHECK("RRCReject Sig_RRCRej verifies",
          presec_ue_rrc_reject_check(&gnb, (uint16_t)PV_RNTI, PV_UE_RRC_ID, r, rl, ext, ext_len, &why) == 1);
    CHECK("RRCReject for another UE ignored",
          presec_ue_rrc_reject_check(&gnb, (uint16_t)(PV_RNTI + 1), PV_UE_RRC_ID, r, rl, ext, ext_len, &why) == 0);
  }
  ASN_STRUCT_FREE(asn_DEF_NR_DL_CCCH_Message, ccch);

  /* RRCRelease */
  NR_DL_DCCH_Message_t *dcch = NULL;
  n = unhex(release_full, in, sizeof(in));
  d = uper_decode(NULL, &asn_DEF_NR_DL_DCCH_Message, (void **)&dcch, in, n, 0, 0);
  CHECK("RRCRelease (OCUDU) decodes", d.code == RC_OK && dcch && dcch->message.present == NR_DL_DCCH_MessageType_PR_c1
                                          && dcch->message.choice.c1->present == NR_DL_DCCH_MessageType__c1_PR_rrcRelease);
  if (d.code == RC_OK && dcch) {
    NR_RRCRelease_IEs_t *ies = dcch->message.choice.c1->choice.rrcRelease->criticalExtensions.choice.rrcRelease;
    rl = reencode(&asn_DEF_NR_DL_DCCH_Message, dcch, &ies->lateNonCriticalExtension, r, sizeof(r), &ext, &ext_len);
    nexp = unhex(release_r, exp, sizeof(exp));
    CHECK("RRCRelease R (asn1c re-encode) == OCUDU R", rl == (int)nexp && memcmp(r, exp, nexp) == 0);
    CHECK("RRCRelease Tag_RRCRel verifies",
          presec_ue_rrc_release_check(&gnb, PV_kpreas, (uint16_t)PV_RNTI, PV_UE_RRC_ID, r, rl, ext, ext_len, &why) == 1);
    CHECK("RRCRelease tag without KpreAS ignored",
          presec_ue_rrc_release_check(&gnb, NULL, (uint16_t)PV_RNTI, PV_UE_RRC_ID, r, rl, ext, ext_len, &why) == 0);
  }
  ASN_STRUCT_FREE(asn_DEF_NR_DL_DCCH_Message, dcch);

  printf("%d/%d checks passed\n", checks - failures, checks);
  return failures == 0 ? 0 : 1;
}
