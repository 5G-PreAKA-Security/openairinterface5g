/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/*
 * presec_nas_ies_test.c - presec (V13) NAS IEs in the OAI nrUE codec (T4).
 * The UE encoders must reproduce the shared vector messages byte for byte:
 *   M0 (Registration Request + 0x7C/0x7D/0x7E), M2_full (Authentication Response + 0x7F),
 * and without the presec fields the standard bytes. The Authentication Request scanner must
 * extract the AMF's presec IEs from M1_full and reject malformed variants. Exit code 0 = pass.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common/utils/LOG/log.h"
#include "NR_NAS_defs.h"
#include "PreSecIEs.h"
#include "presec_vectors.h"
#include "nr_nas_msg.h"
#include "openair3/UICC/usim_interface.h"

configmodule_interface_t *uniqCfg = NULL;

void exit_function(const char *file, const char *function, const int line, const char *s, const int assert)
{
  UNUSED(assert);
  printf("detected error at %s:%d:%s: %s\n", file, line, function, s);
  abort();
}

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

#define TLVE(n) (PRESEC_NAS_TLVE_HDR_LEN + (n))

/* the standard part of the vector M0: SUCI (null scheme) for IMSI 999 70 0000000000, UE sec cap f0f0f0f0 */
static void make_regreq(fgmm_nas_message_plain_t *p)
{
  memset(p, 0, sizeof(*p));
  p->header.ex_protocol_discriminator = FGS_MOBILITY_MANAGEMENT_MESSAGE;
  p->header.security_header_type = PLAIN_5GS_MSG;
  p->header.message_type = FGS_REGISTRATION_REQUEST;
  registration_request_msg *rr = &p->mm_msg.registration_request;
  rr->fgsregistrationtype = INITIAL_REGISTRATION;
  rr->naskeysetidentifier.tsc = 0;
  rr->naskeysetidentifier.naskeysetidentifier = 7;
  Suci5GSMobileIdentity_t *s = &rr->fgsmobileidentity.suci;
  s->typeofidentity = FGS_MOBILE_IDENTITY_SUCI;
  s->supiformat = 0;
  s->mccdigit1 = 9;
  s->mccdigit2 = 9;
  s->mccdigit3 = 9;
  s->mncdigit1 = 7;
  s->mncdigit2 = 0;
  s->mncdigit3 = 0xF;
  s->protectionschemeId = 0;
  s->homenetworkpki = 0;
  strcpy(s->schemeoutput, "0000000000");
  rr->presencemask = REGISTRATION_REQUEST_UE_SECURITY_CAPABILITY_PRESENT;
  rr->nruesecuritycapability.iei = 0x2E;
  rr->nruesecuritycapability.length = 4;
  rr->nruesecuritycapability.fg_EA = 0xf0;
  rr->nruesecuritycapability.fg_IA = 0xf0;
  rr->nruesecuritycapability.EEA = 0xf0;
  rr->nruesecuritycapability.EIA = 0xf0;
}

static void test_regreq(void)
{
  fgmm_nas_message_plain_t p;
  uint8_t out[512];
  const size_t std_len = sizeof(PV_m0) - TLVE(32) - TLVE(16) - TLVE(32);
  int n;

  make_regreq(&p);
  n = mm_msg_encode(&p, out, sizeof(out));
  CHECK("RegReq without presec == standard part of M0", n == (int)std_len && memcmp(out, PV_m0, std_len) == 0);

  registration_request_msg *rr = &p.mm_msg.registration_request;
  rr->presencemask |= REGISTRATION_REQUEST_PRESEC_UE_NAS_PUBLIC_KEY_PRESENT | REGISTRATION_REQUEST_PRESEC_UE_NAS_NONCE_PRESENT
                      | REGISTRATION_REQUEST_PRESEC_TH0_PRESENT;
  memcpy(rr->presec_ue_nas_public_key, PV_pk_ue_eph_nas, 32);
  memcpy(rr->presec_ue_nas_nonce, PV_nonce_ue_nas, 16);
  memcpy(rr->presec_th0, PV_th0, 32);
  n = mm_msg_encode(&p, out, sizeof(out));
  CHECK("RegReq with presec == vector M0 (7C, 7D, 7E last)", n == (int)sizeof(PV_m0) && memcmp(out, PV_m0, n) == 0);

  n = mm_msg_encode(&p, out, sizeof(PV_m0) - 1);
  CHECK("RegReq presec: too small buffer rejected", n < 0);
}

static void test_authresp(void)
{
  fgmm_nas_message_plain_t p;
  uint8_t out[128], res[16];
  int n;

  memset(&p, 0, sizeof(p));
  p.header.ex_protocol_discriminator = FGS_MOBILITY_MANAGEMENT_MESSAGE;
  p.header.security_header_type = PLAIN_5GS_MSG;
  p.header.message_type = FGS_AUTHENTICATION_RESPONSE;
  fgs_authentication_response_msg *a = &p.mm_msg.fgs_auth_response;
  memcpy(res, PV_m2 + 5, 16); /* 7e 00 57 2d 10 | RES* */
  a->authenticationresponseparameter.res.length = 16;
  a->authenticationresponseparameter.res.value = res;

  n = mm_msg_encode(&p, out, sizeof(out));
  CHECK("AuthResp without presec == vector M2", n == (int)sizeof(PV_m2) && memcmp(out, PV_m2, n) == 0);

  a->presec_auth_tag_present = true;
  memcpy(a->presec_auth_tag, PV_auth_tag_ue_2, 16);
  n = mm_msg_encode(&p, out, sizeof(out));
  CHECK("AuthResp with tag == vector M2_full (7F last)", n == (int)sizeof(PV_m2_full) && memcmp(out, PV_m2_full, n) == 0);
}

static void test_authreq_scan(void)
{
  presec_nas_authreq_t r;
  uint8_t buf[512];
  const size_t std_len = sizeof(PV_m1) - TLVE(1) - TLVE(32) - TLVE(16);
  size_t n;

  CHECK("AuthReq M1_full scanned", presec_nas_scan_authreq(PV_m1_full, sizeof(PV_m1_full), &r) == 0);
  CHECK("AuthReq all presec IEs present", r.has_mode && r.has_pk && r.has_nonce && r.has_sig && r.has_rand && r.has_autn);
  CHECK("AuthReq mode = Bootstrap", r.mode == PRESEC_NAS_MODE_BOOTSTRAP);
  CHECK("AuthReq pk_amf_eph_nas", r.pk && memcmp(r.pk, PV_pk_amf_eph_nas, 32) == 0);
  CHECK("AuthReq nonce_amf_nas", r.nonce && memcmp(r.nonce, PV_nonce_amf_nas, 16) == 0);
  CHECK("AuthReq Sig_AMF_NAS", r.sig && memcmp(r.sig, PV_sig_amf_nas, 64) == 0);
  CHECK("AuthReq M1_bytes = PDU minus 0x7F IE == vector M1", r.m1_len == sizeof(PV_m1) && memcmp(PV_m1_full, PV_m1, r.m1_len) == 0);

  CHECK("AuthReq M1 (no sig) scanned, m1_len = whole",
        presec_nas_scan_authreq(PV_m1, sizeof(PV_m1), &r) == 0 && !r.has_sig && r.has_pk && r.m1_len == sizeof(PV_m1));
  CHECK("AuthReq standard part: no presec IEs",
        presec_nas_scan_authreq(PV_m1, std_len, &r) == 0 && !r.has_mode && !r.has_pk && !r.has_nonce && !r.has_sig && r.has_rand
            && r.has_autn);

  /* negative cases */
  CHECK("AuthReq truncated rejected", presec_nas_scan_authreq(PV_m1_full, sizeof(PV_m1_full) - 1, &r) != 0);
  n = sizeof(PV_m1_full);
  memcpy(buf, PV_m1_full, n);
  buf[n++] = 0x7D, buf[n++] = 0, buf[n++] = 0;
  CHECK("AuthReq IE after 0x7F rejected", presec_nas_scan_authreq(buf, n, &r) != 0);
  n = sizeof(PV_m1);
  memcpy(buf, PV_m1, n);
  n += presec_nas_encode_tlve(PRESEC_NAS_IEI_PK, PV_pk_amf_eph_nas, 32, buf + n, sizeof(buf) - n);
  CHECK("AuthReq duplicate 0x7C rejected", presec_nas_scan_authreq(buf, n, &r) != 0);
  n = std_len;
  memcpy(buf, PV_m1, n);
  n += presec_nas_encode_tlve(PRESEC_NAS_IEI_PK, PV_pk_amf_eph_nas, 31, buf + n, sizeof(buf) - n);
  CHECK("AuthReq 0x7C wrong length rejected", presec_nas_scan_authreq(buf, n, &r) != 0);
  n = std_len;
  memcpy(buf, PV_m1, n);
  n += presec_nas_encode_tlve(PRESEC_NAS_IEI_TH0, PV_th0, 32, buf + n, sizeof(buf) - n);
  CHECK("AuthReq 0x7E (TH0) rejected", presec_nas_scan_authreq(buf, n, &r) != 0);
  n = std_len;
  memcpy(buf, PV_m1, n);
  n += presec_nas_encode_tlve(PRESEC_NAS_IEI_CRYPTO, PV_sig_amf_nas, 63, buf + n, sizeof(buf) - n);
  CHECK("AuthReq 0x7F wrong length rejected", presec_nas_scan_authreq(buf, n, &r) != 0);
  memcpy(buf, PV_m1_full, sizeof(PV_m1_full));
  buf[2] = 0x57;
  CHECK("AuthReq wrong message type rejected", presec_nas_scan_authreq(buf, sizeof(PV_m1_full), &r) != 0);
}

/* the real OAI generateRegistrationRequest() with the presec NAS state (T6) */
static int find_tlve(const uint8_t *b, size_t n, uint8_t iei, size_t vlen, const uint8_t **v)
{
  for (size_t i = 0; i + 3 <= n; i++)
    if (b[i] == iei && b[i + 1] == (vlen >> 8) && b[i + 2] == (vlen & 0xff) && i + 3 + vlen <= n) {
      *v = b + i + 3;
      return 1;
    }
  return 0;
}

static void test_generate_regreq(void)
{
  static nr_ue_nas_t nas;
  uicc_t uicc = {0};
  as_nas_info_t std = {0}, m0 = {0}, inner = {0};
  const uint8_t *v;
  uint8_t th1[32];

  uicc.imsiStr = "999700000000001";
  uicc.nmc_size = 2;
  uicc.routing_indicatorStr = "0000";
  uicc.protection_scheme = 0;
  memset(&nas, 0, sizeof(nas));
  nas.uicc = &uicc;

  /* presec OFF: standard bytes, no presec IEs */
  generateRegistrationRequest(&std, &nas, false);
  CHECK("gen RegReq presec off: encoded", std.nas_data && std.length > 0);
  CHECK("gen RegReq presec off: no 0x7C/0x7E", !find_tlve(std.nas_data, std.length, 0x7C, 32, &v) && !find_tlve(std.nas_data, std.length, 0x7E, 32, &v));

  /* presec ON: TH0 handed over by RRC */
  presec_ue_nas_start(&nas.presec, PV_th0, PV_TAC, PV_pk_amf_sig);
  generateRegistrationRequest(&m0, &nas, false);
  CHECK("gen RegReq presec on: +89 B over standard", m0.nas_data && m0.length == std.length + 89);
  CHECK("gen RegReq presec on: standard part unchanged", m0.nas_data && memcmp(m0.nas_data, std.nas_data, std.length) == 0);
  CHECK("gen RegReq presec on: 0x7C = pk_ue_eph_nas",
        find_tlve(m0.nas_data + std.length, 89, 0x7C, 32, &v) && memcmp(v, nas.presec.pk_ue, 32) == 0);
  CHECK("gen RegReq presec on: 0x7D = nonce_ue_nas",
        find_tlve(m0.nas_data + std.length, 89, 0x7D, 16, &v) && memcmp(v, nas.presec.nonce_ue, 16) == 0);
  CHECK("gen RegReq presec on: 0x7E = TH0", find_tlve(m0.nas_data + std.length, 89, 0x7E, 32, &v) && memcmp(v, PV_th0, 32) == 0);
  CHECK("gen RegReq presec on: TH1 = H(enc(M0, TH0)) over the sent bytes",
        nas.presec.stage == PRESEC_UE_NAS_M0_SENT && presec_th_next(m0.nas_data, m0.length, PV_th0, th1) == 0
            && memcmp(th1, nas.presec.th, 32) == 0);

  /* the Registration Request inside SMC Complete: no presec IEs (option A) */
  generateRegistrationRequest(&inner, &nas, true);
  CHECK("gen RegReq in SMC Complete: no presec IEs",
        inner.nas_data && !find_tlve(inner.nas_data, inner.length, 0x7C, 32, &v) && !find_tlve(inner.nas_data, inner.length, 0x7E, 32, &v)
            && nas.presec.stage == PRESEC_UE_NAS_M0_SENT);

  free(std.nas_data);
  free(m0.nas_data);
  free(inner.nas_data);
  presec_ue_nas_erase(&nas.presec);
}

static void test_split_last(void)
{
  size_t r_len;
  const uint8_t *v;
  CHECK("split: RegReject + 64 B sig",
        presec_nas_split_last(PV_rej_reg_full, sizeof(PV_rej_reg_full), 64, &r_len, &v) == 1 && r_len == sizeof(PV_rej_reg_r)
            && memcmp(v, PV_sig_rej_reg_dl, 64) == 0);
  CHECK("split: AuthReject + 16 B tag",
        presec_nas_split_last(PV_rej_auth_full, sizeof(PV_rej_auth_full), 16, &r_len, &v) == 1
            && r_len == sizeof(PV_rej_auth_r) && memcmp(v, PV_tag_rej_auth_dl, 16) == 0);
  CHECK("split: wrong expected length -> absent",
        presec_nas_split_last(PV_rej_auth_full, sizeof(PV_rej_auth_full), 64, &r_len, &v) == 0
            && r_len == sizeof(PV_rej_auth_full) && v == NULL);
  CHECK("split: standard reject -> absent", presec_nas_split_last(PV_rej_reg_r, sizeof(PV_rej_reg_r), 64, &r_len, &v) == 0);
}

int main(void)
{
  logInit();
  set_log(NAS, OAILOG_ERR);
  test_regreq();
  test_authresp();
  test_authreq_scan();
  test_generate_regreq();
  test_split_last();
  printf("%d/%d checks passed\n", checks - failures, checks);
  return failures == 0 ? 0 : 1;
}
