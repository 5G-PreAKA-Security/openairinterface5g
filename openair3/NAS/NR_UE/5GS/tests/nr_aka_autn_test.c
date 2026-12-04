/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/* nr_aka_autn_test - AUTN verification (nr_aka_autn.c) with 3GPP TS 35.208 test set 1. Exit 0 = pass. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "aka_functions.h"
#include "nr_aka_autn.h"
#include "common/config/config_load_configmodule.h"
#include "common/utils/LOG/log.h"

/* required by OAI's logging / config libraries (as in nas_lib_test) */
configmodule_interface_t *uniqCfg = NULL;
void exit_function(const char *file, const char *function, const int line, const char *s, const int assert)
{
  (void)assert;
  printf("detected error at %s:%d:%s: %s\n", file, line, function, s);
  abort();
}

static int fails, checks;

static void check(const char *name, int cond)
{
  checks++;
  if (!cond)
    fails++;
  printf("%s %s\n", cond ? "ok  " : "FAIL", name);
}

static void hx(const char *s, uint8_t *out, int n)
{
  for (int i = 0; i < n; i++) {
    unsigned v;
    sscanf(s + 2 * i, "%2x", &v);
    out[i] = (uint8_t)v;
  }
}

int main(void)
{
  logInit(); /* aka_functions.c logs through OAI's logger */
  uint8_t k[16], opc[16], rnd[16], sqn[6], amf[2], mac[8], ak[6], autn[16], ms[6], auts[NR_AKA_AUTS_LEN];
  uint8_t exp[8], res[8], ck[16], ik[16], akstar[6], macs[8], amf0[2] = {0, 0};
  hx("465b5ce8b199b49faa5f0a2ee238a6bc", k, 16);
  hx("cd63cb71954a9f4e48a5994e37a02baf", opc, 16);
  hx("23553cbe9637a89d218ae64dae47bf35", rnd, 16);
  hx("ff9bb4d0b607", sqn, 6);
  hx("b9b9", amf, 2);

  /* the MILENAGE functions of usim_lib reproduce TS 35.208 set 1 */
  f1(k, rnd, sqn, amf, mac, opc);
  hx("4a9ffac354dfafb3", exp, 8);
  check("f1 MAC-A = 4a9ffac354dfafb3", memcmp(mac, exp, 8) == 0);
  f2345(k, rnd, res, ck, ik, ak, opc);
  hx("aa689c648370", exp, 6);
  check("f5 AK = aa689c648370", memcmp(ak, exp, 6) == 0);
  f5star(k, rnd, akstar, opc);
  hx("451e8beca43b", exp, 6);
  check("f5* AK* = 451e8beca43b", memcmp(akstar, exp, 6) == 0);
  f1star(k, rnd, sqn, amf, macs, opc);
  hx("01cfaf9ec4e871e9", exp, 8);
  check("f1* MAC-S = 01cfaf9ec4e871e9", memcmp(macs, exp, 8) == 0);

  /* AUTN = (SQN xor AK) || AMF || MAC */
  for (int i = 0; i < 6; i++)
    autn[i] = sqn[i] ^ ak[i];
  memcpy(autn + 6, amf, 2);
  memcpy(autn + 8, mac, 8);

  /* 1. genuine, fresh: accepted, SQN_MS updated */
  hx("ff9bb4d0b600", ms, 6);
  check("genuine AUTN accepted", nr_aka_check_autn(k, opc, rnd, autn, ms, auts) == NR_AKA_AUTN_OK);
  check("SQN_MS updated to SQN", memcmp(ms, sqn, 6) == 0);

  /* 2. replay of the same AUTN: synch failure with a valid AUTS (SQN_MS hidden by AK*, MAC-S over SQN_MS) */
  check("replayed AUTN -> synch failure", nr_aka_check_autn(k, opc, rnd, autn, ms, auts) == NR_AKA_AUTN_SYNC_FAILURE);
  {
    uint8_t s[6], m[8];
    for (int i = 0; i < 6; i++)
      s[i] = auts[i] ^ akstar[i];
    f1star(k, rnd, s, amf0, m, opc);
    check("AUTS: SQN_MS recoverable with AK*", memcmp(s, ms, 6) == 0);
    check("AUTS: MAC-S = f1*(SQN_MS, AMF 0000)", memcmp(m, auts + 6, 8) == 0);
  }

  /* 3. forged AUTN (attacker without K): MAC failure, SQN_MS unchanged */
  {
    uint8_t bad[16], ms2[6];
    memcpy(bad, autn, 16);
    bad[15] ^= 0x01;
    hx("ff9bb4d0b600", ms2, 6);
    check("forged MAC -> MAC failure", nr_aka_check_autn(k, opc, rnd, bad, ms2, auts) == NR_AKA_AUTN_MAC_FAILURE);
    hx("ff9bb4d0b600", exp, 6);
    check("SQN_MS unchanged after MAC failure", memcmp(ms2, exp, 6) == 0);
  }

  /* 4. valid MAC but AMF separation bit 0 (non-5G vector): rejected */
  {
    uint8_t a[16], amf3[2] = {0x39, 0xb9}, m[8], ms3[6];
    f1(k, rnd, sqn, amf3, m, opc);
    memcpy(a, autn, 6);
    memcpy(a + 6, amf3, 2);
    memcpy(a + 8, m, 8);
    hx("ff9bb4d0b600", ms3, 6);
    check("separation bit 0 -> non-5G", nr_aka_check_autn(k, opc, rnd, a, ms3, auts) == NR_AKA_AUTN_NON_5G);
  }

  /* 5. fresh but too far ahead (Delta = 2^28): synch failure */
  {
    uint8_t ms4[6] = {0};
    check("SQN - SQN_MS > Delta -> synch failure", nr_aka_check_autn(k, opc, rnd, autn, ms4, auts) == NR_AKA_AUTN_SYNC_FAILURE);
  }

  printf("%d/%d checks passed\n", checks - fails, checks);
  return fails ? 1 : 0;
}
