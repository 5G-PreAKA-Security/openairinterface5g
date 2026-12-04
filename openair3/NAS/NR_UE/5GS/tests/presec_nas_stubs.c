/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/*
 * presec_nas_stubs.c - link-only stubs for presec_nas_ies_test, which links the real
 * nr_nas_msg.c to call generateRegistrationRequest(). None of these is reached on the
 * tested paths; each aborts if it ever is.
 */
#include <stdio.h>
#include <stdlib.h>

#define PRESEC_STUB(name)                                \
  void name(void);                                       \
  void name(void)                                        \
  {                                                      \
    fprintf(stderr, "stub %s called\n", #name);          \
    abort();                                             \
  }

PRESEC_STUB(f1)
PRESEC_STUB(f1star)
PRESEC_STUB(f2345)
PRESEC_STUB(f5star)
PRESEC_STUB(get_softmodem_params)
PRESEC_STUB(nr_construct_5g_s_tmsi)
PRESEC_STUB(nr_sdap_qos_rule_add)
PRESEC_STUB(nr_sdap_qos_rule_delete_pf)
PRESEC_STUB(nr_sdap_qos_rule_remove)
PRESEC_STUB(nr_sdap_qos_rule_update)

int NB_UE_INST = 1;
