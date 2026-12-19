/*
 * presec_ue.c - presec (V13) configuration of the OAI nrUE.
 */
#include "presec_ue.h"

#include <pthread.h>
#include <string.h>

#include "common/config/config_userapi.h"
#include "common/utils/LOG/log.h"
#include "common/utils/assertions.h"

// clang-format off
#define PRESEC_UE_PARAMS_DESC { \
    {"enabled", "presec (V13) enabled\n", 0, .iptr=NULL, .defintval=0, TYPE_INT, 0}, \
    {"measure", "presec T8: PRESEC_TS timing lines (independent of enabled)\n", 0, .iptr=NULL, .defintval=0, TYPE_INT, 0}, \
    {"test_hook", "presec T9: negative-test hooks (comma list), never in normal operation\n", 0, .strptr=NULL, .defstrval="", TYPE_STRING, 0}, \
    {"crypto_warmup", "presec: run every crypto primitive once at RRC task start\n", 0, .iptr=NULL, .defintval=0, TYPE_INT, 0}, \
    {"measure_cycles", "presec: cycles / instructions per crypto primitive (A.6.1, with measure)\n", 0, .iptr=NULL, .defintval=0, TYPE_INT, 0}, \
}
#define PRESEC_KEYSTORE_PARAMS_DESC { \
    {"pk_amf_sig", "AMF Ed25519 public key (hex)\n", 0, .strptr=NULL, .defstrval="", TYPE_STRING, 0}, \
}
#define PRESEC_KEYSTORE_GNB_PARAMS_DESC { \
    {"pk_gnb_sig", "gNB Ed25519 public key (hex)\n", 0, .strptr=NULL,  .defstrval="",  TYPE_STRING, 0}, \
    {"gnb_id",     "gNB-ID\n",                       0, .iptr=NULL,    .defintval=0,   TYPE_INT,    0}, \
    {"gnb_id_len", "gNB-ID length in bits\n",        0, .iptr=NULL,    .defintval=22,  TYPE_INT,    0}, \
    {"mcc",        "MCC\n",                          0, .iptr=NULL,    .defintval=0,   TYPE_INT,    0}, \
    {"mnc",        "MNC\n",                          0, .iptr=NULL,    .defintval=0,   TYPE_INT,    0}, \
    {"mnc_len",    "MNC digits\n",                   0, .iptr=NULL,    .defintval=2,   TYPE_INT,    0}, \
    {"tac",        "TAC\n",                          0, .iptr=NULL,    .defintval=0,   TYPE_INT,    0}, \
    {"nci",        "NR Cell Identity (36 bit)\n",    0, .i64ptr=NULL,  .defint64val=0, TYPE_INT64,  0}, \
}
// clang-format on

static presec_ue_config_t g_presec_ue_cfg;
static __thread bool g_presec_ue_warming_up; /* warm-up ops are not part of an attach */

/* T8: crypto primitive timing -> PRESEC_TS UE CRYPTO_<op> <now_ns> - <elapsed_ns> */
static void presec_ue_crypto_ts(const char *name, uint64_t elapsed_ns, void *ctx)
{
  (void)ctx;
  if (g_presec_ue_warming_up)
    return;
  LOG_A(NR_RRC, "PRESEC_TS UE CRYPTO_%s %lu - %lu\n", name, presec_monotonic_ns(), elapsed_ns);
}

/* A.6.1: ... <elapsed_ns> <cycles> <instructions> ("-" if the counters are unavailable) */
static void presec_ue_crypto_ts_cycles(const char *name, uint64_t elapsed_ns, int64_t cycles, int64_t instr, void *ctx)
{
  (void)ctx;
  if (g_presec_ue_warming_up)
    return;
  if (cycles < 0)
    LOG_A(NR_RRC, "PRESEC_TS UE CRYPTO_%s %lu - %lu - -\n", name, presec_monotonic_ns(), elapsed_ns);
  else
    LOG_A(NR_RRC, "PRESEC_TS UE CRYPTO_%s %lu - %lu %ld %ld\n", name, presec_monotonic_ns(), elapsed_ns, cycles, instr);
}

void presec_ue_ts(const char *event, long ue_id, size_t bytes)
{
  if (g_presec_ue_cfg.measure)
    LOG_A(NR_RRC, "PRESEC_TS UE %s %lu ue%ld %zu\n", event, presec_monotonic_ns(), ue_id, bytes);
}
static pthread_once_t g_presec_ue_once = PTHREAD_ONCE_INIT;

static void presec_ue_load(void)
{
  paramdef_t params[] = PRESEC_UE_PARAMS_DESC;
  int enabled = 0, measure = 0, warmup = 0, cycles = 0;
  char *hooks = NULL;
  const char *bad = NULL;
  params[0].iptr = &enabled;
  params[1].iptr = &measure;
  params[2].strptr = &hooks;
  params[3].iptr = &warmup;
  params[4].iptr = &cycles;
  memset(&g_presec_ue_cfg, 0, sizeof(g_presec_ue_cfg));
  config_get(config_get_if(), params, sizeofArray(params), "presec");
  g_presec_ue_cfg.measure = measure != 0;
  g_presec_ue_cfg.crypto_warmup = warmup != 0;
  g_presec_ue_cfg.measure_cycles = measure != 0 && cycles != 0;
  g_presec_ue_cfg.test_hooks = presec_ue_test_hooks_parse(hooks, &bad);
  AssertFatal(!bad, "PRESEC INIT FAIL: unknown presec.test_hook '%s'\n", bad);
  if (g_presec_ue_cfg.test_hooks)
    LOG_W(NR_RRC, "PRESEC TEST_HOOK active: %s (negative test, never in normal operation)\n", hooks);
  if (g_presec_ue_cfg.measure) {
    presec_set_timing_cb(presec_ue_crypto_ts, NULL);
    LOG_A(NR_RRC, "PRESEC MEASURE on (PRESEC_TS lines)\n");
  }
  if (g_presec_ue_cfg.measure_cycles) {
    /* the method of this thread; the RRC and NAS threads open their own counters at their first primitive */
    presec_set_timing_ex_cb(presec_ue_crypto_ts_cycles, NULL);
    LOG_A(NR_RRC, "PRESEC CYCLES on method=%s\n", presec_cycle_counting_method());
  }
  if (!enabled) {
    LOG_A(NR_RRC, "PRESEC INIT OK enabled=0\n");
    return;
  }

  char *pk_amf = NULL;
  paramdef_t ks[] = PRESEC_KEYSTORE_PARAMS_DESC;
  ks[0].strptr = &pk_amf;
  int ret = config_get(config_get_if(), ks, sizeofArray(ks), "presec_keystore");
  AssertFatal(ret >= 0 && pk_amf && presec_hex_decode(pk_amf, g_presec_ue_cfg.pk_amf_sig, PRESEC_SIG_PK_LEN) == 0,
              "PRESEC INIT FAIL: presec enabled but presec_keystore.pk_amf_sig missing/invalid (@include the key store)\n");

  paramdef_t gp[] = PRESEC_KEYSTORE_GNB_PARAMS_DESC;
  const int ngp = sizeofArray(gp);
  paramlist_def_t gl = {"gnbs"};
  ret = config_getlist(config_get_if(), &gl, gp, ngp, "presec_keystore");
  AssertFatal(ret >= 0 && gl.numelt > 0 && gl.numelt <= PRESEC_UE_MAX_GNBS,
              "PRESEC INIT FAIL: presec_keystore.gnbs missing or more than %d entries\n",
              PRESEC_UE_MAX_GNBS);
  for (int i = 0; i < gl.numelt; i++) {
    paramdef_t *p = gl.paramarray[i];
    presec_ue_gnb_entry_t *e = &g_presec_ue_cfg.gnbs[i];
    const char *pk = *gpd(p, ngp, "pk_gnb_sig")->strptr;
    AssertFatal(pk && presec_hex_decode(pk, e->pk_sig, PRESEC_SIG_PK_LEN) == 0,
                "PRESEC INIT FAIL: presec_keystore.gnbs[%d].pk_gnb_sig invalid\n",
                i);
    AssertFatal(presec_plmn_bcd(*gpd(p, ngp, "mcc")->iptr, *gpd(p, ngp, "mnc")->iptr, *gpd(p, ngp, "mnc_len")->iptr,
                                e->cell.plmn)
                    == 0,
                "PRESEC INIT FAIL: presec_keystore.gnbs[%d] invalid PLMN\n",
                i);
    e->cell.tac = *gpd(p, ngp, "tac")->iptr;
    e->cell.nci = (uint64_t)*gpd(p, ngp, "nci")->i64ptr;
    e->cell.gnb_id = *gpd(p, ngp, "gnb_id")->iptr;
    e->gnb_id_len = *gpd(p, ngp, "gnb_id_len")->iptr;
    AssertFatal(e->gnb_id_len >= 22 && e->gnb_id_len <= 32 && (e->cell.nci >> (36 - e->gnb_id_len)) == e->cell.gnb_id,
                "PRESEC INIT FAIL: presec_keystore.gnbs[%d] gNB-ID does not match NCI\n",
                i);
    char hex[2 * PRESEC_SIG_PK_LEN + 1];
    presec_hex_encode(e->pk_sig, PRESEC_SIG_PK_LEN, hex);
    LOG_A(NR_RRC,
          "PRESEC key store gNB[%d]: gnb_id=%u (len %u) nci=0x%lx tac=%u pk_gNB_sig=%s\n",
          i,
          e->cell.gnb_id,
          e->gnb_id_len,
          e->cell.nci,
          e->cell.tac,
          hex);
  }
  g_presec_ue_cfg.n_gnbs = gl.numelt;
  g_presec_ue_cfg.enabled = true;
  LOG_A(NR_RRC, "PRESEC INIT OK enabled=1 gnbs=%d crypto_warmup=%d\n", g_presec_ue_cfg.n_gnbs, g_presec_ue_cfg.crypto_warmup);
}

const presec_ue_config_t *presec_ue_cfg(void)
{
  pthread_once(&g_presec_ue_once, presec_ue_load);
  return &g_presec_ue_cfg;
}

void presec_ue_crypto_warmup_thread(const char *thread)
{
  const presec_ue_config_t *cfg = presec_ue_cfg();
  if (!cfg->enabled || !cfg->crypto_warmup)
    return;
  g_presec_ue_warming_up = true;
  uint64_t t0 = presec_monotonic_ns();
  int rc = presec_ue_crypto_warmup();
  uint64_t dt = presec_monotonic_ns() - t0;
  g_presec_ue_warming_up = false;
  AssertFatal(rc == 0, "PRESEC WARMUP FAIL thread=%s\n", thread);
  LOG_A(NR_RRC, "PRESEC WARMUP done thread=%s %lu ns\n", thread, dt);
}

void presec_ue_rrc_erase(presec_ue_rrc_t *p)
{
  presec_cleanse(&p->keys, sizeof(p->keys));
  p->kpreas_valid = false;
  p->rrcsetup_ext_seen_len = 0;
}
