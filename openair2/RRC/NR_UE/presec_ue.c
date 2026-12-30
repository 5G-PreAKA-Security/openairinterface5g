/*
 * presec_ue.c - presec (V13) configuration of the OAI nrUE.
 */
#include "presec_ue.h"

#include <pthread.h>
#include <string.h>

#include "common/config/config_userapi.h"
#include "common/utils/LOG/log.h"
#include "common/utils/assertions.h"
#include "NR_BCCH-DL-SCH-Message.h"
#include "NR_DL-CCCH-Message.h"
#include "NR_DL-DCCH-Message.h"
#include "NR_UL-CCCH-Message.h"
#include "NR_UL-DCCH-Message.h"
#include "uper_decoder.h"

// clang-format off
#define PRESEC_UE_PARAMS_DESC { \
    {"enabled", "presec (V13) enabled\n", 0, .iptr=NULL, .defintval=0, TYPE_INT, 0}, \
    {"measure", "presec T8: PRESEC_TS timing lines (independent of enabled)\n", 0, .iptr=NULL, .defintval=0, TYPE_INT, 0}, \
    {"test_hook", "presec T9: negative-test hooks (comma list), never in normal operation\n", 0, .strptr=NULL, .defstrval="", TYPE_STRING, 0}, \
    {"crypto_warmup", "presec: run every crypto primitive once at RRC task start\n", 0, .iptr=NULL, .defintval=0, TYPE_INT, 0}, \
    {"measure_cycles", "presec: cycles / instructions per crypto primitive (A.6.1, with measure)\n", 0, .iptr=NULL, .defintval=0, TYPE_INT, 0}, \
    {"test_delay_us", "presec A.10 E2: busy-wait (us) after RRCSetup / AuthReq verification, never in normal operation\n", 0, .iptr=NULL, .defintval=0, TYPE_INT, 0}, \
    {"log_pdus", "presec: PRESEC_PDU lines with the hex of every RRC / NAS message (independent of enabled)\n", 0, .iptr=NULL, .defintval=0, TYPE_INT, 0}, \
    {"sib1_auth_only", "Part B SOTA comparison: verify the SIB1 signature only, standard RRC / NAS otherwise (excludes enabled)\n", 0, .iptr=NULL, .defintval=0, TYPE_INT, 0}, \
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
extern bool nr_ue_mac_log_srb_buf; /* NR_MAC_UE/nr_ue_scheduler.c */

void presec_ue_test_delay(const char *where, int delay_us)
{
  if (delay_us <= 0)
    return;
  const uint64_t t0 = presec_monotonic_ns(), end = t0 + (uint64_t)delay_us * 1000;
  while (presec_monotonic_ns() < end)
    ; /* busy-wait: the thread stays on the CPU like real processing */
  LOG_W(NR_RRC, "PRESEC TEST_DELAY %s %d us (%lu ns)\n", where, delay_us, presec_monotonic_ns() - t0);
}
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
/* evidence lines (presec.log_pdus only): derived values by name, see presec_crypto.h */
static void presec_ue_evidence(const char *name, const char *kind, const char *hex, void *ctx)
{
  (void)ctx;
  if (g_presec_ue_warming_up)
    return;
  LOG_A(NR_RRC, "PRESEC EVIDENCE %s %s %s\n", name, kind, hex);
}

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
void presec_ue_pdu(const char *layer, const char *dir, const char *msg, long ue_id, const uint8_t *pdu, size_t len)
{
  char hex[2 * PRESEC_PDU_CHUNK + 1];
  if (!g_presec_ue_cfg.log_pdus || !pdu)
    return;
  const uint64_t ns = presec_monotonic_ns();
  const size_t n = len ? (len + PRESEC_PDU_CHUNK - 1) / PRESEC_PDU_CHUNK : 1;
  for (size_t k = 0; k < n; k++) {
    const size_t off = k * PRESEC_PDU_CHUNK;
    presec_hex(hex, sizeof(hex), pdu + off, len - off);
    LOG_A(NR_RRC, "PRESEC_PDU UE %s %s %s %lu ue%ld %zu %zu/%zu %s\n", layer, dir, msg, ns, ue_id, len, k + 1, n, hex);
  }
}

/* name of the c1 alternative: <outer>.message -> c1 -> element[present - 1] */
static const char *presec_c1_name(const asn_TYPE_descriptor_t *msg_type, int c1_present)
{
  const asn_TYPE_descriptor_t *c1 = msg_type->elements[0].type;
  if (c1_present < 1 || (unsigned)c1_present > c1->elements_count)
    return "unknown";
  return c1->elements[c1_present - 1].name;
}

#define PRESEC_RRC_NAME(T, MT, chan_name)                                                                 \
  do {                                                                                                    \
    T##_t *m = NULL;                                                                                        \
    asn_dec_rval_t r = uper_decode(NULL, &asn_DEF_##T, (void **)&m, pdu, len, 0, 0);                      \
    if (r.code == RC_OK && m->message.present == MT##_PR_c1 && m->message.choice.c1)                      \
      snprintf(name, sizeof(name), "%s:%s", chan_name, presec_c1_name(&asn_DEF_##MT, m->message.choice.c1->present)); \
    else                                                                                                  \
      snprintf(name, sizeof(name), "%s:%s", chan_name, r.code == RC_OK ? "extension" : "undecodable");    \
    ASN_STRUCT_FREE(asn_DEF_##T, m);                                                                      \
  } while (0)

void presec_ue_pdu_rrc(presec_rrc_chan_t chan, long ue_id, const uint8_t *pdu, size_t len)
{
  char name[96];
  if (!g_presec_ue_cfg.log_pdus || !pdu)
    return;
  if (chan == PRESEC_RRC_BCCH_DL_SCH) { /* the UE reads SIB1 / SIs again and again: log each content once */
    static uint8_t last[1024];
    static size_t last_len;
    if (len <= sizeof(last) && len == last_len && memcmp(last, pdu, len) == 0)
      return;
    if (len <= sizeof(last)) {
      memcpy(last, pdu, len);
      last_len = len;
    }
  }
  switch (chan) {
    case PRESEC_RRC_BCCH_DL_SCH:
      PRESEC_RRC_NAME(NR_BCCH_DL_SCH_Message, NR_BCCH_DL_SCH_MessageType, "BCCH");
      break;
    case PRESEC_RRC_DL_CCCH:
      PRESEC_RRC_NAME(NR_DL_CCCH_Message, NR_DL_CCCH_MessageType, "CCCH");
      break;
    case PRESEC_RRC_DL_DCCH:
      PRESEC_RRC_NAME(NR_DL_DCCH_Message, NR_DL_DCCH_MessageType, "DCCH");
      break;
    case PRESEC_RRC_UL_CCCH:
      PRESEC_RRC_NAME(NR_UL_CCCH_Message, NR_UL_CCCH_MessageType, "CCCH");
      break;
    default:
      PRESEC_RRC_NAME(NR_UL_DCCH_Message, NR_UL_DCCH_MessageType, "DCCH");
      break;
  }
  const bool ul = chan == PRESEC_RRC_UL_CCCH || chan == PRESEC_RRC_UL_DCCH;
  presec_ue_pdu("RRC", ul ? "UL" : "DL", name, ue_id, pdu, len);
}

static pthread_once_t g_presec_ue_once = PTHREAD_ONCE_INIT;

static void presec_ue_load(void)
{
  paramdef_t params[] = PRESEC_UE_PARAMS_DESC;
  int enabled = 0, measure = 0, warmup = 0, cycles = 0, delay_us = 0, log_pdus = 0, sib1_only = 0;
  char *hooks = NULL;
  const char *bad = NULL;
  params[0].iptr = &enabled;
  params[1].iptr = &measure;
  params[2].strptr = &hooks;
  params[3].iptr = &warmup;
  params[4].iptr = &cycles;
  params[5].iptr = &delay_us;
  params[6].iptr = &log_pdus;
  params[7].iptr = &sib1_only;
  memset(&g_presec_ue_cfg, 0, sizeof(g_presec_ue_cfg));
  config_get(config_get_if(), params, sizeofArray(params), "presec");
  g_presec_ue_cfg.measure = measure != 0;
  g_presec_ue_cfg.crypto_warmup = warmup != 0;
  g_presec_ue_cfg.measure_cycles = measure != 0 && cycles != 0;
  AssertFatal(delay_us >= 0 && delay_us <= PRESEC_UE_MAX_TEST_DELAY_US,
              "PRESEC INIT FAIL: presec.test_delay_us %d outside [0, %d]\n", delay_us, PRESEC_UE_MAX_TEST_DELAY_US);
  g_presec_ue_cfg.test_delay_us = delay_us;
  if (delay_us)
    LOG_W(NR_RRC, "PRESEC TEST_DELAY active: %d us after RRCSetup / AuthReq verification (A.10 E2, never in normal operation)\n",
          delay_us);
  /* A.10: the MAC logs every increase of an SRB buffer with its TX frame.slot (PRESEC_TS UE UL_SRB_BUF) */
  nr_ue_mac_log_srb_buf = g_presec_ue_cfg.measure;
  g_presec_ue_cfg.log_pdus = log_pdus != 0;
  if (g_presec_ue_cfg.log_pdus) {
    presec_set_evidence_cb(presec_ue_evidence, NULL); /* PRESEC EVIDENCE lines: derived values / key fingerprints */
    LOG_A(NR_RRC, "PRESEC LOG_PDUS on (PRESEC_PDU lines, RRC + NAS hex; PRESEC EVIDENCE lines)\n");
  }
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
  AssertFatal(!(enabled && sib1_only), "PRESEC INIT FAIL: presec.enabled and presec.sib1_auth_only exclude each other\n");
  if (!enabled && !sib1_only) {
    LOG_A(NR_RRC, "PRESEC INIT OK enabled=0\n");
    return;
  }

  int ret;
  if (enabled) { /* SOTA mode needs only the gNB keys */
    char *pk_amf = NULL;
    paramdef_t ks[] = PRESEC_KEYSTORE_PARAMS_DESC;
    ks[0].strptr = &pk_amf;
    ret = config_get(config_get_if(), ks, sizeofArray(ks), "presec_keystore");
    AssertFatal(ret >= 0 && pk_amf && presec_hex_decode(pk_amf, g_presec_ue_cfg.pk_amf_sig, PRESEC_SIG_PK_LEN) == 0,
                "PRESEC INIT FAIL: presec enabled but presec_keystore.pk_amf_sig missing/invalid (@include the key store)\n");
  }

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
  g_presec_ue_cfg.sib1_auth = true;
  if (sib1_only) {
    /* Part B SOTA comparison (baseline + SIB1 authentication): only the SIB1 check runs, enabled stays false */
    LOG_A(NR_RRC, "PRESEC INIT OK enabled=0 sib1_auth_only=1 gnbs=%d crypto_warmup=%d (SOTA: SIB1 signature only, RRC / NAS standard)\n",
          g_presec_ue_cfg.n_gnbs, g_presec_ue_cfg.crypto_warmup);
    return;
  }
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
  /* SOTA mode warms up too, so its SIB1 verify is not the process's first OpenSSL call (Part A three-way) */
  if (!cfg->sib1_auth || !cfg->crypto_warmup)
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
