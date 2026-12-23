/*
 * presec_ue.h - presec (V13) configuration and RRC state of the OAI nrUE.
 *
 * Config (UE .conf, default disabled):
 *   presec = { enabled = 1; };
 *   @include "/path/to/configs/presec_keys/ue_keystore.conf"   (section presec_keystore)
 * Part B SOTA comparison (baseline + SIB1 authentication): presec = { sib1_auth_only = 1; }; with the same
 * key store (only its gnbs list is used): the UE verifies Sig_sib before camping, everything else is standard.
 * The settings are read once on first use (thread-safe) and are read-only afterwards.
 */
#ifndef PRESEC_UE_H
#define PRESEC_UE_H

#include <stdbool.h>
#include <stdint.h>
#include "presec_ue_core.h"

#define PRESEC_UE_MAX_GNBS 8
#define PRESEC_UE_MAX_TEST_DELAY_US 100000 /* A.10 E2 delay knob: at most 100 ms */

typedef struct presec_ue_config_s {
  bool enabled;
  bool sib1_auth; /* verify Sig_sib before camping: enabled, or presec.sib1_auth_only (Part B SOTA mode) */
  bool measure; /* T8: PRESEC_TS lines, independent of enabled */
  unsigned test_hooks; /* T9: PRESEC_TH_* (presec_ue_core.h), 0 in normal operation */
  bool crypto_warmup; /* run every primitive once at RRC task start (presec.crypto_warmup) */
  bool measure_cycles; /* A.6.1: cycles / instructions in the CRYPTO_ lines (presec.measure_cycles, with measure) */
  bool log_pdus; /* PRESEC_PDU lines: hex of every RRC / NAS message (presec.log_pdus), independent of enabled */
  int test_delay_us; /* A.10 E2: busy-wait after RRCSetup / AuthReq verification (presec.test_delay_us), 0 normally */
  uint8_t pk_amf_sig[PRESEC_SIG_PK_LEN];
  int n_gnbs;
  presec_ue_gnb_entry_t gnbs[PRESEC_UE_MAX_GNBS];
} presec_ue_config_t;

/* Process-wide presec settings; loads them on first call. Fails closed (AssertFatal)
 * if presec is enabled but the key store is missing or invalid. */
const presec_ue_config_t *presec_ue_cfg(void);

static inline bool presec_ue_enabled(void)
{
  return presec_ue_cfg()->enabled;
}

/* SIB1 signature check on (presec, or the SOTA mode presec.sib1_auth_only) */
static inline bool presec_ue_sib1_auth(void)
{
  return presec_ue_cfg()->sib1_auth;
}

static inline bool presec_ue_test_hook(unsigned bit)
{
  return (presec_ue_cfg()->test_hooks & bit) != 0;
}

static inline bool presec_ue_measure(void)
{
  return presec_ue_cfg()->measure;
}

/* Crypto warm-up on the calling thread if presec.enabled and presec.crypto_warmup are set:
 * moves OpenSSL's one-time set-up out of the first attach. Not logged as CRYPTO_ lines. */
void presec_ue_crypto_warmup_thread(const char *thread);

/* A.10 E2: busy-wait delay_us (> 0) and log "PRESEC TEST_DELAY <where> <us>"; no-op for 0 */
void presec_ue_test_delay(const char *where, int delay_us);

/* PDU logging (presec.log_pdus = 1, any mode):
 *   PRESEC_PDU UE <RRC|NAS> <UL|DL> <message> <monotonic_ns> ue<id> <bytes> <k>/<n> <hex>
 * longer PDUs are split into n lines of PRESEC_PDU_CHUNK bytes. */
static inline bool presec_ue_log_pdus(void)
{
  return presec_ue_cfg()->log_pdus;
}
void presec_ue_pdu(const char *layer, const char *dir, const char *msg, long ue_id, const uint8_t *pdu, size_t len);
/* RRC: the message name is taken from the PDU (decoded again, only with log_pdus) */
typedef enum { PRESEC_RRC_BCCH_DL_SCH, PRESEC_RRC_DL_CCCH, PRESEC_RRC_DL_DCCH, PRESEC_RRC_UL_CCCH, PRESEC_RRC_UL_DCCH } presec_rrc_chan_t;
void presec_ue_pdu_rrc(presec_rrc_chan_t chan, long ue_id, const uint8_t *pdu, size_t len);

/* T8: PRESEC_TS UE <event> <monotonic_ns> ue<id> <bytes> (only with presec.measure = 1) */
void presec_ue_ts(const char *event, long ue_id, size_t bytes);

/* Per-UE RRC presec state (member of NR_UE_RRC_INST_t). */
typedef struct presec_ue_rrc_s {
  /* SIB1 of the current cell verified (4.2) */
  bool sib1_ok;
  const presec_ue_gnb_entry_t *gnb;
  presec_cell_t cell;
  /* last SIB1 extension checked + result (SIB1 repeats every 160 ms: avoid re-verifying / log spam) */
  uint8_t sib1_ext_seen[PRESEC_RRC_TLV_MAX_LEN];
  size_t sib1_ext_seen_len;
  uint64_t sib1_nci_seen;
  bool sib1_seen_result;
  bool sib1_seen_valid;
  bool ts_sib1_done; /* T8: SIB1_RX logged (first SIB1 of this UE run only) */
  /* RRC connection (4.3-4.10) */
  uint64_t ue_rrc_id;    /* randomValue of the last RRCSetupRequest */
  bool ue_rrc_id_valid;  /* false if the last RRCSetupRequest used ng-5G-S-TMSI-Part1 (GUTI path, out of scope) */
  bool kpreas_valid;  /* RRCSetup verified, KpreAS derived */
  bool as_active;     /* RRC SecurityModeComplete sent: tags stop, KpreAS erased */
  presec_ue_rrc_keys_t keys;
  /* extension + C-RNTI of the RRCSetup that derived the current KpreAS: a byte-identical copy (lower-layer
     duplicate, e.g. a Msg4 retransmission delivered twice on USRP) is ignored, not re-keyed */
  uint8_t rrcsetup_ext_seen[PRESEC_RRC_TLV_MAX_LEN];
  size_t rrcsetup_ext_seen_len;
  uint16_t rrcsetup_rnti_seen;
} presec_ue_rrc_t;

/* Erase KpreAS and the connection keys; called on AS security activation and on going to IDLE. */
void presec_ue_rrc_erase(presec_ue_rrc_t *p);

#endif /* PRESEC_UE_H */
