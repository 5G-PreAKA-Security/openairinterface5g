/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/*!
 * \brief authentication response procedures
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>

#include "SecurityHeaderType.h"
#include "MessageType.h"
#include "AuthenticationResponseParameter.h"
#include "PreSecIEs.h"

#ifndef FGS_AUTHENTICATION_RESPONSE_H_
#define FGS_AUTHENTICATION_RESPONSE_H_

#define AUTHENTICATION_RESPONSE_PARAMETER_IEI 0x2d

/*
 * Message name: Identity response
 * Description: This message is sent by the UE to the AMF to provide the requested identity. See table 8.2.22.1.
 * Significance: dual
 * Direction: UE to AMF
 */

typedef struct fgs_authentication_response_msg_tag {
  /* Mandatory fields */
  AuthenticationResponseParameter authenticationresponseparameter;
  /* presec (V13), not in TS 24.501: TLV-E 0x7F AuthTag_UE_2, always the last IE */
  bool presec_auth_tag_present;
  uint8_t presec_auth_tag[PRESEC_TAG_LEN];
} fgs_authentication_response_msg;

int encode_fgs_authentication_response(const fgs_authentication_response_msg *authentication_response,
                                       uint8_t *buffer,
                                       uint32_t len);

#endif /* ! defined(FGS_AUTHENTICATION_RESPONSE_H_) */
