/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/*!
 * \brief authentication response procedures
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "nas_log.h"
#include "TLVEncoder.h"

#include "FGSAuthenticationResponse.h"

int encode_fgs_authentication_response(const fgs_authentication_response_msg *authentication_response,
                                       uint8_t *buffer,
                                       uint32_t len)
{
  int encoded = 0;
  int encode_result = 0;

  if ((encode_result = encode_authentication_response_parameter(&authentication_response->authenticationresponseparameter,
                                                                AUTHENTICATION_RESPONSE_PARAMETER_IEI,
                                                                buffer + encoded,
                                                                len - encoded))
      < 0) // Return in case of error
    return encode_result;
  else
    encoded += encode_result;

  if (authentication_response->presec_auth_tag_present) {
    if ((encode_result = presec_nas_encode_tlve(PRESEC_NAS_IEI_CRYPTO,
                                                authentication_response->presec_auth_tag,
                                                PRESEC_TAG_LEN,
                                                buffer + encoded,
                                                len - encoded))
        < 0)
      return TLV_ENCODE_BUFFER_TOO_SHORT;
    encoded += encode_result;
  }

  return encoded;
}
