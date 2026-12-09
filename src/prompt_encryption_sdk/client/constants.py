# Copyright 2026 The Prompt Encryption SDK Authors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Constants for the Prompt Encryption SDK."""

import datetime

from prompt_encryption_sdk import attestation as attestation_protocol

# The endpoint for the post-handshake attestation RPC.
ATTESTATION_ENDPOINT: str = "/_attest-connection"

# Confidential Space OIDC Discovery URL
# Used to dynamically find the JWKS URI for token verification.
CS_OIDC_DISCOVERY_URL: str = (
    "https://confidentialcomputing.googleapis.com/.well-known/openid-configuration"
)

# Default JWKS URI if discovery fails (specific to Confidential Space)
CS_DEFAULT_JWKS_URI: str = (
    "https://www.googleapis.com/service_accounts/v1/metadata/jwk/signer@confidentialspace-sign.iam.gserviceaccount.com"
)

# Default Issuer
CS_DEFAULT_ISSUER: str = "https://confidentialcomputing.googleapis.com"

# TLS Exported Keying Material Parameters
EKM_LABEL: bytes = attestation_protocol.EKM_LABEL
MUTUAL_EKM_LABEL: bytes = attestation_protocol.MUTUAL_EKM_LABEL
EKM_LENGTH: int = attestation_protocol.EKM_LENGTH

# Default revalidation interval in seconds (55 minutes).
# GCA tokens typically expire in 1 hour, so we revalidate slightly before.
DEFAULT_REVALIDATION_TIMEOUT: int = 3300
# Default OIDC JWT clock-skew leeway for the `nbf` claim (`exp` stays strict).
# Matches the 60-second inter-TEE skew margin used by connection pooling and
# covers minor clock lag between peer Confidential Space VMs and GCA.
DEFAULT_OIDC_CLOCK_SKEW: datetime.timedelta = datetime.timedelta(seconds=60)
NONCE_LENGTH: int = 32
DEFAULT_AUDIENCE: str = "https://sts.google.com"

# Tink key type URL for ML-DSA public keys
ML_DSA_PUBLIC_KEY_TYPE_URL: str = (
    "type.googleapis.com/google.crypto.tink.MlDsaPublicKey"
)
