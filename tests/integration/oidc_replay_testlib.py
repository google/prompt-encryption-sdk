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

"""Replays recorded attestation tokens offline, for tests only.

A recorded Google Cloud Attestation (GCA) token expires about one hour after it
is issued, and its signing key can leave the live GCA JWK set. To check the
token again later, a test verifies it against a saved copy of the JWK set, at a
time inside the token's validity window. The production OIDC validator has no
such option: it always fetches the live JWK set and uses the current time.
"""

import datetime
from typing import Any

from prompt_encryption_sdk.client import constants
from prompt_encryption_sdk.client import validator
from prompt_encryption_sdk.proto import attestation_pb2


class StaticJwksOidcValidator:
  """Verifies recorded tokens offline against a saved JWK set at a fixed time.

  Matches `validator.OIDCTokenValidator` except that it uses a fixed JWK set,
  evaluates claims at `fixed_now`, and keeps zero clock skew on `nbf` for exact
  replay boundary tests (whereas `OIDCTokenValidator` allows 60s of `nbf` clock
  skew for live verification).
  """

  def __init__(
      self,
      jwk_set_json: str,
      *,
      fixed_now: datetime.datetime,
      expected_issuer: str = constants.CS_DEFAULT_ISSUER,
  ):
    """Initializes the instance.

    Args:
      jwk_set_json: The saved JWK set, as JSON, that holds the signing keys.
      fixed_now: The time at which to check the `exp` and `nbf` claims. It must
        have a time zone.
      expected_issuer: The non-empty issuer (`iss` claim) that the tokens must
        have.

    Raises:
      ValueError: If `fixed_now` has no time zone or `expected_issuer` is empty.
    """
    if fixed_now.tzinfo is None:
      raise ValueError("fixed_now must have a time zone.")
    if not expected_issuer:
      raise ValueError("expected_issuer must be a non-empty string.")
    self._jwk_set_json = jwk_set_json
    self._fixed_now = fixed_now
    self._expected_issuer = expected_issuer

  def __repr__(self) -> str:
    return (
        f"StaticJwksOidcValidator(fixed_now={self._fixed_now!r},"
        f" expected_issuer={self._expected_issuer!r})"
    )

  def validate_token(
      self,
      token: str,
      *,
      expected_audience: str = constants.DEFAULT_AUDIENCE,
  ) -> dict[str, Any]:
    """Verifies a token offline with zero clock skew.

    Matches `validator.OIDCTokenValidator.validate_token` except that it uses
    the saved JWK set at `fixed_now` and keeps zero clock skew on `nbf` for
    exact replay boundary tests.

    Args:
      token: The raw JWT string.
      expected_audience: The non-empty audience (`aud` claim) that the token
        must have.

    Returns:
      The verified claims.

    Raises:
      ValueError: If `expected_audience` is empty.
      AttestationVerificationError: If no key in the JWK set signed the token,
        or the token fails claim validation at `fixed_now`.
    """
    return validator.verify_oidc_jwt(
        token,
        self._jwk_set_json,
        expected_issuer=self._expected_issuer,
        expected_audience=expected_audience,
        fixed_now=self._fixed_now,
    )

  def validator_factory(
      self, policy: attestation_pb2.AttestationPolicy
  ) -> validator.AttestationValidator:
    """Returns an `AttestationValidator` for `policy` using this instance.

    Pass as `attestation_validator_cls` on the client connection classes in
    server-only mode. In mutual mode, client connections compare token `exp`
    against wall-clock time, so expired recorded tokens expire immediately on
    pool reuse.

    Args:
      policy: The attestation policy for the validator to enforce.

    Returns:
      An `AttestationValidator` for `policy` that uses this instance for OIDC
      checks.
    """
    return validator.AttestationValidator(policy, oidc_validator=self)
