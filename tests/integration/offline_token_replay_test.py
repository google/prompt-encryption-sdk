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

"""Tests for the offline token replay test library."""

import contextlib
import datetime
import pathlib
from typing import Any

from absl.testing import absltest
from absl.testing import parameterized
from prompt_encryption_sdk import attestation
from prompt_encryption_sdk.client import connection
from prompt_encryption_sdk.client import constants
from prompt_encryption_sdk.client import exceptions
from prompt_encryption_sdk.proto import attestation_pb2
from prompt_encryption_sdk.server import keys
from prompt_encryption_sdk.server import token
import oidc_replay_testlib
import tls_testlib
import tink
from tink import jwt as tink_jwt

_ISSUED_AT = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
_BEFORE_NOT_BEFORE = _ISSUED_AT - datetime.timedelta(seconds=1)
_INSIDE_VALIDITY = _ISSUED_AT + datetime.timedelta(minutes=30)
_AFTER_EXPIRY = _ISSUED_AT + datetime.timedelta(hours=2)
_TLS_EKM = b"0123456789abcdef0123456789abcdef"


def _make_key_manager(key_dir: pathlib.Path) -> keys.KeyManager:
  """Creates and initializes an ECDSA + ML-DSA key manager under `key_dir`."""
  key_dir.mkdir(parents=True, exist_ok=True)
  key_manager = keys.KeyManager(
      private_key_path=key_dir / "ecdsa_private.pem",
      public_key_path=key_dir / "ecdsa_public.pem",
      pqc_private_key_path=key_dir / "mldsa_private.bin",
      pqc_public_key_path=key_dir / "mldsa_public.bin",
  )
  key_manager.generate_key_pair()
  return key_manager


class StaticJwksOidcValidatorTest(parameterized.TestCase):

  def setUp(self):
    super().setUp()
    self._private_handle = tink.new_keyset_handle(tink_jwt.jwt_es256_template())
    self._jwk_set_json = tink_jwt.jwk_set_from_public_keyset_handle(
        self._private_handle.public_keyset_handle()
    )

  def _recorded_token(
      self,
      *,
      issuer: str = constants.CS_DEFAULT_ISSUER,
      audience: str = constants.DEFAULT_AUDIENCE,
      custom_claims: dict[str, Any] | None = None,
      private_handle: tink.KeysetHandle | None = None,
  ) -> str:
    """Returns a token that was valid for one hour from `_ISSUED_AT`."""
    signing_handle = private_handle or self._private_handle
    signer = signing_handle.primitive(tink_jwt.JwtPublicKeySign)
    return signer.sign_and_encode(
        tink_jwt.new_raw_jwt(
            type_header="JWT",
            issuer=issuer,
            audiences=[audience],
            issued_at=_ISSUED_AT,
            not_before=_ISSUED_AT,
            expiration=_ISSUED_AT + datetime.timedelta(hours=1),
            custom_claims=(
                custom_claims
                if custom_claims is not None
                else {"swname": "CONFIDENTIAL_SPACE"}
            ),
        )
    )

  def test_replays_expired_token_at_recorded_time(self):
    replay = oidc_replay_testlib.StaticJwksOidcValidator(
        self._jwk_set_json, fixed_now=_INSIDE_VALIDITY
    )

    claims = replay.validate_token(self._recorded_token())

    self.assertEqual(claims["swname"], "CONFIDENTIAL_SPACE")

  @parameterized.named_parameters(
      dict(
          testcase_name="before_not_before",
          fixed_now=_BEFORE_NOT_BEFORE,
      ),
      dict(
          testcase_name="after_expiry",
          fixed_now=_AFTER_EXPIRY,
      ),
      dict(
          testcase_name="other_audience",
          token_audience="other-audience",
      ),
      dict(
          testcase_name="other_issuer",
          expected_issuer="https://staging-attestation.example",
      ),
      dict(
          testcase_name="other_signing_key",
          use_other_key=True,
      ),
  )
  def test_rejects_invalid_token(
      self,
      fixed_now: datetime.datetime = _INSIDE_VALIDITY,
      token_audience: str = constants.DEFAULT_AUDIENCE,
      expected_issuer: str = constants.CS_DEFAULT_ISSUER,
      use_other_key: bool = False,
  ):
    replay = oidc_replay_testlib.StaticJwksOidcValidator(
        self._jwk_set_json,
        fixed_now=fixed_now,
        expected_issuer=expected_issuer,
    )
    private_handle = (
        tink.new_keyset_handle(tink_jwt.jwt_es256_template())
        if use_other_key
        else None
    )

    with self.assertRaisesRegex(
        exceptions.AttestationVerificationError, "OIDC Token validation failed"
    ):
      replay.validate_token(
          self._recorded_token(
              audience=token_audience,
              private_handle=private_handle,
          ),
          expected_audience=constants.DEFAULT_AUDIENCE,
      )

  def test_accepts_matching_custom_expected_issuer(self):
    custom_issuer = "https://staging-attestation.example"
    replay = oidc_replay_testlib.StaticJwksOidcValidator(
        self._jwk_set_json,
        fixed_now=_INSIDE_VALIDITY,
        expected_issuer=custom_issuer,
    )

    claims = replay.validate_token(self._recorded_token(issuer=custom_issuer))

    self.assertEqual(claims["iss"], custom_issuer)

  @parameterized.named_parameters(
      dict(
          testcase_name="naive_fixed_now",
          fixed_now=datetime.datetime(2026, 1, 1, 0, 30),
          expected_issuer=constants.CS_DEFAULT_ISSUER,
          expected_error="fixed_now must have a time zone",
      ),
      dict(
          testcase_name="empty_expected_issuer",
          fixed_now=_INSIDE_VALIDITY,
          expected_issuer="",
          expected_error="expected_issuer must be a non-empty string",
      ),
  )
  def test_invalid_init_arguments_raise_value_error(
      self,
      fixed_now: datetime.datetime,
      expected_issuer: str,
      expected_error: str,
  ):
    with self.assertRaisesRegex(ValueError, expected_error):
      oidc_replay_testlib.StaticJwksOidcValidator(
          self._jwk_set_json,
          fixed_now=fixed_now,
          expected_issuer=expected_issuer,
      )

  def test_empty_expected_audience_raises_value_error(self):
    replay = oidc_replay_testlib.StaticJwksOidcValidator(
        self._jwk_set_json, fixed_now=_INSIDE_VALIDITY
    )

    with self.assertRaisesRegex(
        ValueError, "expected_audience must be a non-empty string"
    ):
      replay.validate_token(self._recorded_token(), expected_audience="")

  def test_validator_factory_validates_recorded_attestation_response(self):
    key_dir = pathlib.Path(self.create_tempdir().full_path)
    key_manager = _make_key_manager(key_dir)
    ecdsa_pub = key_manager.get_current_public_key()
    pqc_pub = key_manager.get_current_pqc_public_key()

    recorded_token = self._recorded_token(
        audience="replay-test-audience",
        custom_claims={
            "hwmodel": "GCP_INTEL_TDX",
            "swname": "CONFIDENTIAL_SPACE",
            "dbgstat": "disabled-since-boot",
            "secboot": True,
            "eat_nonce": [
                keys.calculate_fingerprint(ecdsa_pub),
                keys.calculate_fingerprint(pqc_pub),
            ],
            "submods": {
                "container": {},
                "gce": {},
                "confidential_space": {"support_attributes": ["STABLE"]},
            },
        },
    )
    payload = attestation.build_signature_payload(
        tls_ekm=_TLS_EKM,
        attestation_token=recorded_token.encode("utf-8"),
    )
    response = attestation_pb2.AttestConnectionResponse(
        evidence=[
            attestation_pb2.AttestationEvidence(
                verifier_type=attestation_pb2.VerifierType.VERIFIER_TYPE_GCA,
                gca_bundle=attestation_pb2.GcaTrustBundle(
                    attestation_token=recorded_token
                ),
            )
        ],
        instance_public_key=attestation_pb2.EcdsaP256PublicKey(
            key_bytes=ecdsa_pub
        ),
        session_signature=key_manager.sign_payload(payload),
        pqc_public_key=attestation_pb2.MlDsaPublicKey(
            serialized_public_keyset=pqc_pub
        ),
        pqc_session_signature=key_manager.sign_payload_mldsa(payload),
    )
    policy = attestation_pb2.AttestationPolicy(
        hw_model=attestation_pb2.HARDWARE_MODEL_TDX,
        confidential_space=attestation_pb2.ConfidentialSpacePolicy(
            require_debug_disabled=True,
            require_secboot=True,
            support_attributes=["STABLE"],
        ),
        expected_audience="replay-test-audience",
    )

    valid_replay = oidc_replay_testlib.StaticJwksOidcValidator(
        self._jwk_set_json, fixed_now=_INSIDE_VALIDITY
    )
    with contextlib.closing(
        valid_replay.validator_factory(policy)
    ) as attestation_validator:
      attestation_validator.validate(response, _TLS_EKM)

    expired_replay = oidc_replay_testlib.StaticJwksOidcValidator(
        self._jwk_set_json, fixed_now=_AFTER_EXPIRY
    )
    with contextlib.closing(
        expired_replay.validator_factory(policy)
    ) as expired_validator:
      with self.assertRaisesRegex(
          exceptions.AttestationVerificationError,
          "OIDC Token validation failed",
      ):
        expired_validator.validate(response, _TLS_EKM)

  def test_validator_factory_replays_token_over_tls_connection(self):
    root = pathlib.Path(self.create_tempdir().full_path)
    key_dir = root / "server"
    key_manager = _make_key_manager(key_dir)
    token_path = key_dir / "attestation_token.txt"
    token_manager = token.TokenManager(
        key_manager=key_manager,
        attestation_token_path=token_path,
        audience="replay-tls-audience",
    )
    recorded_token = self._recorded_token(
        audience="replay-tls-audience",
        custom_claims={
            "swname": "CONFIDENTIAL_SPACE",
            "eat_nonce": [
                keys.calculate_fingerprint(
                    key_manager.get_current_public_key()
                ),
                keys.calculate_fingerprint(
                    key_manager.get_current_pqc_public_key()
                ),
            ],
            "submods": {"container": {}, "gce": {}, "confidential_space": {}},
        },
    )
    token_path.write_bytes(recorded_token.encode("utf-8"))

    tls_files = tls_testlib.make_tls_files(root / "tls")
    policy = attestation_pb2.AttestationPolicy(
        expected_audience="replay-tls-audience"
    )
    with tls_testlib.WsgiTlsServer(token_manager, tls_files) as server:
      valid_replay = oidc_replay_testlib.StaticJwksOidcValidator(
          self._jwk_set_json, fixed_now=_INSIDE_VALIDITY
      )
      conn = connection.AttestedHTTPSConnection(
          host=tls_testlib.HOST,
          port=server.port,
          policy=policy,
          attestation_validator_cls=valid_replay.validator_factory,
          cert_reqs="CERT_NONE",
          assert_hostname=False,
      )
      self.addCleanup(conn.close)
      conn.connect()
      conn.request("GET", tls_testlib.APP_PATH)
      http_resp = conn.getresponse()
      self.assertEqual(http_resp.status, 200)
      self.assertEqual(http_resp.data, tls_testlib.APP_BODY)

      expired_replay = oidc_replay_testlib.StaticJwksOidcValidator(
          self._jwk_set_json, fixed_now=_AFTER_EXPIRY
      )
      expired_conn = connection.AttestedHTTPSConnection(
          host=tls_testlib.HOST,
          port=server.port,
          policy=policy,
          attestation_validator_cls=expired_replay.validator_factory,
          cert_reqs="CERT_NONE",
          assert_hostname=False,
      )
      self.addCleanup(expired_conn.close)
      with self.assertRaisesRegex(
          exceptions.AttestationVerificationError,
          "OIDC Token validation failed",
      ):
        expired_conn.connect()


if __name__ == "__main__":
  absltest.main()
