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

"""Provides classes for validating OIDC tokens and attestation evidence."""

from collections.abc import Mapping
import datetime
import hashlib
import json
import logging
import math
import re
import ssl
import types
from typing import Any, Protocol

from prompt_encryption_sdk import attestation as attestation_protocol
from prompt_encryption_sdk.client import constants
from prompt_encryption_sdk.client import exceptions
from prompt_encryption_sdk.proto import attestation_pb2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
import jwt
import requests
import tink
from tink import jwt as tink_jwt
from tink import signature as tink_signature

tink_signature.register()


logger = logging.getLogger(__name__)
tink_jwt.register_jwt_signature()


_GCA_STRING_BY_HW_MODEL = types.MappingProxyType({
    attestation_pb2.HARDWARE_MODEL_TDX: "GCP_INTEL_TDX",
    attestation_pb2.HARDWARE_MODEL_SEV: "GCP_AMD_SEV",
    attestation_pb2.HARDWARE_MODEL_SEV_SNP: "GCP_AMD_SEV_SNP",
})
_GCE_POLICY_FIELDS = ("project_id", "zone", "instance_id", "instance_name")
_GCA_STRING_BY_RESTART_POLICY = types.MappingProxyType({
    attestation_pb2.CONTAINER_RESTART_POLICY_ALWAYS: "Always",
    attestation_pb2.CONTAINER_RESTART_POLICY_ON_FAILURE: "OnFailure",
    attestation_pb2.CONTAINER_RESTART_POLICY_NEVER: "Never",
})
_EXPECTED_CS_SWNAME = "CONFIDENTIAL_SPACE"
_EXPECTED_CS_DBGSTAT = "disabled-since-boot"
# Confidential Space images report `swversion` as a 6-digit `YYMM##` string,
# where `##` counts earlier releases in the same month (e.g., "250200").
_CS_SWVERSION_PATTERN = re.compile(r"[0-9]{2}(?:0[1-9]|1[0-2])[0-9]{2}")
# Matches Tink's upper bound on JWT clock skew (`_MAX_CLOCK_SKEW`).
_MAX_OIDC_CLOCK_SKEW = datetime.timedelta(minutes=10)


def _validate_clock_skew(clock_skew: datetime.timedelta) -> None:
  """Validates that `clock_skew` is non-negative and within Tink's limit."""
  if clock_skew < datetime.timedelta(0):
    raise ValueError("clock_skew must be non-negative.")
  if clock_skew > _MAX_OIDC_CLOCK_SKEW:
    raise ValueError("clock_skew must not exceed 10 minutes.")


def _safe_get_map(data: Any, key: str) -> Mapping[str, Any]:
  """Safely extracts a nested dictionary, verifying the type."""
  if not isinstance(data, Mapping):
    raise exceptions.AttestationVerificationError(
        f"Expected mapping for claim structure, got {type(data).__name__}"
    )
  val = data.get(key, {})
  if not isinstance(val, Mapping):
    raise exceptions.AttestationVerificationError(
        f"Claim {key!r} is not a mapping (got {type(val).__name__})"
    )
  return val


def _parse_image_signatures(
    container_claims: Mapping[str, Any],
) -> tuple[set[str], set[str]]:
  """Extracts key IDs and algorithm-qualified signatures from container claims.

  Args:
      container_claims: The `submods.container` claims mapping from the token.

  Returns:
      A tuple of `(token_key_ids, token_exact_signatures)` where:
      - `token_key_ids` contains all non-empty `key_id` strings.
      - `token_exact_signatures` contains all `"<signature_algorithm>:<key_id>"`
        strings for signatures that specify both fields.

  Raises:
      PolicyViolationError: If `image_signatures` is not a list of mappings.
  """
  signatures = container_claims.get("image_signatures", [])
  if not isinstance(signatures, list) or not all(
      isinstance(sig, Mapping) for sig in signatures
  ):
    raise exceptions.PolicyViolationError("Malformed image signatures claim.")

  token_key_ids: set[str] = set()
  token_exact_signatures: set[str] = set()
  for sig in signatures:
    key_id = sig.get("key_id")
    if isinstance(key_id, str) and key_id:
      token_key_ids.add(key_id)
      sig_alg = sig.get("signature_algorithm")
      if isinstance(sig_alg, str) and sig_alg:
        token_exact_signatures.add(f"{sig_alg}:{key_id}")

  return token_key_ids, token_exact_signatures


def verified_expiry(claims: Mapping[str, Any]) -> float:
  """Returns the `exp` claim of verified token claims, in Unix seconds.

  A mutual peer is trusted only until its token expires, so the expiry must be
  a real, finite time. The OIDC validator already requires it; this check keeps
  an injected validator from turning a bad value into a session that never
  expires.

  Args:
    claims: Claims returned by `AttestationValidator.validate_proof`.

  Returns:
    The expiry time.

  Raises:
    AttestationVerificationError: If `exp` is missing, is not a number, or is
      not finite.
  """
  exp = claims.get("exp")
  error = exceptions.AttestationVerificationError(
      f"The token exp claim must be a finite number, got {exp!r}."
  )
  # bool is an int, and JSON parsers can produce NaN and Infinity.
  if not isinstance(exp, (int, float)) or isinstance(exp, bool):
    raise error
  try:
    # A JSON integer can be too large for a float.
    exp_seconds = float(exp)
  except OverflowError as e:
    raise error from e
  if not math.isfinite(exp_seconds):
    raise error
  return exp_seconds


def _validate_restart_policy(
    container_claims: Mapping[str, Any],
    expected_policy: attestation_pb2.ContainerRestartPolicy,
) -> None:
  """Validates the `submods.container.restart_policy` claim.

  Args:
      container_claims: The `submods.container` claims mapping from the token.
      expected_policy: The restart policy that the workload must use.

  Raises:
      PolicyViolationError: If the policy value is unknown to the validator,
        or the claim is missing or does not match.
  """
  expected = _GCA_STRING_BY_RESTART_POLICY.get(expected_policy)
  if expected is None:
    raise exceptions.PolicyViolationError(
        f"Policy requires container restart policy {expected_policy}, but"
        " this policy is not supported by the validator."
    )
  token_policy = container_claims.get("restart_policy")
  if token_policy != expected:
    raise exceptions.PolicyViolationError(
        f"Container restart policy mismatch. Expected {expected!r}, got"
        f" {token_policy!r}"
    )


def _validate_env_overrides(
    container_claims: Mapping[str, Any],
    env_policy: attestation_pb2.EnvOverridePolicy,
) -> None:
  """Validates the `submods.container.env_override` claim.

  GCA omits the claim when the operator overrides no environment variables, so
  a missing claim passes.

  Args:
      container_claims: The `submods.container` claims mapping from the token.
      env_policy: The environment variable names that the operator may
        override.

  Raises:
      PolicyViolationError: If the claim is not a string-to-string mapping, or
        contains a key that the policy does not allow.
  """
  env_override = container_claims.get("env_override", {})
  if not isinstance(env_override, Mapping) or not all(
      isinstance(key, str) and isinstance(value, str)
      for key, value in env_override.items()
  ):
    raise exceptions.PolicyViolationError("Malformed env_override claim.")
  disallowed_keys = sorted(set(env_override) - set(env_policy.allowed_keys))
  if disallowed_keys:
    raise exceptions.PolicyViolationError(
        "Container environment overrides not allowed by policy:"
        f" {disallowed_keys}"
    )


def _parse_support_attributes(
    cs_claims: Mapping[str, Any],
) -> set[str]:
  """Extracts support attributes from `submods.confidential_space` claims.

  Args:
      cs_claims: The `submods.confidential_space` claims mapping from the token.

  Returns:
      A set of support attribute strings present in the token.

  Raises:
      PolicyViolationError: If `support_attributes` is not a list of strings.
  """
  attrs = cs_claims.get("support_attributes", [])
  if not isinstance(attrs, list) or not all(
      isinstance(attr, str) for attr in attrs
  ):
    raise exceptions.PolicyViolationError("Malformed support_attributes claim.")
  return set(attrs)


def _is_cs_swversion(value: Any) -> bool:
  """Returns whether `value` is a 6-digit `YYMM##` image version string."""
  return isinstance(value, str) and bool(
      _CS_SWVERSION_PATTERN.fullmatch(value)
  )


def _validate_min_swversion(
    claims: Mapping[str, Any], min_swversion: str
) -> None:
  """Validates that the token's `swversion` claim is at least `min_swversion`.

  Args:
      claims: The decoded top-level OIDC token claims.
      min_swversion: The minimum Confidential Space image version.

  Raises:
      PolicyViolationError: If `min_swversion` or the claim is not a 6-digit
        `YYMM##` version, or the image is older than the minimum.
  """
  if not _is_cs_swversion(min_swversion):
    raise exceptions.PolicyViolationError(
        f"Policy min_swversion {min_swversion!r} is not a 6-digit YYMM##"
        " image version."
    )
  token_swversion = claims.get("swversion")
  if (
      not isinstance(token_swversion, list)
      or len(token_swversion) != 1
      or not _is_cs_swversion(token_swversion[0])
  ):
    raise exceptions.PolicyViolationError(
        f"Malformed swversion claim: {token_swversion!r}"
    )
  if int(token_swversion[0]) < int(min_swversion):
    raise exceptions.PolicyViolationError(
        f"Confidential Space image version {token_swversion[0]!r} is older"
        f" than the required minimum {min_swversion!r}"
    )


def _validate_memory_monitoring_disabled(
    cs_claims: Mapping[str, Any],
) -> None:
  """Validates that the token reports memory monitoring as disabled.

  Requires `submods.confidential_space.monitoring_enabled.memory` to be
  exactly `False`. A missing or non-boolean claim fails closed.

  Args:
      cs_claims: The `submods.confidential_space` claims mapping from the token.

  Raises:
      PolicyViolationError: If the claim is not exactly `False`.
  """
  monitoring = cs_claims.get("monitoring_enabled")
  memory = monitoring.get("memory") if isinstance(monitoring, Mapping) else None
  if not isinstance(memory, bool) or memory:
    raise exceptions.PolicyViolationError(
        "Memory monitoring must be disabled, got monitoring_enabled ="
        f" {monitoring!r}"
    )


def _get_cs_claims(submods: Mapping[str, Any]) -> Mapping[str, Any]:
  """Returns the `submods.confidential_space` claims mapping from the token.

  Args:
      submods: The `submods` claims mapping from the token.

  Returns:
      The `confidential_space` claims, or an empty mapping if absent.

  Raises:
      PolicyViolationError: If `confidential_space` is not a mapping.
  """
  try:
    return _safe_get_map(submods, "confidential_space")
  except exceptions.AttestationVerificationError as e:
    raise exceptions.PolicyViolationError(
        f"Malformed token structure: {e}"
    ) from e


def _validate_confidential_space_policy(
    claims: Mapping[str, Any],
    submods: Mapping[str, Any],
    cs_policy: attestation_pb2.ConfidentialSpacePolicy,
) -> None:
  """Validates Confidential Space platform claims against `cs_policy`.

  Args:
      claims: The decoded top-level OIDC token claims.
      submods: The `submods` claims mapping from the token.
      cs_policy: The configured ConfidentialSpacePolicy.

  Raises:
      PolicyViolationError: If any required Confidential Space platform claim
        is missing or mismatched.
  """
  token_swname = claims.get("swname")
  if token_swname != _EXPECTED_CS_SWNAME:
    raise exceptions.PolicyViolationError(
        f"Software name mismatch. Expected {_EXPECTED_CS_SWNAME!r}, got"
        f" {token_swname!r}"
    )

  if cs_policy.require_debug_disabled:
    token_dbgstat = claims.get("dbgstat")
    if token_dbgstat != _EXPECTED_CS_DBGSTAT:
      raise exceptions.PolicyViolationError(
          f"Debug status mismatch. Expected {_EXPECTED_CS_DBGSTAT!r}, got"
          f" {token_dbgstat!r}"
      )

  if cs_policy.require_secboot:
    token_secboot = claims.get("secboot")
    if not isinstance(token_secboot, bool) or not token_secboot:
      raise exceptions.PolicyViolationError(
          f"Secure boot required, got {token_secboot!r}"
      )

  if cs_policy.support_attributes:
    token_support_attrs = _parse_support_attributes(_get_cs_claims(submods))
    for required_attr in cs_policy.support_attributes:
      if required_attr not in token_support_attrs:
        raise exceptions.PolicyViolationError(
            "Missing required Confidential Space support attribute:"
            f" {required_attr}. Found attributes:"
            f" {sorted(token_support_attrs)}"
        )

  if cs_policy.min_swversion:
    _validate_min_swversion(claims, cs_policy.min_swversion)

  if cs_policy.require_memory_monitoring_disabled:
    _validate_memory_monitoring_disabled(_get_cs_claims(submods))


def verify_oidc_jwt(
    token: str,
    jwk_set_json: str,
    *,
    expected_issuer: str,
    expected_audience: str,
    fixed_now: datetime.datetime | None = None,
    clock_skew: datetime.timedelta = datetime.timedelta(0),
) -> dict[str, Any]:
  """Verifies an OIDC JWT against a JWK set and returns its claims.

  This function makes no network calls, so it gives the same result for the
  same token, keys, and time.

  Args:
    token: The raw JWT string.
    jwk_set_json: The JWK set, as JSON, that holds the token's signing key.
    expected_issuer: The non-empty expected issuer (`iss` claim) of the token.
    expected_audience: The non-empty expected audience (`aud` claim) of the
      token.
    fixed_now: The time at which to check the `exp` and `nbf` claims. It must
      have a time zone. If None, the current time is used. Intended for offline
      replay and tests; production callers should leave this as None or use
      `OIDCTokenValidator`.
    clock_skew: Non-negative leeway (at most 10 minutes) allowed on the `nbf`
      claim check (`exp` is still enforced strictly against `fixed_now` or
      current UTC time). Defaults to zero for exact offline replay; live callers
      using `OIDCTokenValidator` get `constants.DEFAULT_OIDC_CLOCK_SKEW`.

  Returns:
    The decoded claims dictionary.

  Raises:
    ValueError: If `expected_issuer` or `expected_audience` is empty, if
      `fixed_now` has no time zone, or if `clock_skew` is negative or exceeds
      10 minutes.
    exceptions.AttestationVerificationError: If the JWK set is invalid, or the
      token fails signature or claim validation.
  """
  if not expected_issuer:
    raise ValueError("expected_issuer must be a non-empty string.")
  if not expected_audience:
    raise ValueError("expected_audience must be a non-empty string.")
  _validate_clock_skew(clock_skew)
  jwt_validator = tink_jwt.new_validator(
      expected_issuer=expected_issuer,
      expected_audience=expected_audience,
      expected_type_header="JWT",
      fixed_now=fixed_now,
      clock_skew=clock_skew,
  )
  try:
    public_keyset_handle = tink_jwt.jwk_set_to_public_keyset_handle(
        jwk_set_json
    )
    verifier = public_keyset_handle.primitive(tink_jwt.JwtPublicKeyVerify)
    result = verifier.verify_and_decode(token, jwt_validator)
    # Tink applies clock_skew symmetrically to both nbf and exp; re-check exp
    # without skew so already-expired tokens fail fast during attestation.
    check_now = (
        fixed_now
        if fixed_now is not None
        else datetime.datetime.now(datetime.timezone.utc)
    )
    if result.expiration() <= check_now:
      raise exceptions.AttestationVerificationError(
          "OIDC Token validation failed: token has expired."
      )
    return result._raw_jwt._payload
  except exceptions.AttestationVerificationError:
    raise
  except Exception as e:
    raise exceptions.AttestationVerificationError(
        "OIDC Token validation failed."
    ) from e


class OIDCValidator(Protocol):
  """Interface for verifying OIDC tokens inside `AttestationValidator`."""

  def validate_token(
      self,
      token: str,
      /,
      *,
      expected_audience: str = constants.DEFAULT_AUDIENCE,
  ) -> dict[str, Any]:
    """Decodes and validates the OIDC token signature and standard claims.

    Args:
      token: The raw JWT string.
      expected_audience: The expected audience (`aud` claim) of the token.

    Returns:
      The decoded claims dictionary.

    Raises:
      ValueError: If `expected_audience` is empty.
      exceptions.AttestationVerificationError: If token validation fails.
    """
    ...


class OIDCTokenValidator:
  """Validates OIDC tokens issued by Confidential Space."""

  def __init__(
      self,
      session: requests.Session | None = None,
      *,
      clock_skew: datetime.timedelta = constants.DEFAULT_OIDC_CLOCK_SKEW,
  ):
    """Initializes the validator.

    Args:
      session: Optional `requests.Session` for OIDC discovery. If None, a new
        session is created. `close()` closes the session in both cases.
      clock_skew: Non-negative leeway (at most 10 minutes) allowed on the `nbf`
        claim check (`exp` is still enforced strictly without skew). Defaults to
        `constants.DEFAULT_OIDC_CLOCK_SKEW`.

    Raises:
      ValueError: If `clock_skew` is negative or exceeds 10 minutes.
    """
    _validate_clock_skew(clock_skew)
    self._session = session or requests.Session()
    self._clock_skew = clock_skew
    self._jwks_client = None
    self._issuer = None
    self._initialize_oidc_config()

  def close(self) -> None:
    """Closes the underlying requests session."""
    self._session.close()

  def _initialize_oidc_config(self):
    """Initializes the JWKS client, preferring Discovery but falling back to static URLs."""
    jwks_uri = constants.CS_DEFAULT_JWKS_URI
    self._issuer = constants.CS_DEFAULT_ISSUER

    try:
      resp = self._session.get(constants.CS_OIDC_DISCOVERY_URL, timeout=5)
      if resp.status_code == 200:
        data = resp.json()
        jwks_uri = data.get("jwks_uri", jwks_uri)
        self._issuer = data.get("issuer", self._issuer)
    except requests.RequestException:
      logger.warning(
          "OIDC Discovery failed; using fallback configuration.", exc_info=True
      )

    # Initialize PyJWT's JWKS Client with the resolved URI
    ssl_context = ssl.create_default_context(cafile=requests.certs.where())
    self._jwks_client = jwt.PyJWKClient(jwks_uri, ssl_context=ssl_context)

  def validate_token(
      self,
      token: str,
      *,
      expected_audience: str = constants.DEFAULT_AUDIENCE,
  ) -> dict[str, Any]:
    """Decodes and validates the OIDC token signature and standard claims.

    Args:
      token: The raw JWT string.
      expected_audience: The expected audience (`aud` claim) of the token.

    Returns:
      The decoded claims dictionary.

    Raises:
      ValueError: If `expected_audience` is empty.
      exceptions.AttestationVerificationError: If the OIDC issuer is not
        configured, fetching the JWK set fails, or token validation fails.
    """
    assert self._jwks_client is not None
    if not expected_audience:
      raise ValueError("expected_audience must be a non-empty string.")
    if not self._issuer:
      raise exceptions.AttestationVerificationError(
          "OIDC issuer is not configured."
      )
    try:
      jwk_set_json = json.dumps(self._jwks_client.fetch_data())
    except Exception as e:
      raise exceptions.AttestationVerificationError(
          "Failed to fetch OIDC JWK set."
      ) from e
    return verify_oidc_jwt(
        token,
        jwk_set_json,
        expected_issuer=self._issuer,
        expected_audience=expected_audience,
        clock_skew=self._clock_skew,
    )


class AttestationValidator:
  """Validates attestation evidence against policies and cryptographic bindings."""

  def __init__(
      self,
      policy: attestation_pb2.AttestationPolicy,
      oidc_validator: OIDCValidator | None = None,
      pem_loader: Any = serialization.load_pem_public_key,
  ):
    """Initializes the validator.

    Args:
      policy: The attestation policy that the peer must satisfy.
      oidc_validator: Optional OIDC token validator. When omitted, a new
        `OIDCTokenValidator` is created and owned by this instance; a
        caller-supplied validator is not closed by `close()`.
      pem_loader: Callable used to parse PEM-encoded ECDSA public keys.

    Raises:
      ValueError: If `policy.confidential_space.min_swversion` is set but is
        not a 6-digit `YYMM##` image version.
    """
    min_swversion = policy.confidential_space.min_swversion if policy else ""
    if min_swversion and not _is_cs_swversion(min_swversion):
      raise ValueError(
          f"Policy min_swversion {min_swversion!r} is not a 6-digit YYMM##"
          " image version."
      )
    self._policy = policy
    if oidc_validator is None:
      owned_validator = OIDCTokenValidator()
      self._oidc_validator: OIDCValidator = owned_validator
      self._owned_oidc_validator: OIDCTokenValidator | None = owned_validator
    else:
      self._oidc_validator = oidc_validator
      self._owned_oidc_validator = None
    self._pem_loader = pem_loader

  def close(self) -> None:
    """Closes resources owned by the validator."""
    if self._owned_oidc_validator is not None:
      self._owned_oidc_validator.close()

  def _validate_oidc_token(self, attestation_token: str) -> dict[str, Any]:
    """Validates the OIDC token signature and expected audience claim."""
    if self._policy.expected_audience:
      return self._oidc_validator.validate_token(
          attestation_token,
          expected_audience=self._policy.expected_audience,
      )
    return self._oidc_validator.validate_token(attestation_token)

  def validate(
      self,
      response: attestation_pb2.AttestConnectionResponse,
      tls_ekm: bytes,
      expected_nonce: bytes | None = None,
      *,
      peer_role: attestation_pb2.AttestationPeerRole = (
          attestation_pb2.ATTESTATION_PEER_ROLE_UNSPECIFIED
      ),
      mode: attestation_pb2.AttestationMode = (
          attestation_pb2.ATTESTATION_MODE_SERVER_ONLY
      ),
  ) -> dict[str, Any]:
    """Validates the AttestConnectionResponse from the server.

    Args:
      response: The parsed proto response.
      tls_ekm: The Exported Keying Material from the TLS socket.
      expected_nonce: The fresh challenge nonce generated by the client. None
        skips the challenge-nonce check, as mutual mode does.
      peer_role: Expected producer role included in the signed payload.
      mode: Negotiated attestation mode included in the signed payload.

    Returns:
      The verified OIDC claims of the peer's attestation token. Callers use
      the `exp` claim to bound how long the connection stays authorized.

    Raises:
      exceptions.AttestationVerificationError: If validation fails.
      exceptions.PolicyViolationError: If policy check fails.
      ValueError: If `mode` and `peer_role` do not form a valid combination.
    """
    return self.validate_proof(
        response,
        tls_ekm,
        expected_nonce=expected_nonce,
        peer_role=peer_role,
        mode=mode,
    )

  def validate_proof(
      self,
      proof: (
          attestation_pb2.AttestationProof
          | attestation_pb2.AttestConnectionResponse
      ),
      tls_ekm: bytes,
      expected_nonce: bytes | None = None,
      *,
      peer_role: attestation_pb2.AttestationPeerRole = (
          attestation_pb2.ATTESTATION_PEER_ROLE_UNSPECIFIED
      ),
      mode: attestation_pb2.AttestationMode = (
          attestation_pb2.ATTESTATION_MODE_SERVER_ONLY
      ),
  ) -> dict[str, Any]:
    """Validates a role-neutral proof produced by either peer.

    The server uses this to check a confidential client's proof, so the checks
    below are deliberately symmetric: nothing here assumes the prover is the
    server.

    Args:
      proof: The proof to validate.
      tls_ekm: The Exported Keying Material from the TLS socket.
      expected_nonce: The fresh challenge nonce generated by the verifier. None
        skips the challenge-nonce check, as mutual mode does.
      peer_role: Expected producer role included in the signed payload.
      mode: Negotiated attestation mode included in the signed payload.

    Returns:
      The verified OIDC claims of the prover's attestation token. The `exp`
      claim bounds how long the verifier may keep trusting this proof.

    Raises:
      exceptions.AttestationVerificationError: If validation fails.
      exceptions.PolicyViolationError: If policy check fails.
      ValueError: If `mode` and `peer_role` do not form a valid combination.
    """
    if not proof.evidence:
      raise exceptions.AttestationVerificationError(
          "No attestation evidence provided."
      )

    # 1. Extract GCA Bundle
    gca_bundle = next(
        (
            ev.gca_bundle
            for ev in proof.evidence
            if ev.verifier_type
            == attestation_pb2.VerifierType.VERIFIER_TYPE_GCA
        ),
        None,
    )

    if not gca_bundle:
      raise exceptions.AttestationVerificationError(
          "required GCA evidence missing."
      )

    if not gca_bundle.attestation_token:
      raise exceptions.AttestationVerificationError(
          "GCA attestation token is empty."
      )

    # 2. Verify OIDC Token Signature (GCA Validation)
    claims = self._validate_oidc_token(gca_bundle.attestation_token)

    # 3. Policy Enforcement (Workload, Image, Project)
    self._enforce_policy(claims)

    # 4. Verify Instance Key Binding
    # Checks that the Instance Public Key hashes are inside the Token's 'eat_nonce'
    ecdsa_pub_bytes = proof.instance_public_key.key_bytes
    if not ecdsa_pub_bytes:
      raise exceptions.AttestationVerificationError(
          "ECDSA public key is missing."
      )
    pqc_pub_bytes = proof.pqc_public_key.serialized_public_keyset
    if not pqc_pub_bytes:
      raise exceptions.AttestationVerificationError(
          "PQC public key is missing."
      )

    self._verify_instance_key_binding(
        claims,
        ecdsa_pub_bytes=ecdsa_pub_bytes,
        pqc_pub_bytes=pqc_pub_bytes,
        expected_nonce=expected_nonce,
    )

    # 5. Verify TLS Session Binding (Signature over EKM)
    if not proof.session_signature:
      raise exceptions.AttestationVerificationError(
          "session signature is missing."
      )
    if not proof.pqc_session_signature:
      raise exceptions.AttestationVerificationError(
          "PQC session signature is missing."
      )

    # Reconstruct the payload to verify the cryptographic binding of the
    # TLS session. In mutual mode both peers bind to the same EKM, so
    # peer_role and mode are what stop a proof from being reflected back.
    payload = attestation_protocol.build_signature_payload(
        tls_ekm=tls_ekm,
        attestation_token=gca_bundle.attestation_token.encode("utf-8"),
        peer_role=peer_role,
        mode=mode,
    )

    # Verify classical signature
    self._verify_session_signature(
        proof.instance_public_key,
        signature=proof.session_signature,
        payload=payload,
    )

    # Verify PQC signature
    self._verify_session_signature_mldsa(
        proof.pqc_public_key,
        signature=proof.pqc_session_signature,
        payload=payload,
    )

    return claims

  def _enforce_policy(self, claims: Mapping[str, Any]) -> None:
    """Validates OIDC claims against the configured AttestationPolicy.

    This function follows a "strict validation" model: it only validates fields
    explicitly set in the policy. If a policy field is set but the corresponding
    claim is missing or mismatched, a PolicyViolationError is raised. One
    exception: `workload.env_override_policy` treats a missing `env_override`
    claim (or a missing `submods.container`) as no overrides, because GCA omits
    the claim when the operator overrides nothing.

    Args:
        claims: The decoded OIDC token claims.

    Raises:
        PolicyViolationError: If policy check fails.
    """
    if not self._policy:
      logger.warning("No attestation policy configured; skipping enforcement.")
      return

    # Extract sub-sections for easier access based on GCA claim structure
    try:
      submods = _safe_get_map(claims, "submods")
      container_claims = _safe_get_map(submods, "container")
      gce_claims = _safe_get_map(submods, "gce")
    except exceptions.AttestationVerificationError as e:
      raise exceptions.PolicyViolationError(
          f"Malformed token structure: {e}"
      ) from e

    # 1. Hardware Model Validation
    # GCA Profile: 'hwmodel' claim contains the TEE type
    if self._policy.hw_model != attestation_pb2.HARDWARE_MODEL_UNSPECIFIED:
      token_hw = claims.get("hwmodel")
      # Map Protocol Buffer Enum to GCA string representations
      # Example: HARDWARE_MODEL_SEV -> "GCP_AMD_SEV"
      expected_hw_string = _GCA_STRING_BY_HW_MODEL.get(self._policy.hw_model)

      # Explicitly fail if the policy specifies a model unknown to the validator
      if expected_hw_string is None:
        raise exceptions.PolicyViolationError(
            f"Policy requires hardware model {self._policy.hw_model}, "
            "but this model is not supported by the validator."
        )

      if token_hw != expected_hw_string:
        raise exceptions.PolicyViolationError(
            f"Hardware model mismatch. Expected {expected_hw_string!r}, got"
            f" {token_hw!r}"
        )

    # 2. Workload Policy Validation
    if self._policy.HasField("workload"):
      workload_policy = self._policy.workload
      # 2a. Image Hash Validation
      if workload_policy.image_hash:
        token_digest = container_claims.get("image_digest")
        if token_digest != workload_policy.image_hash:
          raise exceptions.PolicyViolationError(
              "Workload image hash mismatch. Expected"
              f" {workload_policy.image_hash}, got {token_digest}"
          )

      if workload_policy.signing_key_id or workload_policy.image_signatures:
        token_key_ids, token_exact_signatures = _parse_image_signatures(
            container_claims
        )

        # 2b. Signing Key Validation (Workload Image Signature)
        # Validates if any of the image signatures were produced by the trusted
        # key.
        if (
            workload_policy.signing_key_id
            and workload_policy.signing_key_id not in token_key_ids
        ):
          raise exceptions.PolicyViolationError(
              "Workload image not signed by trusted key:"
              f" {workload_policy.signing_key_id}"
          )

        # 2c. Multi-Signature Consensus Validation (Cosign Public Key
        # Fingerprints). Ensures that ALL required public key
        # fingerprints/signatures are present.
        for required_sig in workload_policy.image_signatures:
          expected_signatures = (
              token_exact_signatures if ":" in required_sig else token_key_ids
          )
          if required_sig not in expected_signatures:
            raise exceptions.PolicyViolationError(
                f"Missing required container image signature: {required_sig}."
                f" Found signatures: {sorted(expected_signatures)}"
            )

      # 2d. Container Launch Validation (operator-controlled launch settings)
      if (
          workload_policy.restart_policy
          != attestation_pb2.CONTAINER_RESTART_POLICY_UNSPECIFIED
      ):
        _validate_restart_policy(
            container_claims, workload_policy.restart_policy
        )
      if workload_policy.HasField("env_override_policy"):
        _validate_env_overrides(
            container_claims, workload_policy.env_override_policy
        )

    # 3. GCE Instance Policy Validation
    # These properties ensure the workload runs in the correct project/zone
    if self._policy.HasField("gce_instance"):
      gce_policy = self._policy.gce_instance

      for field_name in _GCE_POLICY_FIELDS:
        expected_value = getattr(gce_policy, field_name)
        # Only validate if the field is set in the policy
        if not expected_value:
          continue
        actual_value = gce_claims.get(field_name)
        if actual_value != expected_value:
          raise exceptions.PolicyViolationError(
              f"GCE Instance {field_name} mismatch. "
              f"Expected {expected_value}, got {actual_value}"
          )

    # 4. Confidential Space Platform Policy Validation
    if self._policy.HasField("confidential_space"):
      _validate_confidential_space_policy(
          claims, submods, self._policy.confidential_space
      )

  def _verify_instance_key_binding(
      self,
      claims: Mapping[str, Any],
      ecdsa_pub_bytes: bytes,
      pqc_pub_bytes: bytes,
      expected_nonce: bytes | None = None,
  ) -> None:
    """Verifies that the instance key hashes match the token's eat_nonce.

    Args:
        claims: The decoded OIDC token claims.
        ecdsa_pub_bytes: The raw bytes of ECDSA public key.
        pqc_pub_bytes: The serialized PQC public keyset.
        expected_nonce: The fresh challenge nonce generated by the client.

    Raises:
        AttestationVerificationError: If instance key binding fails.
    """

    # 1. Calculate Hex Digests of the received public keys
    ecdsa_fingerprint = hashlib.sha256(ecdsa_pub_bytes).hexdigest()
    pqc_fingerprint = hashlib.sha256(pqc_pub_bytes).hexdigest()
    if ecdsa_fingerprint == pqc_fingerprint:
      raise exceptions.AttestationVerificationError(
          "ECDSA and PQC instance key fingerprints must be distinct."
      )

    # 2. Extract eat_nonce from claims
    eat_nonce = claims.get("eat_nonce")

    if not eat_nonce:
      raise exceptions.AttestationVerificationError(
          "No eat_nonce claim found in OIDC token."
      )

    # Normalize to list. In mutual mode the server checks a peer's token, so
    # reject any other shape instead of matching against it.
    eat_nonce_list = [eat_nonce] if isinstance(eat_nonce, str) else eat_nonce
    if not isinstance(eat_nonce_list, list) or not all(
        isinstance(nonce, str) for nonce in eat_nonce_list
    ):
      raise exceptions.AttestationVerificationError(
          "The eat_nonce claim must be a string or a list of strings."
      )

    # 3. Check for existence
    if ecdsa_fingerprint not in eat_nonce_list:
      raise exceptions.AttestationVerificationError(
          "ECDSA Instance Key binding failed. Key fingerprint"
          f" {ecdsa_fingerprint} not found in token nonces {eat_nonce_list!r}."
      )
    if pqc_fingerprint not in eat_nonce_list:
      raise exceptions.AttestationVerificationError(
          "PQC Instance Key binding failed. Key fingerprint"
          f" {pqc_fingerprint} not found in token nonces {eat_nonce_list!r}."
      )

    # 4. Check for freshness (challenge nonce)
    if expected_nonce is not None:
      challenge_nonce_hex = expected_nonce.hex()
      if challenge_nonce_hex not in eat_nonce_list:
        raise exceptions.AttestationVerificationError(
            "Nonce verification failed. Expected challenge nonce"
            f" {challenge_nonce_hex} not found in token nonces"
            f" {eat_nonce_list!r}."
        )

  def _verify_session_signature(
      self,
      pub_key_proto: attestation_pb2.EcdsaP256PublicKey,
      *,
      signature: bytes,
      payload: bytes,
  ) -> None:
    """Verifies that the signature is valid for the given payload.

    Args:
        pub_key_proto: The ECDSA P256 public key used for verification.
        signature: The signature bytes to verify.
        payload: The payload bytes that were signed.

    Raises:
        AttestationVerificationError: If the public key is invalid, not an
          Elliptic Curve key, or the signature verification fails.
    """
    try:
      public_key = self._pem_loader(pub_key_proto.key_bytes)

      if not isinstance(public_key, ec.EllipticCurvePublicKey):
        raise exceptions.AttestationVerificationError(
            "instance key is not an Elliptic Curve key."
        )

      public_key.verify(signature, payload, ec.ECDSA(hashes.SHA256()))
    except Exception as e:
      if isinstance(e, exceptions.AttestationVerificationError):
        raise
      raise exceptions.AttestationVerificationError(
          "session signature verification failed."
      ) from e

  def _verify_session_signature_mldsa(
      self,
      pub_key_proto: attestation_pb2.MlDsaPublicKey,
      *,
      signature: bytes,
      payload: bytes,
  ) -> None:
    """Verifies that the ML-DSA signature is valid for the given payload.

    Args:
        pub_key_proto: The ML-DSA public keyset used for verification.
        signature: The signature bytes to verify.
        payload: The payload bytes that were signed.

    Raises:
        AttestationVerificationError: If signature verification fails or the
          keyset key-type is not ML-DSA.
    """
    try:
      public_handle = tink.proto_keyset_format.parse_without_secret(
          pub_key_proto.serialized_public_keyset
      )
      keyset_info = public_handle.keyset_info()
      if not any(
          key_info.type_url == constants.ML_DSA_PUBLIC_KEY_TYPE_URL
          for key_info in keyset_info.key_info
      ):
        raise exceptions.AttestationVerificationError(
            "PQC keyset key-type is not ML-DSA."
        )

      verifier = public_handle.primitive(tink_signature.PublicKeyVerify)
      verifier.verify(signature, payload)
    except Exception as e:
      if isinstance(e, exceptions.AttestationVerificationError):
        raise
      raise exceptions.AttestationVerificationError(
          "PQC session signature verification failed."
      ) from e
