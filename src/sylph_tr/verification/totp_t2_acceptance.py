"""Development-only numeric TOTP acceptance model for the bounded T2 profile.

The caller supplies Unix time. This model does not establish clock accuracy,
source fidelity, online-guessing resistance, or a Tamarin security theorem.
"""

from dataclasses import dataclass
import hmac
from threading import RLock
from typing import Callable


_DIGESTS = frozenset({"sha1", "sha256", "sha512"})


def time_step(unix_seconds: int, t0: int, step_seconds: int) -> int:
    if (any(type(value) is not int for value in (unix_seconds, t0, step_seconds))
            or unix_seconds < 0 or t0 < 0 or unix_seconds < t0 or step_seconds <= 0):
        raise ValueError("integer Unix time >= nonnegative T0 and positive X required")
    return (unix_seconds - t0) // step_seconds


def hotp(key: bytes, counter: int, digest_name: str, digits: int) -> str:
    if (not isinstance(key, bytes) or not key or type(counter) is not int
            or not 0 <= counter < 2**64 or digest_name not in _DIGESTS
            or type(digits) is not int or digits not in (6, 7, 8)):
        raise ValueError("unsupported development HOTP parameters")
    digest = hmac.digest(key, counter.to_bytes(8, "big"), digest_name)
    offset = digest[-1] & 0x0F
    binary_code = int.from_bytes(digest[offset:offset + 4], "big") & 0x7FFFFFFF
    return f"{binary_code % (10 ** digits):0{digits}d}"


@dataclass(frozen=True)
class TotpCredential:
    prover_id: str
    credential_id: str
    key: bytes
    t0: int
    step_seconds: int
    digest_name: str
    digits: int

    def __post_init__(self) -> None:
        if (not self.prover_id or not self.credential_id or not isinstance(self.key, bytes)
                or not self.key or self.digest_name not in _DIGESTS
                or type(self.digits) is not int or self.digits not in (6, 7, 8)):
            raise ValueError("invalid development TOTP credential")
        time_step(self.t0, self.t0, self.step_seconds)


@dataclass(frozen=True)
class ValidationDecision:
    accepted: bool
    reason: str
    matched_step: int | None = None


class TotpVerifier:
    """One atomic verifier ledger; shared deployment state is an assumption."""

    def __init__(self, *, past_steps: int = 1,
                 otp_function: Callable[[bytes, int, str, int], str] = hotp) -> None:
        if type(past_steps) is not int or past_steps < 0:
            raise ValueError("past_steps must be a nonnegative integer")
        self.past_steps = past_steps
        self._otp_function = otp_function
        self._credentials: dict[str, TotpCredential] = {}
        self._used: dict[tuple[str, str], int] = {}
        self._last_step: dict[str, int] = {}
        self._lock = RLock()

    def provision(self, credential: TotpCredential) -> None:
        with self._lock:
            if (credential.credential_id in self._credentials
                    or any(existing.key == credential.key
                           for existing in self._credentials.values())):
                raise ValueError("credential already provisioned or key shared across credentials")
            self._credentials[credential.credential_id] = credential

    def generate(self, credential_id: str, unix_seconds: int) -> str:
        credential = self._credentials[credential_id]
        step = time_step(unix_seconds, credential.t0, credential.step_seconds)
        return self._otp_function(credential.key, step, credential.digest_name, credential.digits)

    def verify(self, credential_id: str, submitted_otp: str,
               received_unix: int) -> ValidationDecision:
        with self._lock:
            credential = self._credentials[credential_id]
            current_step = time_step(received_unix, credential.t0, credential.step_seconds)
            if current_step < self._last_step.get(credential_id, -1):
                return ValidationDecision(False, "clock_rollback")
            remaining_used = {key: accepted_step for key, accepted_step in self._used.items()
                              if key[0] != credential_id
                              or accepted_step + self.past_steps >= current_step}
            if (not isinstance(submitted_otp, str) or len(submitted_otp) != credential.digits
                    or not submitted_otp.isascii() or not submitted_otp.isdecimal()):
                decision = ValidationDecision(False, "invalid_format")
            else:
                matching_steps = [step for step in range(
                    current_step, max(-1, current_step - self.past_steps - 1), -1)
                    if hmac.compare_digest(submitted_otp, self._otp_function(
                        credential.key, step, credential.digest_name, credential.digits))]
                ledger_key = (credential_id, submitted_otp)
                if not matching_steps:
                    decision = ValidationDecision(False, "no_match")
                elif ledger_key in remaining_used:
                    decision = ValidationDecision(False, "reused")
                else:
                    chosen_step = matching_steps[0]
                    remaining_used[ledger_key] = chosen_step
                    decision = ValidationDecision(True, "accepted", chosen_step)
            self._last_step[credential_id] = current_step
            self._used = remaining_used
            return decision
