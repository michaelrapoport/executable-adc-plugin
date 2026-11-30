"""Abstract base classes and shared types for subject token providers."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass

from exec_adc.protocol import TOKEN_TYPE_JWT


@dataclass(frozen=True, slots=True)
class SubjectTokenResult:
    """Result returned by a TokenProvider for emission to Google Auth Library."""

    id_token: str
    expiration_time: int
    token_type: str = TOKEN_TYPE_JWT


class ProviderError(RuntimeError):
    """Structured, secret-free provider error mapped to PluggableErrorResponse."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class TokenProvider(ABC):
    """Abstract interface implemented by all subject token providers."""

    @abstractmethod
    def fetch_subject_token(self) -> SubjectTokenResult:
        """Retrieve or mint a short-lived subject token without interactive prompts."""

    @abstractmethod
    def logout(self) -> list[str]:
        """Remove stored secrets for this profile from the OS keyring."""
