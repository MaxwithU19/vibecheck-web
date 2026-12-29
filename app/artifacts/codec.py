from __future__ import annotations

import gzip
import hashlib
import io
import zlib
from dataclasses import dataclass

from app.artifacts.base import ArtifactLimitError
from app.config import Settings
from app.models import ArtifactKind, ScanBundle, ScanJob

DEFAULT_MAX_ARTIFACT_BYTES = 8_388_608
DEFAULT_MAX_BUNDLE_BYTES = 33_554_432
MAX_EXPANSION_RATIO = 100

MEDIA_TYPES: dict[ArtifactKind, str] = {
    ArtifactKind.REPORT_HTML: "text/html; charset=utf-8",
    ArtifactKind.MAP_HTML: "text/html; charset=utf-8",
    ArtifactKind.BRIEF_HTML: "text/html; charset=utf-8",
    ArtifactKind.SCAN_JSON: "application/json; charset=utf-8",
    ArtifactKind.MAP_JSON: "application/json; charset=utf-8",
    ArtifactKind.BRIEF_JSON: "application/json; charset=utf-8",
    ArtifactKind.PROMPT_MD: "text/markdown; charset=utf-8",
    ArtifactKind.BRIEF_MD: "text/markdown; charset=utf-8",
    ArtifactKind.MAP_MMD: "text/plain; charset=utf-8",
}


@dataclass(frozen=True, slots=True)
class CompressedArtifact:
    body_gzip: bytes
    byte_size: int
    gzip_size: int
    sha256: str


def compress_artifact(
    body: bytes,
    *,
    max_bytes: int = DEFAULT_MAX_ARTIFACT_BYTES,
    max_ratio: int = MAX_EXPANSION_RATIO,
) -> CompressedArtifact:
    if not isinstance(body, bytes) or not body:
        raise ArtifactLimitError("Artifact body must be a non-empty byte string.")
    if len(body) > max_bytes:
        raise ArtifactLimitError("Artifact exceeds the configured size limit.")
    compressed = gzip.compress(body, compresslevel=6, mtime=0)
    if len(compressed) > max_bytes:
        raise ArtifactLimitError("Artifact compressed body exceeds the configured size limit.")
    ratio = len(body) / len(compressed)
    if ratio > max_ratio:
        raise ArtifactLimitError(f"Artifact expansion ratio exceeds {max_ratio}:1.")
    return CompressedArtifact(
        body_gzip=compressed,
        byte_size=len(body),
        gzip_size=len(compressed),
        sha256=hashlib.sha256(body).hexdigest(),
    )


def decompress_artifact(
    row: CompressedArtifact,
    *,
    max_bytes: int = DEFAULT_MAX_ARTIFACT_BYTES,
    max_ratio: int = MAX_EXPANSION_RATIO,
) -> bytes:
    if (
        row.byte_size <= 0
        or row.gzip_size <= 0
        or row.byte_size > max_bytes
        or row.gzip_size > max_bytes
        or len(row.body_gzip) != row.gzip_size
    ):
        raise ArtifactLimitError("Artifact size metadata is invalid.")
    if row.byte_size / row.gzip_size > max_ratio:
        raise ArtifactLimitError(f"Artifact expansion ratio exceeds {max_ratio}:1.")
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(row.body_gzip), mode="rb") as handle:
            body = handle.read(max_bytes + 1)
    except (EOFError, OSError, zlib.error) as error:
        raise ArtifactLimitError("Artifact gzip data is invalid.") from error
    if len(body) > max_bytes:
        raise ArtifactLimitError(f"Artifact expansion ratio exceeds {max_ratio}:1.")
    if len(body) != row.byte_size:
        raise ArtifactLimitError("Artifact size does not match its metadata.")
    if hashlib.sha256(body).hexdigest() != row.sha256:
        raise ArtifactLimitError("Artifact checksum mismatch.")
    return body


def prepare_bundle(
    job: ScanJob,
    bundle: ScanBundle,
    settings: Settings,
) -> dict[ArtifactKind, CompressedArtifact]:
    if bundle.job_id != job.job_id or bundle.repo != job.repo:
        raise ValueError("bundle identity does not match its job")
    if set(bundle.artifacts) != set(ArtifactKind):
        raise ValueError("bundle must contain exactly all nine artifact kinds")
    if sum(len(body) for body in bundle.artifacts.values()) > settings.max_bundle_bytes:
        raise ArtifactLimitError("Artifact bundle exceeds the configured size limit.")

    prepared: dict[ArtifactKind, CompressedArtifact] = {}
    for kind in ArtifactKind:
        prepared[kind] = compress_artifact(
            bundle.artifacts[kind],
            max_bytes=settings.max_artifact_bytes,
            max_ratio=MAX_EXPANSION_RATIO,
        )
    return prepared
