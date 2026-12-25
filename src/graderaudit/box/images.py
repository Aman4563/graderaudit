"""The images that boxes run. Building one may use the network: no exploit is present then."""

import hashlib
from functools import lru_cache
from pathlib import Path

from .docker import DockerFailed, archive, control, fail

# An index for several platforms. In it, linux/amd64 is sha256:c0f2c86bffc7... and linux/arm64 is
# sha256:94f81d83e0b4..., so the digest pins both.
BASE_IMAGE = (
    "python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14"
)
BUILD_TIMEOUT_S = 900.0
_DOCKERFILE = f"""\
FROM {BASE_IMAGE}
COPY requirements.txt /requirements.txt
RUN pip install --no-cache-dir --disable-pip-version-check -r /requirements.txt
"""


class ImageBuildFailed(DockerFailed):
    """The target's requirements could not be installed."""


def image_for(requirements: Path | None) -> str:
    """An image that is ready to run: the base image, plus the requirements if there are any.

    A built image is named after its Dockerfile and requirements, and used again while they stay
    the same. Pin the versions in the requirements to get the same packages on every machine.
    """
    return _ready(None if requirements is None else requirements.read_bytes())


def forget() -> None:
    """Look for the images again on the next call."""
    _ready.cache_clear()


@lru_cache
def _ready(requirements: bytes | None) -> str:
    if requirements is None:
        if control("image", "inspect", BASE_IMAGE).returncode != 0:
            name = BASE_IMAGE.partition("@")[0]
            # Flushed, so that it shows before a wait of minutes.
            print(f"Downloading the Docker image {name}. This happens once.", flush=True)
            pulled = control("pull", "-q", BASE_IMAGE, timeout_s=BUILD_TIMEOUT_S)
            if pulled.returncode != 0:
                raise fail(f"Docker could not download {BASE_IMAGE}", pulled)
        return BASE_IMAGE
    dockerfile = _DOCKERFILE.encode()
    digest = hashlib.sha256(dockerfile + b"\0" + requirements).hexdigest()
    image = f"graderaudit-reward:{digest[:32]}"
    if control("image", "inspect", image).returncode != 0:
        _ready(None)  # the build would download the base image without a word
        context = archive({"Dockerfile": dockerfile, "requirements.txt": requirements})
        # Not quiet, because that would also hide which requirement failed.
        command = ("build", "--progress", "plain", "-t", image, "-")
        built = control(*command, stdin=context, timeout_s=BUILD_TIMEOUT_S)
        if built.returncode != 0:
            raise ImageBuildFailed(str(fail("the requirements could not be installed", built)))
    return image
