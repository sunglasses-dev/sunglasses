# The Sunglasses command-line image, published by the release workflow to GitHub's container registry.
# One image: the entrypoint is `sunglasses`, so `docker run IMAGE scan --dir .` scans a folder mounted at
# /work, and the MCP server is `docker run -i --rm IMAGE mcp`. The repo-root Dockerfile (MCP only, built from
# the working tree) stays as it is.
#
# What goes in is what PyPI serves for this tag, and nothing else. The release job writes
# requirements.txt into the build context: `sunglasses==VERSION --hash=sha256:<hash of the wheel this very
# run built>`. pip runs in hash-checking mode, so a file whose hash differs fails the build. The base image is
# pinned by digest; moving it is a separate reviewed change, made together with the digest in this file only.
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1
COPY requirements.txt /tmp/requirements.txt
RUN pip install --require-hashes -r /tmp/requirements.txt && rm -f /tmp/requirements.txt
# A scanner is the last thing to run as root in someone else's infrastructure.
RUN useradd --create-home --uid 10001 sunglasses
USER sunglasses
WORKDIR /work
ENTRYPOINT ["sunglasses"]
CMD ["--help"]
