# AWS Lambda Python 3.11 base image (linux/amd64)
# Build with: docker build --platform linux/amd64 --provenance=false -t cloud-access-bot:latest .
FROM public.ecr.aws/lambda/python:3.15

# Apply Amazon Linux fixes released since the Lambda base was built.
RUN yum update -y && yum clean all

# Install uv for fast dependency resolution. Fixed tag plus the multi-arch index
# digest: uv < 0.13.4 bundles the compromised emSign ECC Root CA - G3
# (GHSA-hq85-5cpj-mr62) and `latest` would follow whatever is pushed next.
COPY --from=ghcr.io/astral-sh/uv:0.13.6@sha256:af22a52f5eafef3d78e551599d405c02df61919d18028f0cea8eda93bc9986d0 /uv /usr/local/bin/uv

# Remove build-only setuptools and its vendored dependencies after installation.
COPY requirements.txt .
RUN uv pip install --system --no-cache -r requirements.txt \
 && uv pip uninstall --system setuptools

# Bake the git commit the image was built from, so the running function can
# report it (deploy verifies live GIT_SHA == HEAD). Makefile passes --build-arg.
ARG GIT_SHA=unknown
ENV GIT_SHA=$GIT_SHA

# Copy application source code.
# chmod is load-bearing, not cosmetic: git tracks only the executable bit, so a
# source file committed with a restrictive umask (e.g. an empty __init__.py
# created as 0600) copies into the image unreadable. Lambda runs as a non-root
# user, so importing such a file fails at init with
# "PermissionError: [Errno 13] Permission denied: '/var/task/src/__init__.py'"
# and every request 500s. Normalising here makes the image independent of
# whatever umask happened to be in effect on the build host.
COPY src/ ${LAMBDA_TASK_ROOT}/src/
RUN find ${LAMBDA_TASK_ROOT}/src -type d -exec chmod 755 {} + \
 && find ${LAMBDA_TASK_ROOT}/src -type f -exec chmod 644 {} +

# Default handler — overridden per-function via Lambda image_config in Terraform
CMD ["src.app.lambda_handler"]
