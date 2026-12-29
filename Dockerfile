# AWS Lambda Python 3.15 base image (linux/amd64)
# Build with: docker build --platform linux/amd64 --provenance=false -t cloud-access-bot:latest .
FROM public.ecr.aws/lambda/python:3.15

# Apply Amazon Linux fixes released since the Lambda base was built.
RUN dnf --releasever=latest upgrade -y && dnf clean all

# Check the installer trust bundle before any Python downloads. Keep the
# build tools out of the runtime without copying a standalone installer.
COPY requirements.txt .
RUN python -c 'from pip._vendor import certifi; import sys; sys.exit(tuple(map(int, certifi.__version__.split("."))) < (2026, 10, 19))' \
 && python -m pip install --disable-pip-version-check --no-cache-dir -r requirements.txt \
 && python -m pip check \
 && python -m pip uninstall -y setuptools pip

# Bake the git commit the image was built from, so the running function can
# report it (deploy verifies live GIT_SHA == HEAD). Makefile passes --build-arg.
ARG GIT_SHA=unknown
ENV GIT_SHA=$GIT_SHA
ENV AWS_RETRY_MODE=legacy

# Copy application source code.
# chmod is load-bearing, not cosmetic: git tracks only the executable bit, so a
# source file committed with a restrictive umask (e.g. an empty __init__.py
# created as 0600) copies into the image unreadable. Lambda runs as a non-root
# user, so importing such a file fails at init with
# "PermissionError: [Errno 13] Permission denied: '/var/task/src/__init__.py'"
# and every request 500s. Normalising here makes the image independent of
# whatever umask happened to be in effect on the build host.
COPY src/ ${LAMBDA_TASK_ROOT}/src/
RUN chmod -R u=rwX,go=rX ${LAMBDA_TASK_ROOT}/src

# Default handler — overridden per-function via Lambda image_config in Terraform
CMD ["src.app.lambda_handler"]
