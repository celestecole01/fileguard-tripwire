# OPTIONAL: the normal deployment runs the agent on the host.
# A container only sees paths you mount. Mount read-only unless you need canary creation.
FROM python:3.11-slim
RUN useradd --create-home --uid 10002 fileguard
WORKDIR /opt/agent
COPY requirements.txt pyproject.toml ./
COPY fileguard ./fileguard
RUN pip install --no-cache-dir -r requirements.txt && pip install --no-cache-dir .
ENV FILEGUARD_HOME=/home/fileguard/.fileguard
USER fileguard
ENTRYPOINT ["fileguard"]
CMD ["status"]
