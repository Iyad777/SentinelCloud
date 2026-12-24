FROM python:3.11-slim

LABEL maintainer="sentinelcloud-advanced"
LABEL service="mape-k-controller"

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY services/orchestrator/mape-k-controller/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
RUN KUBECTL_VERSION="$(curl -fsSL https://dl.k8s.io/release/stable-1.txt)" \
    && ARCH="$(dpkg --print-architecture)" \
    && curl -fsSLo /usr/local/bin/kubectl \
      "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/${ARCH}/kubectl" \
    && chmod +x /usr/local/bin/kubectl

COPY services/orchestrator/mape-k-controller/controller.py .
RUN mkdir -p /app/ansible
COPY deploy/ansible/remediate_pod.yml /app/ansible/remediate_pod.yml

EXPOSE 8083

ENV OVERRIDE_PORT=8083
ENV PYTHONUNBUFFERED=1

CMD ["kopf", "run", "controller.py", "--verbose", "--namespace=medical"]
