FROM python:3.15-alpine
LABEL org.opencontainers.image.source=https://github.com/drikqlis/drik-homelab-helm-charts
COPY charts/signal-cli/files/auth-proxy.py /proxy/auth-proxy.py
ENV PYTHONDONTWRITEBYTECODE=1
USER 1000:1000
ENTRYPOINT ["python3", "-I", "/proxy/auth-proxy.py"]
