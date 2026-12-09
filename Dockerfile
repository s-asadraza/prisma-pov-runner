# Prisma SASE POV Runner (Prisma Access, Prisma Browser, ADEM, Endpoint DLP)
#   docker build -t prisma-sase-pov-runner .
#   docker compose up -d            (GUI on http://127.0.0.1:8765)
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    POV_GUI_HOST=0.0.0.0 \
    POV_GUI_PORT=8765 \
    POV_CONFIG=/app/config/tenants.yaml \
    POV_DATA=/app/data

WORKDIR /app

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY povpush/ povpush/
COPY packs/ packs/
COPY gui/ gui/
COPY launcher.py requirements.txt gui.py prisma_access.py prisma_browser.py prisma_adem.py endpoint_dlp.py tenants.example.yaml README.md CHANGELOG.md ./

# Unprivileged user; writable dirs for reports and Excel exports (mounted as volumes in compose)
RUN useradd --uid 1000 --create-home pov \
 && mkdir -p /app/runs /app/exports /app/config /app/data \
 && chown -R pov:pov /app/runs /app/exports /app/data

USER pov
EXPOSE 8765
VOLUME ["/app/runs", "/app/exports", "/app/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request,os;urllib.request.urlopen('http://127.0.0.1:'+os.environ.get('POV_GUI_PORT','8765')+'/healthz',timeout=4)"

# Default: the GUI. Run a CLI instead with e.g.
#   docker compose run --rm pov-toolkit prisma_access.py test -t acme-pov
ENTRYPOINT ["python"]
CMD ["launcher.py", "--no-browser"]
