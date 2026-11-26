# POV Toolkit for Prisma Access and Prisma Browser
#   docker build -t prisma-pov-toolkit:2.0 .
#   docker compose up -d            (GUI on http://127.0.0.1:8765)
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    POV_GUI_HOST=0.0.0.0 \
    POV_GUI_PORT=8765 \
    POV_CONFIG=/app/config/tenants.yaml

WORKDIR /app

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY povpush/ povpush/
COPY packs/ packs/
COPY gui/ gui/
COPY gui.py prisma_access.py prisma_browser.py tenants.example.yaml README.md ./

# Unprivileged user; writable dirs for reports and Excel exports (mounted as volumes in compose)
RUN useradd --uid 1000 --create-home pov \
 && mkdir -p /app/runs /app/exports /app/config \
 && chown -R pov:pov /app/runs /app/exports

USER pov
EXPOSE 8765
VOLUME ["/app/runs", "/app/exports"]

# 200 or 401 (password set) both mean the GUI is up
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request,urllib.error,os;\
p=os.environ.get('POV_GUI_PORT','8765');\
exec('try:\n urllib.request.urlopen(\"http://127.0.0.1:\"+p+\"/api/meta\",timeout=4)\nexcept urllib.error.HTTPError as e:\n assert e.code==401')"

# Default: the GUI. Run a CLI instead with e.g.
#   docker compose run --rm pov-toolkit prisma_access.py test -t acme-pov
ENTRYPOINT ["python"]
CMD ["gui.py", "--no-browser"]
