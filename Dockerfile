FROM python:3.14-slim
WORKDIR /trident
COPY requirements.txt /tmp/blue.txt
COPY grc/requirements.txt /tmp/grc.txt
RUN python -m pip install --no-cache-dir -r /tmp/blue.txt -r /tmp/grc.txt
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY blue/ blue/
COPY contracts/ contracts/
COPY grc/ grc/
COPY evaluation-*.json ./
COPY tests/blue.json tests/
COPY red/grc_adapter.py red/
COPY evidence/red-sample/report.json evidence/red-sample/
COPY demo/exchange.py demo/
USER 65532
ENTRYPOINT ["python", "-m"]
