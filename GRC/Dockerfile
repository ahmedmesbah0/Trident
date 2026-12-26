FROM python:3.12-slim
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY contracts contracts
COPY assets.json app.py sarif.py knowledge.py rag.py advisor.py assist.py compliance.py console.py operations.py resilience.py domain.py ui.html ./
USER 65532
CMD ["python","-m","uvicorn","app:app","--host","0.0.0.0","--port","8443","--ssl-certfile","/tls/grc.crt","--ssl-keyfile","/tls/grc.key"]
