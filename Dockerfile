FROM python:3.14-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
RUN pip install --no-cache-dir python-multipart==0.0.34
COPY . .
USER 65532
CMD ["python","-m","uvicorn","blue.web:app","--host","0.0.0.0"]

