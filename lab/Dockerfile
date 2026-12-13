FROM python:3.14-slim
RUN apt-get update && apt-get install -y --no-install-recommends nftables && rm -rf /var/lib/apt/lists/*
WORKDIR /lab
COPY endpoint.py .
CMD ["python","-u","endpoint.py"]
